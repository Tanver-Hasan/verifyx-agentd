# AGENTS.md — verifyx-agentd

Customer-network connector daemon (Go). It wraps a pinned `cloudflared`, enrolls with the VerifyX control plane, heartbeats, keeps the route allow-list, and optionally runs the directory bridge. This repository is public; the VerifyX service that it talks to lives in a separate private repository.

## Rules

- One concern per change. No drive-by refactors.
- **No new dependency without the owner's approval.** Direct dependencies are `go-ldap` and `go-jose` (plus go-ldap's own `go-asn1-ber`). `go.mod` needs Go 1.26.11 (a patch level without known standard-library vulnerabilities); keep the Dockerfile's `golang` image in step.
- **Never change cryptography on your own:** no new algorithms, no hand-rolled JWT or signature code, no TLS downgrade, no skip-verify option. Verification goes through go-jose and the standard-library TLS client.
- Fail closed. A missing or invalid token, an unreadable allow-list, an unreachable JWKS, an untrusted certificate: deny.
- Structured JSON logs with a snake_case `event`. Never log tokens, passwords, bind credentials, filters or user DNs.
- Every behaviour change ships a test. A bug fix ships a test that fails without the fix. Do not skip, delete or loosen a failing test.
- The code must build for `linux/amd64`, `linux/arm64` and `windows/amd64` with `CGO_ENABLED=0`.
- Nothing in this repository may contain customer data, real tokens, or details of the private VerifyX repository.
- No commit, push, tag or release unless the owner asks.

## Layout

- `cmd/verifyx-agentd` — CLI: `enroll`, `run`, `doctor`, `version`. `version` is a `var` so the release can set it with `-ldflags -X main.version=<semver>`; keep it a `var`.
- `internal/config` — state file (tunnel token, agent credential).
- `internal/enroll` — enrollment with the control plane.
- `internal/supervisor` — runs `cloudflared tunnel run` with the token in the environment only. The child gets an explicit allow-list of environment variables (`childEnv`), never the agent's whole environment; add a name there only if cloudflared needs it.
- `internal/heartbeat` — heartbeat with version and route count. The control plane ignores unknown fields, so a new field needs a control-plane change first.
- `internal/allowlist` — the route list the control plane issues. It empties (fail closed) on an invalid response or a 401/403/404, and keeps the last list on a network error, 5xx or 429. Each route has a `kind`, `agent` or `first_party`; a missing kind is `agent`, and any other value invalidates the whole document.
- `internal/doctor` — egress checks (UDP/TCP 7844, QUIC) and cloudflared version.
- `internal/bridge` — directory bridge (below).

## Directory bridge (`internal/bridge`)

Optional loopback HTTP server (`GET /v1/health`, `POST /v1/search`) that turns a narrow API into LDAP calls for the tenant Worker. Off unless `run --bridge-config <file>` (or `VERIFYX_BRIDGE_CONFIG`) is set; the config's `connector_id` must match the enrolled connector.

- Every request needs a `verifyx-bridge+jwt` token: ES256, verified with go-jose against the JWKS of the issuer pinned in the config. The claim profile is the doc comment in `internal/bridge/reqauth/reqauth.go`. It is a contract with the VerifyX service: do not change it without a matching change there.
- LDAPS or StartTLS only. Bind failures are never retried.
- Searches stay inside `ldap.base_dn` and the attribute allow-list; the filter is walked after compiling, not pattern-matched. Requested attributes may carry only the AD range option (`member;range=0-1499`).
- Paging: Active Directory ties a paging cookie to its connection, so a search with more pages keeps its LDAP connection open behind an opaque cursor (returned in the `cookie` field) in `internal/bridge/ldapconn/cursor.go`. The cursor is bound to the query, one request at a time, 60 s idle TTL, 32 open at most (a full table refuses new paged searches), and closed after the last page, on error and on shutdown.
- `run` waits (bounded) for the bridge to shut down; a stop the operator asked for (SIGINT/SIGTERM) exits 0.
- Not built yet: credential verification, sync, Kerberos, password handling.

## Known gaps

- Requests are not yet checked against the route allow-list: cloudflared dials each upstream directly, so the agent is not in the data path. The planned fix is a local forwarding proxy.
- The token replay cache is per process.
- No native Windows service; run it from a Scheduled Task.
- The Dockerfile downloads cloudflared without a pinned checksum.

## Verify before done

```sh
gofmt -l .            # must print nothing
go vet ./...
go test ./...
for t in linux/amd64 linux/arm64 windows/amd64; do
  CGO_ENABLED=0 GOOS=${t%/*} GOARCH=${t#*/} go build ./...
done
```

Report what you ran and what you could not run.

## Releases

Push a tag `v<semver>` (from a commit on `main`; the workflow does not check ancestry, so protect `v*` tags). `.github/workflows/release.yml` builds and signs the image (`ghcr.io/tanver-hasan/verifyx-agentd`) and the binaries, and publishes a GitHub release. Signing is cosign keyless; there is no long-lived key.
