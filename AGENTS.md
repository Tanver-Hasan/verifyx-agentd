# AGENTS.md — verifyx-agentd

Customer-network connector daemon (Go). It supervises a pinned connector transport (`verifyx-transport`; see the contributor note at the end), enrolls with the VerifyX control plane, heartbeats, keeps the route allow-list, and optionally runs the directory bridge. This repository is public; the VerifyX service that it talks to lives in a separate private repository.

## Rules

- One concern per change. No drive-by refactors.
- **No new dependency without the owner's approval.** Direct dependencies are `go-ldap` and `go-jose` (plus go-ldap's own `go-asn1-ber`). `go.mod` needs Go 1.26.11 (a patch level without known standard-library vulnerabilities); keep the Dockerfile's `golang` image in step.
- **Never change cryptography on your own:** no new algorithms, no hand-rolled JWT or signature code, no TLS downgrade, no skip-verify option. Verification goes through go-jose and the standard-library TLS client. The only other primitive is password encryption with the standard library's `crypto/hpke` and one fixed suite (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305; base mode; `internal/bridge/credkey`): no negotiation, no second suite, no hand-rolled HPKE.
- Fail closed. A missing or invalid token, an unreadable allow-list, an unreachable JWKS, an untrusted certificate: deny.
- Structured JSON logs with a snake_case `event`. Never log tokens, passwords, bind credentials, filters, user DNs, login identifiers, HPKE ciphertexts or the attributes a credential check returns. A credential check logs one event with result code, duration, `user_found` and directory kind only.
- Every behaviour change ships a test. A bug fix ships a test that fails without the fix. Do not skip, delete or loosen a failing test.
- The code must build for `linux/amd64`, `linux/arm64` and `windows/amd64` with `CGO_ENABLED=0`.
- Nothing in this repository may contain customer data, real tokens, or details of the private VerifyX repository.
- No commit, push, tag or release unless the owner asks.

## Layout

- `cmd/verifyx-agentd` — CLI: `enroll`, `run`, `status`, `doctor`, `bundle`, `console url`, `routes`, `events`, `directory test|lookup|verify`, `bridge key show|rotate`, `config show`, `version`. Every console screen has one of these as its command-line equivalent; keep it that way. `version` is a `var` so the release can set it with `-ldflags -X main.version=<semver>`; keep it a `var`. `main` is the only place that wires components to the status registry.
- `internal/config` — state file (tunnel token, agent credential). `LoadPublic` reads only the connector id and control plane URL; diagnostics and the bundle use it, never `Load`.
- `internal/enroll` — enrollment with the control plane. A `vxe_` enrollment code is sent as `enrollment_code` (https or loopback only, checked before the request) and must come back with a non-empty `transport_token`, which is stored instead of the code (otherwise nothing is written); any other value is the legacy `tunnel_token` and is stored as entered unless a `transport_token` is returned. Error answers map to fixed messages. Wire contract in the package comment.
- `internal/supervisor` — runs `verifyx-transport tunnel --no-autoupdate --output json --metrics <loopback addr> run` with the token in the environment only. `resolve.go` finds the binary: `--transport`, `VERIFYX_TRANSPORT`, `verifyx-transport` beside the agent's executable, the deprecated hidden aliases, PATH. `output.go` reads the transport's output line by line into neutral events (`agentd_transport_connected`/`_disconnected`/`_log`, text scrubbed by `Scrub`); raw lines only at `--log-level debug` (`agentd_transport_output`, and `status.Registry.AddTransportDebugLine` for the bundle's `debug/` section). No user-facing text may name the upstream project: `cmd/verifyx-agentd/neutral_test.go` enforces it. The metrics listener is always pinned to loopback (a free port per start by default). The child gets an explicit allow-list of environment variables (`childEnv`), never the agent's whole environment; add a name there only if the transport needs it. The transport is tied to the agent's lifetime: on Linux it is started from a locked OS thread with `Pdeathsig` (the signal follows the creating thread) in its own process group; on Windows it is assigned to a kill-on-close Job Object through kernel32 lazy procs (struct layout checked by `TestJobObjectLayout`; keep it exact).
- `internal/tunnelhealth` — reads the transport's `/ready` every 15 s (loopback only, no proxy, no redirects); anything it cannot parse is "unknown", never a crash.
- `internal/heartbeat` — heartbeat every 30 s with `version` and the `health` report, sent in full every time (the control plane keeps only the latest and records an event only on change; the old top-level `agents`/`routes` counts are gone). The wire contract is the package comment: it mirrors the control plane's schema in the private repository, so a new field needs a control-plane change first. The response's `health` result (`stored`/`rejected`/`absent`; anything else, including an older control plane's empty body, is `unknown`) and the clock skew from its `Date` header go to the status registry.
- `internal/healthreport` — the one pure mapping from `status.Snapshot` to the health object. Every value is clamped and sanitised to the contract here; nothing outside the contract is sent (no paths, hosts, DNs, connector id or error text). `heartbeat_failing` is never sent. Change it only together with its contract test.
- `internal/allowlist` — the route list the control plane issues. It empties (fail closed) on an invalid response or a 401/403/404, and keeps the last list on a network error, 5xx or 429. Each route has a `kind`, `agent` or `first_party`; a missing kind is `agent`, and any other value invalidates the whole document.
- `internal/egress` — the one proxy-aware HTTP transport for outbound HTTPS (enroll, heartbeat, routes, JWKS), and `ErrorKind`, which maps errors to short codes. Build new outbound HTTP clients here.
- Liveness is not readiness: `/healthz` and `status --live` fail only when a loop stops ticking (`status.Registry.ExpectLoop`/`LoopTick`: supervisor every 15 s, heartbeat and route sync every 30 s, stuck after 4 intervals). A new long-running loop registers and ticks the same way.
- `internal/status` — the status registry: the single source of truth for `status`, the status listener, the bundle and the future local console. Standard library only. Components never import it; each declares a small reporter interface (`heartbeat.Reporter`, `supervisor.Reporter`, `bridge.Reporter`) that `*status.Registry` satisfies. The snapshot's JSON names and the `overall` rules are documented in the package comment; change both together. Its event ring stores only allow-listed log fields (`allowedEventFields`): adding a key is a security decision.
- `internal/statusapi` — the loopback status listener (`/healthz`, `/readyz`, token-protected `/status` and `/events`) and its client. It is a separate listener and handler from the bridge; never mount one's routes on the other.
- `internal/loopback` — the shared loopback-listen rule and the Host-header check (`HostChecker`) used by the bridge, the status listener and the console.
- `internal/localfile` — the one way to write a secret file (`state.json`, `bridge-hpke.key`, `status.token`, `console.token`): owner-only and atomic. On Windows the temporary file is created by `CreateFileW` with a protected DACL (SDDL `O:<sid>D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;<sid>)`, advapi32 lazy procs, no `golang.org/x/sys`), so a secret never exists with an inherited access list. `CheckOwnerOnly` is the load-time check (mode 0600, or no read/write/ACL-change grant to anyone but SYSTEM, Administrators, the owner and the current account); loaders refuse, never repair. `localfiletest` builds Users-readable folders for Windows tests.
- `internal/console` — the local admin console (`run --console-listen`, off by default): its own loopback listener and handler, server-rendered `html/template` pages, embedded CSS, no script, no external resource. Sign-in is a one-time code from `console.token` exchanged once for a server-side session (SHA-256 of the id, 15 min idle, 8 h absolute, `MaxSessions`). Every request: exact Host, the security header set, no CORS. Every non-GET: `checkOrigin` (the Sec-Fetch-Site / Origin matrix in `http.go`) **and** the session's synchronizer token. GET handlers change nothing. Directory tools call `bridge.Server.Query` / `Lookup` (the same validation as `/v1/search`, single page, no cursor). Actions log `agentd_console_action` with action and outcome only; never log or render their inputs. No `template.HTML` on any data. Do not add config editing, import or export, file-path inputs, or anything that runs a command.
- `internal/doctor` — preflight checks with `ok`/`warn`/`fail`/`skipped`, duration, detail and hint: egress to the connector network endpoints (`tunnel_tcp:edge-N`/`tunnel_udp:edge-N`; host names only in JSON and `--verbose`), the transport's parsed x.y.z version, control plane HTTPS and clock skew, proxy use, who can read each secret file and the bind password file (`file_access:*`, metadata only), and the bridge (config, JWKS, LDAP TCP/TLS/bind/base DN, lockout policy and failure budget). A dependent check is skipped, never run, after a failure.
- `internal/bundle` — the support bundle. Redaction is by allow-list: build each file from named fields; never copy a document and strip it. The bundle path must not read the tunnel token, agent token or bind password (it uses `config.LoadPublic`, `bridge.LoadConfigWithoutSecrets` and `doctor` without secrets).
- `internal/bridge/credkey` — the bridge's HPKE key pair (`bridge-hpke.key` beside the state file, owner-only, written through `internal/localfile`) and the password context layout (info and AAD) with its worked vector. Never in the bridge config, never logged, never read by the bundle (doctor only stats it there).
- `internal/bridge/ldaptest` — in-process LDAPS directory for tests and local trials (AD bind diagnostics, paging, nested groups). Nothing in the agent imports it.
- `internal/bridge/testclient` — the reference client for `POST /v1/verify-credentials` (token, HPKE, body) that the VerifyX Worker must match.
- `internal/bridge` — directory bridge (below).

## Directory bridge (`internal/bridge`)

Optional loopback HTTP server (`GET /v1/health`, `POST /v1/search`, `POST /v1/verify-credentials`) that turns a narrow API into LDAP calls for the tenant Worker. Off unless `run --bridge-config <file>` (or `VERIFYX_BRIDGE_CONFIG`) is set; the config's `connector_id` must match the enrolled connector.

- Every request needs a `verifyx-bridge+jwt` token: ES256, verified with go-jose against the JWKS of the issuer pinned in the config. The claim profile is the doc comment in `internal/bridge/reqauth/reqauth.go`. It is a contract with the VerifyX service: do not change it without a matching change there.
- LDAPS or StartTLS only. Bind failures are never retried.
- Searches stay inside `ldap.base_dn`, in the naming context that holds it (`checkNamingContext` in `dirinfo.go`; rootDSE naming contexts cached for an hour, fail closed when unreadable), and the attribute allow-list; the filter is walked after compiling, not pattern-matched. Requested attributes may carry only the AD range option (`member;range=0-1499`).
- Paging: Active Directory ties a paging cookie to its connection, so a search with more pages keeps its LDAP connection open behind an opaque cursor (returned in the `cookie` field) in `internal/bridge/ldapconn/cursor.go`. The cursor is bound to the query, one request at a time, 60 s idle TTL, 32 open at most (a full table refuses new paged searches), and closed after the last page, on error and on shutdown.
- `run` waits (bounded) for the bridge to shut down; a stop the operator asked for (SIGINT/SIGTERM) exits 0.
- Credential verification (`verify.go`, `verify_http.go`; contract in `doc.go`, HPKE layout in `credkey`): it is a contract with the VerifyX service, like the claim profile. The user is found with the service account, bound on a separate connection as the found DN only (never a caller-supplied DN, never an empty password), and read back with the service account. Ambiguous logins never bind. `not_found` performs the equalising bind. The per-user failure throttle (`throttle.go`) answers `throttled` without contacting the directory; its budget per check comes from `Config.EffectiveBudget` and the AD lockout policy (domain head, or the user's readable `msDS-ResultantPSO`; `dirinfo.go`), capped at threshold minus 2. `password_verified` for AD sub-codes 530/531/532/533/701/773 rests on a measurement documented in `doc.go`; keep it limited to directories identified as AD and behind `ldap.trust_account_state_codes`. Group responses carry the optional `groups_mechanism`, `primary` and `guid_unavailable`; never read outside the base DN to fill a GUID. The bridge's public keys go to the control plane in the heartbeat's `bridge_keys`, never through the tunnel.
- The console never gets a form that takes a user's password; `directory verify` on the command line is the local test.
- Not built yet: sync, Kerberos, password change or reset.

## Known gaps

- Requests are not yet checked against the route allow-list: the transport dials each upstream directly, so the agent is not in the data path. The planned fix is a local forwarding proxy.
- The token replay cache is per process.
- No native Windows service; run it from a Scheduled Task.
- If the agent is killed without a clean stop, the OS stops the transport on Linux (`Pdeathsig`, `proc_linux.go`) and Windows (a kill-on-close Job Object, `proc_windows.go`); on other systems it keeps running. `status.token` stays on disk; the next start reports it (`agentd_previous_agent_unclean`) and replaces it.

## Verify before done

```sh
gofmt -l .            # must print nothing
go mod tidy           # must change nothing
go vet ./...
go test ./...         # CI also runs -race
for t in linux/amd64 linux/arm64 windows/amd64; do
  CGO_ENABLED=0 GOOS=${t%/*} GOARCH=${t#*/} go build ./...
done
```

Report what you ran and what you could not run.

## Releases

Push a tag `v<semver>` (from a commit on `main`; the workflow does not check ancestry, so protect `v*` tags). `.github/workflows/release.yml` builds and signs the image (`ghcr.io/tanver-hasan/verifyx-agentd`) and the release archives (agent, pinned and checksum-verified transport, LICENSE, THIRD_PARTY_NOTICES, licenses/), and publishes a GitHub release. Signing is cosign keyless; there is no long-lived key.

## Implementation note for contributors

The connector transport (`verifyx-transport`) is Cloudflare's `cloudflared` (Apache-2.0), shipped unmodified under a neutral file name. Product surfaces (README, SECURITY, THREAT-MODEL, CLI help, status, doctor, console, bundle, default-level logs, release notes) never name it; `cmd/verifyx-agentd/neutral_test.go` fails if they do. The name may appear only in `THIRD_PARTY_NOTICES`, `third_party/transport/` (the upstream licence, the pinned version and checksums), the build files (`Dockerfile`, `.github/workflows/release.yml`, with the real download URLs), this note, and Go identifiers or strings where the upstream name is the fact (the deprecated `--cloudflared` / `VERIFYX_CLOUDFLARED` aliases, the PATH fallback for source builds, test fixtures).

- Pin: `third_party/transport/VERSION` and `third_party/transport/SHA256SUMS` (values from the upstream release's published checksums, cross-checked with GitHub's asset digests). Change both, the Dockerfile `ARG TRANSPORT_VERSION` and nothing else; the Dockerfile and the release workflow refuse a mismatch. Stay inside the upstream one-year support window.
- The upstream binary is never patched or relabelled inside: `--version` prints upstream's own text; the agent shows only the parsed x.y.z.
- The heartbeat still sends the version as `health.tunnel.cloudflared_version` (the control plane's schema name; agent-to-service only). Rename it only after the control plane accepts a new name.
