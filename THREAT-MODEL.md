# Threat model

Threats specific to the agent and its directory bridge, the controls in this repository, and the known gaps. Each control names the file that implements it.

## T1. A caller other than the tenant Worker drives the agentd directory bridge

**Severity:** critical · **Status:** partial

The directory bridge runs on a customer host and turns HTTP calls into LDAP operations with the directory service account. Anyone who can reach its loopback port or its tunnel route and is believed could search the directory. A token minted for another purpose with the same tenant key (an access or ID token), a token for another connector, a replayed token, or a token reused with a different method, path or body must all be refused.

### Controls

- Every bridge route requires a compact JWT whose alg is exactly ES256, verified with go-jose against the JWKS of the issuer pinned in the bridge config (never taken from the token). alg none, HMAC and header-supplied keys (jwk, jku, x5u, crit) are refused. (`internal/bridge/reqauth/reqauth.go`)
- Token confusion: typ must be verifyx-bridge+jwt and aud must contain urn:verifyx:connector:<this connector>, so an access token, ID token or a token for another connector signed by the same tenant key is refused. (`internal/bridge/reqauth/reqauth.go`)
- Replay and tampering: lifetime is at most 120 s, the jti is remembered until expiry in a bounded cache that refuses new tokens when full, and the token is bound to the HTTP method, the path (no query string) and the SHA-256 of the body, compared in constant time. (`internal/bridge/reqauth/reqauth.go`)
- The bridge listens on a loopback address only, and starts only when a bridge config is passed to agentd run and names the enrolled connector. (`internal/bridge/config.go`, `cmd/verifyx-agentd/main.go`)

### Gaps

- The jti replay cache is per agentd process: after a restart, or with two agents on one connector, a captured token can be replayed once within its 120 s lifetime. mTLS between the tenant Worker and the bridge (approved as a second layer) is not built, and the tenant Worker does not mint these tokens yet.

### Tests

- `internal/bridge/reqauth/reqauth_test.go`
- `internal/bridge/server_test.go`

## T2. The bridge's JWKS fetch is redirected, flooded or starved

**Severity:** high · **Status:** mitigated

The bridge trusts whatever keys it fetches from the tenant issuer. A redirect to another host, an oversized response, or unauthenticated requests naming unknown key ids that force a fetch each time would let an attacker swap the trust anchor or exhaust the agent. When the keys cannot be refreshed the bridge must deny, not fall back to old or no verification.

### Controls

- The JWKS URL is built from the configured https issuer only; redirects are never followed, the fetch has a timeout, and only public P-256 signing keys are used (other key types in the same set, such as ML-DSA, are skipped). (`internal/bridge/reqauth/reqauth.go`)
- Fetches are rate limited (one per minimum interval, including for unknown key ids), cached with a TTL, and a stale cache that cannot be refreshed denies every request. (`internal/bridge/reqauth/jwks.go`)

### Tests

- `internal/bridge/reqauth/reqauth_test.go`

## T3. The bridge binds or searches the directory over an unprotected or impersonated channel

**Severity:** critical · **Status:** partial

The bridge holds a directory service account and will later carry user passwords. A cleartext LDAP bind, a StartTLS downgrade, or a TLS session with a server that is not the customer's domain controller exposes the service account and directory contents on the customer network. An empty bind password is an unauthenticated bind that many servers accept as anonymous.

### Controls

- There is no cleartext mode: the config accepts ldaps:// or ldap:// with start_tls only, and rejects unknown fields. (`internal/bridge/config.go`)
- TLS 1.2 or later with the customer CA bundle and hostname verification; there is no option to skip verification. With StartTLS the upgrade is the first operation and the connection is refused unless it reports an encrypted state before any bind. (`internal/bridge/ldapconn/ldapconn.go`)
- An empty bind DN or bind password is rejected, and a rejected bind is never retried (a retry can lock the service account). (`internal/bridge/ldapconn/ldapconn.go`)
- A bind password given through `bind_password_env` is removed from the process environment as soon as the config reads it, and cloudflared is started with an explicit allow-list of environment variables (system essentials, proxy settings, its own `TUNNEL_*` settings) rather than the agent's whole environment, so the tunnel process never sees the directory password or the agent credential. (`internal/bridge/config.go`, `internal/supervisor/supervisor.go`)

### Gaps

- Not yet exercised against a real Active Directory with LDAP signing and channel binding enforced; the bind password file's permissions are not checked; on Windows the state and config files rely on profile ACLs.

### Tests

- `internal/bridge/ldapconn/ldapconn_test.go`
- `internal/bridge/config_test.go`
- `internal/supervisor/supervisor_test.go`

## T4. A bridge search reads directory data outside the configured scope or exhausts the agent

**Severity:** high · **Status:** mitigated

Even an authentic caller should not be able to read secrets held in the directory (password attributes, LAPS) or objects outside the subtree the customer configured, and a bug or compromise on the VerifyX side should not become full directory read. Filters are attacker-shaped input by the time they reach LDAP, and unbounded searches can exhaust the agent or the domain controller.

### Controls

- The search base must equal or sit under the configured base DN, compared as parsed DNs rather than strings. (`internal/bridge/search.go`)
- The filter is compiled and walked: every attribute in it, and every requested attribute, must be on the configured allow-list; :dn: matches and matching rules outside a short allow-list are refused. (`internal/bridge/search.go`)
- Requested attributes may carry only the range option (`;range=<low>-<high|*>`, digits checked, low not above high); the allow-list check uses the base attribute name, and every other option is refused. (`internal/bridge/search.go`)
- Page size is capped, the request body is capped at 1 MiB, and client errors are generic with a request id; DNs, filters, bind DN and tokens are not logged. (`internal/bridge/search.go`, `internal/bridge/reqauth/reqauth.go`)
- Paged searches keep their LDAP connection open behind a random 128-bit cursor; the directory's paging cookie never leaves the agent. A cursor is bound to the query that created it (base DN, scope, filter, attributes, page size), is used by one request at a time, closes after 60 s idle, after the last page, on any LDAP error and on shutdown, and at most 32 are open: when the table is full a new paged search is refused rather than evicting another caller's. (`internal/bridge/ldapconn/cursor.go`, `internal/bridge/ldapconn/ldapconn.go`)

### Tests

- `internal/bridge/server_test.go`
- `internal/bridge/ldapconn/ldapconn_test.go`

## T5. A local process reads or abuses the agent's status listener

**Severity:** medium · **Status:** mitigated

The status listener answers on a loopback port, and any local account (or a web page in a local browser, through DNS rebinding) can connect to a loopback port. The full snapshot names the connector, the control plane host, the state file path, the directory server and recent events. It must not be readable without local privilege, must not answer for another origin, and must never expose a credential or become a second door into the bridge.

### Controls

- The listener refuses any non-loopback address, before and after binding, and is a separate listener and handler from the bridge: it serves only `/healthz`, `/readyz`, `/status` and `/events`, never `/v1/*`, and the bridge never serves these paths. (`internal/statusapi/server.go`, `internal/loopback/loopback.go`)
- `/healthz` and `/readyz` carry no detail beyond the overall state and reason codes. `/status` and `/events` need a 256-bit bearer token generated at every start and written with mode 0600 to `status.token` beside the state file (on Windows the file inherits the state directory's ACL). The server compares SHA-256 digests in constant time, never logs the token, and the file is removed on a clean stop. (`internal/statusapi/server.go`)
- DNS-rebinding defence: a request whose `Host` is not exactly `127.0.0.1:<port>`, `[::1]:<port>` or `localhost:<port>` is refused. Only GET is allowed, responses are `no-store`, there are no CORS headers, and the server has short read, write and idle timeouts. (`internal/statusapi/server.go`)
- The snapshot is built from typed fields with short codes, never error text or URLs with credentials. The control plane is reduced to its host. (`internal/status/status.go`)
- The event ring stores only allow-listed log fields with scalar values, capped in length. A future log line that carries a token, password, Authorization header, filter or DN under any other key cannot put it in the ring. (`internal/status/events.go`)

### Gaps

- An account that can read the state directory can read the snapshot. That is by design, since that account can already read the tunnel token. On Windows the protection is only the directory ACL.
- After a crash or hard kill, `status.token` stays until the next start replaces it. It is useless without a listener on its port, and a different process that took the port would not know the token.

### Tests

- `internal/statusapi/statusapi_test.go`
- `internal/status/events_test.go`
- `cmd/verifyx-agentd/status_cmd_test.go`

## T6. A support bundle leaks credentials or directory data

**Severity:** high · **Status:** mitigated

Operators attach support bundles to tickets and email. A bundle that held the tunnel token, the agent credential, the bind password, the bind DN or a status token would hand them to anyone who reads the ticket.

### Controls

- Redaction is by allow-list. Every file is built from named fields. The state file is read with a loader that decodes only the connector id and control plane URL and then zeroes the buffer. The bridge config is read with a loader that validates the password source without opening the file or reading the variable. `bind_dn` and `base_dn` are replaced by a marker. (`internal/bundle/bundle.go`, `internal/config/config.go`, `internal/bridge/config.go`)
- `doctor` runs in the bundle without secrets, so the bind and base-DN checks are skipped. `environment.txt` lists only whether known variables are set, never their values, and never looks up the bind password variable. Event fields from the running agent are filtered again against the ring's allow-list. (`internal/bundle/bundle.go`, `internal/doctor/doctor.go`)
- The bundle file is created with mode 0600 and is never written over an existing file without `--force`. The command reminds the operator to review it. (`internal/bundle/bundle.go`, `cmd/verifyx-agentd/status_cmd.go`)

### Gaps

- The bundle still names hosts, addresses, the connector id and the issuer. It is meant to be reviewed before it is shared.

### Tests

- `internal/bundle/bundle_test.go` builds bundles from fixtures with recognisable fake secrets in every secret-bearing field, plus a careless log line, and asserts that none of them occurs in any decompressed entry or in the raw zip.
- `internal/config/config_test.go`, `internal/bridge/report_test.go`

## T7. cloudflared's metrics listener is exposed or spoofed

**Severity:** medium · **Status:** mitigated

cloudflared's metrics listener serves `/metrics`, `/ready`, a config endpoint and `pprof` debug handlers. In a container its default address binds every interface. A listener reachable from the network leaks tunnel internals and profiling data. A readiness answer from a process other than cloudflared would make the agent report a broken tunnel as ready.

### Controls

- The supervisor always passes `--metrics` with a loopback address: a free `127.0.0.1` port at each start, or an operator-set address that must be loopback. A port taken between choosing and binding costs one restart with a fresh port. The flag takes precedence over `TUNNEL_METRICS`. (`internal/supervisor/supervisor.go`)
- The readiness poller reads only an IP-literal loopback address, uses no proxy, follows no redirects, caps the body, and treats anything it cannot parse as unknown (degraded), never ready. (`internal/tunnelhealth/tunnelhealth.go`)

### Gaps

- Another local process could bind the chosen port first and answer `/ready`. That needs local code execution on the agent host. Readiness feeds only status reporting, never an authorisation decision.

### Tests

- `internal/supervisor/run_test.go`
- `internal/tunnelhealth/tunnelhealth_test.go`