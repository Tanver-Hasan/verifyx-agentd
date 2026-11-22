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
