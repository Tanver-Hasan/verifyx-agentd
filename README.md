# verifyx-agentd

`verifyx-agentd` is the VerifyX connector agent. You run it inside your own network. It lets a VerifyX tenant reach private services, such as an internal API or an Active Directory domain controller, without opening any inbound firewall port.

It is a small Go daemon that:

- runs the **connector transport** (`verifyx-transport`, shipped with the agent), which dials **out** to the VerifyX connector network;
- enrolls with the VerifyX control plane and sends a heartbeat with a small health report (overall state and reason codes, tunnel readiness, route and bridge counts, uptime, OS and architecture, clock skew), so the VerifyX console can show how the connector is doing. The report carries no paths, host names, directory data or error text;
- keeps the list of routes the control plane has declared for this connector, and empties it if that list is ever invalid or the connector is revoked;
- optionally runs a **directory bridge** (preview): a loopback-only HTTP server that turns a narrow, authenticated API into LDAP calls against your directory over LDAPS or StartTLS.

The source is public so that you can read exactly what runs in your network.

## How it works

Everything starts from inside your network. The agent opens outbound connections only; nothing in your network listens for the internet.

```mermaid
flowchart LR
  subgraph vx["VerifyX"]
    console["Console<br/>(tenant admin)"]
    cp["Control plane"]
    tenant["Your tenant's<br/>authorization server"]
    net["Connector network"]
  end
  subgraph yours["Your network"]
    subgraph host["Agent host"]
      agent["verifyx-agentd"]
      transport["verifyx-transport"]
      bridge["Directory bridge<br/>127.0.0.1 only"]
    end
    dir[("Directory<br/>AD / LDAP")]
    svc["Private service"]
  end
  console --> cp
  agent -- "HTTPS 443: enroll, heartbeat, route list" --> cp
  transport -- "outbound tunnel, UDP/TCP 7844" --> net
  tenant -- "signed request" --> net
  net -. "through the tunnel" .-> transport
  transport --> bridge
  transport --> svc
  bridge -- "LDAPS / StartTLS" --> dir
  agent -. "runs and watches" .-> transport
  agent -. "runs" .-> bridge
```

### The parts

| Part | Where it runs | What it does |
| --- | --- | --- |
| `verifyx-agentd` | Your host | Enrolls, sends the heartbeat, keeps the route list, starts and watches the transport, and runs the directory bridge when you configure one. |
| `verifyx-transport` | Your host, started by the agent | Holds the outbound tunnel to the VerifyX connector network and hands requests that arrive through it to a local address. It ships with the agent, is pinned to a verified version, and does not update itself. |
| Directory bridge (optional) | Your host, loopback only | Turns a small authenticated HTTP API into LDAP calls against your directory. |
| Control plane | VerifyX | Creates connectors, accepts enrollment and heartbeats, and declares which private routes exist for a connector. |
| Your tenant's authorization server | VerifyX | Signs each request it sends to the bridge, and encrypts sign-in passwords so that only your agent can read them. |

### 1. Enrollment (once per host)

1. A tenant owner creates a connector in the VerifyX console and reveals a single-use **enrollment code**.
2. You run `verifyx-agentd enroll` on a host in your network and give it the code. The agent sends the code to the control plane over HTTPS.
3. The control plane answers with two credentials: one the agent uses for its own calls, and one the transport uses for the tunnel. The agent writes both to its state file, readable only by the agent's account. The enrollment code is not kept, and cannot be used again.

### 2. Running

`verifyx-agentd run` then does four things for as long as it runs:

- starts the transport, which dials out and keeps the tunnel open, and restarts it if it stops;
- sends a heartbeat with a small health report, on its own HTTPS connection, so the console can show the connector as operational, degraded or down;
- fetches the list of routes the control plane has declared for this connector, and empties its copy if the list is ever invalid or the connector is revoked;
- serves a status endpoint on a loopback address for `status`, `doctor` and your monitoring.

### 3. A request to a private service

VerifyX can reach only the routes a tenant admin has declared for the connector: one host and port each. A request for a declared route travels through the tunnel to the transport on your host, which connects to that host and port inside your network. Nothing connects inward from the internet; the tunnel was opened from your side.

The agent does not yet inspect these requests itself: the transport connects to the declared address directly. Checking every request against the route list inside the agent is planned.

### 4. A directory sign-in (bridge)

When someone signs in to an application of your tenant with their directory user name and password:

```mermaid
sequenceDiagram
  participant U as Person
  participant T as Tenant authorization server (VerifyX)
  participant X as Connector network + transport
  participant B as Directory bridge (your host)
  participant D as Your directory
  U->>T: user name and password, over TLS
  T->>T: encrypt the password to the agent's public key, sign the request
  T->>X: signed request with the encrypted password
  X->>B: delivered to 127.0.0.1 on your host
  B->>B: verify the signature against your tenant's published keys, decrypt the password
  B->>D: find the user (service account), then bind as the user over TLS
  D-->>B: accepted, refused, or an account state
  B-->>T: result, allowed attributes and groups
  T-->>U: signed in, or refused
```

What that design gives you:

- **The password is readable only on your host.** It is encrypted to a key that never leaves the agent (HPKE, RFC 9180). The tunnel, the transport and the connector network carry ciphertext.
- **Only your tenant can ask.** The bridge accepts a request only with a short-lived token signed by your tenant, bound to this connector and to the exact request, and checked against keys the bridge fetches from your tenant's issuer itself.
- **Nothing is copied out of the directory.** There is no sync and no stored password. Each sign-in is checked live, and the bridge returns only the attributes on your allow-list and the user's groups.
- **Your lockout policy is respected.** The bridge stops forwarding wrong passwords for a user before your directory would lock the account.

### What leaves your network

| Data | Goes to | How |
| --- | --- | --- |
| Health report: state, reason codes, counts, versions, clock skew | Control plane | The agent's HTTPS connection |
| The bridge's public encryption key | Control plane | With the heartbeat |
| Sign-in results: a result code, the allowed attributes, group names and identifiers | Your tenant's authorization server | Through the tunnel, in answer to a signed request |
| Answers from your private services | The VerifyX service that asked | Through the tunnel |

Never sent: directory passwords in readable form, the directory service account's password, the agent's credentials, file paths, host names or error text from your network.

## Status

Pre-release. No tagged release has been published yet. Until the first release, build from source.

## Install

Release artifacts (from the first tagged release):

| Artifact | Where |
| --- | --- |
| Container image (linux/amd64, linux/arm64) | `ghcr.io/tanver-hasan/verifyx-agentd:<version>` |
| Archives for Linux (amd64, arm64; `.tar.gz`) and Windows (amd64; `.zip`), with `SHA256SUMS` | the [Releases](https://github.com/Tanver-Hasan/verifyx-agentd/releases) page |

Each archive holds everything the agent needs: `verifyx-agentd`, the connector transport `verifyx-transport` (`.exe` on Windows), `LICENSE`, `THIRD_PARTY_NOTICES` and the licences of the bundled components. Keep `verifyx-transport` in the same folder as `verifyx-agentd`; the agent finds it there. There is nothing else to install.

Every release is signed. See [Verify a release](#verify-a-release).

### Before you install

1. **A host inside your network** that can reach the service you want to expose (for a directory: a domain controller or LDAP server on its LDAPS port). Windows Server or Linux, x64; Linux arm64 is also supported. It needs no inbound port.
2. **Outbound access** from that host to the destinations under [Network requirements](#network-requirements).
3. **A connector and its enrollment code.** In the VerifyX console, an owner of the tenant opens Connectors, creates a connector and presses Reveal. The code starts with `vxe_`, works once, and expires with the connector's enrollment window.
4. **For a directory only:** a dedicated, read-only directory account for the bridge, its password in a file, and the certificate (or issuing CA) of your directory server in PEM form if it is not publicly trusted.

### Install on Windows

Run these in an elevated PowerShell window. `<version>` is a release version such as `0.1.0`.

1. **Download and check the archive.** Get `verifyx-agentd_<version>_windows_amd64.zip` and `SHA256SUMS` from the [Releases](https://github.com/Tanver-Hasan/verifyx-agentd/releases) page, then compare the two hashes (see [Verify a release](#verify-a-release) to also check the signature):

   ```powershell
   (Get-FileHash .\verifyx-agentd_<version>_windows_amd64.zip -Algorithm SHA256).Hash.ToLower()
   Select-String -Path .\SHA256SUMS -Pattern "windows_amd64.zip"
   ```

2. **Unpack it into a folder of its own.** Keep `verifyx-transport.exe` beside `verifyx-agentd.exe`.

   ```powershell
   New-Item -ItemType Directory -Force "C:\Program Files\verifyx-agentd", "C:\ProgramData\verifyx-agentd" | Out-Null
   Expand-Archive .\verifyx-agentd_<version>_windows_amd64.zip -DestinationPath "C:\Program Files\verifyx-agentd" -Force
   [Environment]::SetEnvironmentVariable("VERIFYX_AGENTD_STATE", "C:\ProgramData\verifyx-agentd\state.json", "Machine")
   $env:VERIFYX_AGENTD_STATE = "C:\ProgramData\verifyx-agentd\state.json"
   Set-Location "C:\Program Files\verifyx-agentd"
   ```

3. **Check the network before enrolling.** Every line should say `ok`.

   ```powershell
   .\verifyx-agentd.exe doctor --control-plane https://api.verify.tanver.xyz
   ```

4. **Enroll.** Paste the enrollment code when prompted; it is read from standard input, so it never appears on a command line or in history.

   ```powershell
   Read-Host "Enrollment code" | .\verifyx-agentd.exe enroll --code-file - --control-plane https://api.verify.tanver.xyz
   ```

5. **For a directory, add the bridge config.** Save a config like the example under [Directory bridge](#directory-bridge-preview) as `C:\ProgramData\verifyx-agentd\bridge.json`, with `connector_id` set to the id the enroll step printed and `issuer` set to your tenant's issuer URL. Put the service account's password in `C:\ProgramData\verifyx-agentd\bind.pw` and restrict it:

   ```powershell
   icacls "C:\ProgramData\verifyx-agentd\bind.pw" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F
   .\verifyx-agentd.exe doctor --bridge-config C:\ProgramData\verifyx-agentd\bridge.json
   ```

   The second command also tests the connection, the certificate, the service account and the lockout policy of your directory.

6. **Run it at startup.** There is no Windows service yet, so register a Scheduled Task that runs as `SYSTEM`. Leave out `--bridge-config` and its path if you have no directory.

   ```powershell
   $action  = New-ScheduledTaskAction -Execute "C:\Program Files\verifyx-agentd\verifyx-agentd.exe" -Argument 'run --state "C:\ProgramData\verifyx-agentd\state.json" --bridge-config "C:\ProgramData\verifyx-agentd\bridge.json"' -WorkingDirectory "C:\Program Files\verifyx-agentd"
   $trigger = New-ScheduledTaskTrigger -AtStartup
   $settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
   Register-ScheduledTask -TaskName "verifyx-agentd" -Action $action -Trigger $trigger -Settings $settings -User "SYSTEM" -RunLevel Highest
   Start-ScheduledTask -TaskName "verifyx-agentd"
   ```

7. **Check it.** The overall line should read `ok`, and the connector should show as Operational in the VerifyX console within a minute.

   ```powershell
   .\verifyx-agentd.exe status
   ```

More on file permissions and probes is under [Windows notes](#windows-notes).

### Install on Linux

`<arch>` is `amd64` or `arm64`.

1. **Download and check the archive.** Get `verifyx-agentd_<version>_linux_<arch>.tar.gz` and `SHA256SUMS` from the [Releases](https://github.com/Tanver-Hasan/verifyx-agentd/releases) page (see [Verify a release](#verify-a-release) to also check the signature):

   ```sh
   sha256sum --ignore-missing -c SHA256SUMS
   ```

2. **Unpack it and create an account for it.** Keep `verifyx-transport` beside `verifyx-agentd`.

   ```sh
   sudo useradd --system --home-dir /var/lib/verifyx-agentd --create-home --shell /usr/sbin/nologin verifyx-agentd
   sudo mkdir -p /opt/verifyx-agentd
   sudo tar -xzf verifyx-agentd_<version>_linux_<arch>.tar.gz -C /opt/verifyx-agentd
   sudo chmod 700 /var/lib/verifyx-agentd
   ```

3. **Check the network before enrolling.** Every line should say `ok`.

   ```sh
   /opt/verifyx-agentd/verifyx-agentd doctor --control-plane https://api.verify.tanver.xyz
   ```

4. **Enroll as that account.** Paste the enrollment code and press Enter, then Ctrl-D.

   ```sh
   sudo -u verifyx-agentd /opt/verifyx-agentd/verifyx-agentd enroll --code-file - \
     --control-plane https://api.verify.tanver.xyz --state /var/lib/verifyx-agentd/state.json
   ```

5. **For a directory, add the bridge config.** Save a config like the example under [Directory bridge](#directory-bridge-preview) as `/etc/verifyx-agentd/bridge.json`, and the service account's password as `/etc/verifyx-agentd/bind.pw`, both owned by `verifyx-agentd` with mode `0600`. Then test it:

   ```sh
   sudo -u verifyx-agentd /opt/verifyx-agentd/verifyx-agentd doctor \
     --state /var/lib/verifyx-agentd/state.json --bridge-config /etc/verifyx-agentd/bridge.json
   ```

6. **Run it as a service.** Save this as `/etc/systemd/system/verifyx-agentd.service`. Leave out `--bridge-config` and its path if you have no directory.

   ```ini
   [Unit]
   Description=VerifyX connector agent
   After=network-online.target
   Wants=network-online.target

   [Service]
   User=verifyx-agentd
   Group=verifyx-agentd
   ExecStart=/opt/verifyx-agentd/verifyx-agentd run --state /var/lib/verifyx-agentd/state.json --bridge-config /etc/verifyx-agentd/bridge.json
   Restart=always
   RestartSec=5
   NoNewPrivileges=true
   ProtectSystem=strict
   ProtectHome=true
   PrivateTmp=true
   ReadWritePaths=/var/lib/verifyx-agentd

   [Install]
   WantedBy=multi-user.target
   ```

   ```sh
   sudo systemctl daemon-reload
   sudo systemctl enable --now verifyx-agentd
   ```

7. **Check it.**

   ```sh
   sudo -u verifyx-agentd /opt/verifyx-agentd/verifyx-agentd status --state /var/lib/verifyx-agentd/state.json
   ```

### After installing

- **Connect a directory in the console.** In the VerifyX console open Directories, choose Connect a directory, pick this connector, and say which sign-in names belong to it. The console sets up the connection, lets you run a test, and then you turn sign-in on.
- **Look at the agent.** `status` and `doctor` show its health at any time. For a read-only web view of the same information on the host, see [Local admin console](#local-admin-console).
- **Upgrade.** Stop the agent, replace the files in the install folder with a newer archive's, and start it again. The state file and the bridge config are kept.
- **Move or reinstall.** Enrollment is one-time. An owner allows re-enrollment for the connector in the console and reveals a new code first.

### Quick start (Docker)

Create a connector in the VerifyX console and copy its enrollment code. Then pin the image by digest after checking its signature (see [Verify a release](#verify-a-release)):

```sh
# 0) Verify the release and note the digest it prints (sha256:...).
cosign verify ghcr.io/tanver-hasan/verifyx-agentd:<version> \
  --certificate-identity https://github.com/Tanver-Hasan/verifyx-agentd/.github/workflows/release.yml@refs/tags/v<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
IMAGE=ghcr.io/tanver-hasan/verifyx-agentd@sha256:<digest>

# 1) Enroll once. Paste the enrollment code on standard input (it never appears on a
#    command line, in shell history or in the process list). State is kept
#    in a named volume at the image's default path, /state/state.json.
docker run --rm -i -v verifyx-agentd-state:/state "$IMAGE" \
  enroll --code-file - --control-plane https://api.verify.tanver.xyz

# 2) Run.
docker run -d --name verifyx-agentd --restart unless-stopped \
  -v verifyx-agentd-state:/state "$IMAGE" run

# 3) Check it.
docker exec verifyx-agentd verifyx-agentd status
```

`<version>` is a release version such as `0.1.0`. The enrollment code is shown once in the console. Enrollment codes start with `vxe_`; the agent sends one only to an `https://` control plane URL, stores the transport credential the control plane returns for it (never the code itself), and prints neither. A value copied from an older VerifyX console (without the `vxe_` prefix) is still accepted for one release.

**Enrollment is one-time.** The VerifyX control plane accepts a connector's enrollment code once. To enroll again (a new host, or a lost state volume), the tenant owner opens a re-enrollment window for the connector in the VerifyX console first. This is how the VerifyX service behaves; the agent does not enforce it.

### Windows notes

There is no Windows service yet; run the agent from a Scheduled Task (for example as `SYSTEM`, at startup). Keep its files in a folder of their own, such as `C:\ProgramData\verifyx-agentd`, and pass `--state C:\ProgramData\verifyx-agentd\state.json` (or set `VERIFYX_AGENTD_STATE`) to every command.

- Enroll from an elevated prompt or as the task's account. The agent writes the state file, `bridge-hpke.key`, `status.token` and `console.token` with an access list for SYSTEM, Administrators and the account that wrote them only, whatever the folder allows, so an administrator can enroll and a `SYSTEM` task can run it.
- Restrict the bind password file yourself, for example `icacls C:\ProgramData\verifyx-agentd\bind.pw /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F`.
- Run `verifyx-agentd doctor --state ... --bridge-config ...`: the `file_access:*` lines show who else can read each secret file and the `icacls` command that fixes it, and `ldap_lockout_policy` shows the domain's lockout threshold and the failure budget the bridge will use.

For a liveness probe, use `verifyx-agentd status --live` (exit 0 alive, 1 a loop is stuck, 2 not running) or `GET /healthz`. Use `GET /readyz` or `verifyx-agentd status` for readiness: they also fail on a control-plane, tunnel or directory problem, which a restart does not fix.

## Commands

| Command | What it does |
| --- | --- |
| `verifyx-agentd enroll --code-file - --control-plane <url>` | Registers this host for the connector and writes the state file. Reads the enrollment code from a file, or from standard input with `-` (`--code <enrollment-code>` also works but puts the code on the command line). Credentials are stored, never printed. |
| `verifyx-agentd doctor [--json] [--verbose]` | Checks outbound connectivity to the connector network endpoints (`tunnel_tcp:edge-1`, `tunnel_udp:edge-1`, ...: UDP and TCP 7844, QUIC; `--verbose` and `--json` show the endpoint host names), the connector transport and its version, HTTPS to the control plane, clock skew (and, when the agent is running, the skew it measured itself), which proxy each destination uses, who can read the agent's secret files (`file_access:*`: the state file, `bridge-hpke.key`, `status.token`, `console.token` and the bind password file; a warning gives the exact `chmod` or `icacls` command that fixes it), and, with `--bridge-config`, the bridge config, the issuer's keys, the LDAP connection, certificate, bind and base DN, and the directory's lockout policy with the failure budget the bridge will apply. Exits 1 if any check fails. |
| `verifyx-agentd run` | Starts the connector transport, the heartbeat, route sync and the local status listener. Add `--bridge-config <file>` to enable the directory bridge, and `--console-listen 127.0.0.1:7394` for the local admin console. `--log-level debug` (or `VERIFYX_LOG_LEVEL=debug`) also logs the transport's raw output and keeps it for the support bundle's separate `debug/` section. |
| `verifyx-agentd status [--json]` | Shows the running agent's health: one line each for the tunnel, the heartbeat, the routes and the bridge (including the directory lockout policy and the failure budget in force), plus the overall state (`ok`, `degraded` or `down`) and the reasons. Exits 0 when `ok`, 1 when `degraded` or `down`, 2 when no running agent can be reached. |
| `verifyx-agentd status --live` | Liveness only: exits 0 when the running agent answers and its supervisor, heartbeat and route-sync loops are ticking, 1 when one is stuck (restart the agent), 2 when no agent answers. A control-plane or directory outage does not fail it. |
| `verifyx-agentd bundle [--output <file.zip>]` | Writes a support bundle (version, status, doctor results, recent events, the redacted bridge config, and environment facts). It contains no tokens or passwords. Review it before you share it. |
| `verifyx-agentd console url` | Prints the local admin console's address and its current one-time sign-in code (see [Local admin console](#local-admin-console)). |
| `verifyx-agentd routes [--json]` | Lists the route allow-list as last synced. |
| `verifyx-agentd events [--level <level>] [--event <text>]` | Prints the running agent's recent events, newest first. |
| `verifyx-agentd directory test --bridge-config <file> [--filter <filter>] [--scope base|one|sub]` | Runs one LDAP search the way the bridge would (same rules, same service account) and prints the first entries. |
| `verifyx-agentd directory lookup --bridge-config <file> --attribute <name> --value <login>` | Looks up one user by a sign-in attribute and prints the attributes the bridge would return. |
| `verifyx-agentd directory verify --bridge-config <file> --login <name> [--password-file <file> or -]` | Checks a user's password the way a VerifyX sign-in would: finds the user, binds as them, and prints the result code, attributes and groups. **It performs a real bind, so a wrong password counts toward the account's lockout policy.** It prompts for the password without echo; when standard input is not a terminal pass `--password-file -`. Exits 0 for `ok`, 1 for any other result. |
| `verifyx-agentd bridge key show [--json] [--state <path>]` | Prints the bridge's password-encryption public key, key id, suite and creation time (never the private key). |
| `verifyx-agentd bridge key rotate [--state <path>]` | Makes a new password-encryption key. The previous key keeps working for `hpke.previous_key_grace` (24 h by default), then it is deleted. A running agent publishes the new key on its next heartbeat. |
| `verifyx-agentd config show [--bridge-config <file>]` | Prints the bridge configuration in force, with the bind DN and password shown only as set or not set. |
| `verifyx-agentd version` | Prints the version. |

Run any command with `--help` for its flags.

### Health endpoints

`run` starts a status listener on `127.0.0.1:7393` (change it with `--status-listen`; an empty value turns it off). It never listens on another interface.

| Endpoint | Auth | Answer |
| --- | --- | --- |
| `GET /healthz` | none | Liveness: 200 while the process is up and its loops tick, 503 when one is stuck. No detail in the body. |
| `GET /readyz` | none | Readiness: 200 when the overall state is `ok`, otherwise 503. The body holds only the state and reason codes. |
| `GET /status`, `GET /events` | token | The full snapshot and recent events. `verifyx-agentd status` reads the token from `status.token` beside the state file, so only an account that can read the state directory can query it. |

The agent also gives the connector transport a loopback metrics address (a free port by default; set one with `--tunnel-metrics 127.0.0.1:<port>`) and reads the transport's `/ready` endpoint every 15 seconds. That is how `status` knows whether the tunnel has an edge connection.

| Environment variable | Meaning |
| --- | --- |
| `VERIFYX_AGENTD_STATE` | Path of the state file. It holds the transport credential and the agent credential. The agent writes it owner-only and refuses to load it when anyone else can read or change it (see [Protecting the agent's files](#protecting-the-agents-files)). |
| `VERIFYX_TRANSPORT` | Path of the connector transport binary, when it is not `verifyx-transport` beside `verifyx-agentd` (same as `--transport`). |
| `VERIFYX_LOG_LEVEL` | `debug`, `info` (default), `warn` or `error` (same as `run --log-level`). |
| `VERIFYX_BRIDGE_CONFIG` | Path of the directory bridge config (same as `--bridge-config`). |

### Local admin console

`run --console-listen 127.0.0.1:7394` (or `VERIFYX_CONSOLE_LISTEN`) starts a small web console on that loopback address. It is off by default. It shows the overview, runs the checks, lists routes, shows the directory connection and its test tools, the configuration, recent events, and builds the support bundle. Every screen has a command-line equivalent, so a host without a browser loses nothing.

To sign in, run `verifyx-agentd console url` as an account that can read the agent's state directory. It prints the address and a one-time code. Enter the code on the sign-in page. Each code works once; a new one is written for the next sign-in, and all sessions end when the agent restarts. To reach the console from another machine, forward the port over SSH (`ssh -L 7394:127.0.0.1:7394 <host>`) and open `http://127.0.0.1:7394/`.

The console needs no JavaScript and loads nothing from the network. It cannot change the configuration, and it never shows a token, a password or the bind DN.

## Network requirements

Outbound only:

| Destination | Port | Used by |
| --- | --- | --- |
| Connector network endpoints `region1.v2.argotunnel.com` and `region2.v2.argotunnel.com` (and the addresses they resolve to) | UDP 7844 (QUIC, required) and TCP 7844 | the connector transport |
| The VerifyX control plane (for example `api.verify.tanver.xyz`) | TCP 443 (HTTPS) | enrollment, heartbeat, route sync |
| Your tenant's issuer (bridge only) | TCP 443 (HTTPS) | the directory bridge's key fetch |

The transport uses UDP 7844 (QUIC) and falls back to TCP 7844; allow both. `doctor` checks each endpoint.

The agent's HTTPS clients (enrollment, heartbeat, route sync, and the bridge's key fetch) use `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`. `doctor` shows which proxy each destination uses. LDAP connections never use a proxy.

A proxy that inspects TLS on these connections will break the agent.

## High availability

What keeps one agent available:

- **Several connections, more than one location.** The connector transport keeps several outbound connections open at once (normally four) to at least two separate locations of the connector network. Losing one connection, or one location, does not interrupt requests; the others carry them while it reconnects. `status` shows how many are up (`tunnel.connections`).
- **Restarts.** If the transport stops, the agent starts it again, waiting a little longer after each failure. If the agent itself stops, the service manager starts it again (`Restart=always` under systemd, the restart settings of the Scheduled Task on Windows, `--restart unless-stopped` under Docker). The transport never outlives the agent.
- **Nothing to lose on the host.** The agent keeps no queue and no user data. After a restart it reads its state file, reconnects, fetches its routes and is ready, usually within seconds.
- **No inbound dependency.** There is no load balancer, public address or inbound firewall rule to keep available.

What takes it down is the host, or the host's path to your directory. Plan for those:

- **Point the bridge at more than one directory server.** Use a name that resolves to several domain controllers or LDAP servers rather than one machine's name, with a certificate that covers the name you use.
- **Watch it.** Probe `GET /healthz` and `GET /readyz` (see [Health endpoints](#health-endpoints)) from your monitoring, and alert on a connector that is not Operational in the VerifyX console.
- **Keep a standby host.** Install the agent on a second host and leave it stopped, with the bridge config, the bind password file and your directory's certificate in place. When the first host is lost, an owner opens a re-enrollment window for the connector in the VerifyX console, reveals a new code, and you enroll and start the standby. The old host's credentials stop working when the standby enrolls. A new password-encryption key is created and sent to VerifyX with the first heartbeat; sign-in resumes once it has arrived.
- **Use one connector per site.** Each site, or each directory, gets its own connector and its own agent, so a failure at one site does not affect the others.

**Running two agents for the same connector at once is not supported yet.** A connector has one enrolled agent. Do not copy the state file or `bridge-hpke.key` to a second host to run both: each agent would keep its own record of used request tokens, its own count of failed sign-ins (so together they could pass your directory's lockout threshold), and its own open searches (so a second page could reach the agent that does not hold it), and the console would show whichever reported last. Active replicas behind one connector are planned.

## Directory bridge (preview)

Off unless you pass a bridge config. When on, it:

- listens on a loopback address only;
- accepts only requests carrying a short-lived token signed by your VerifyX tenant, verified against the tenant's published keys, bound to this connector and to the exact request;
- connects to your directory with LDAPS, or with LDAP followed immediately by StartTLS. There is no cleartext mode and no option to skip certificate checks;
- searches only under the base DN you configure, and only in the naming context that holds it (on Active Directory a base such as `CN=Configuration,<your base>` or `DC=DomainDnsZones,<your base>` is refused even though it is spelled under it), and returns only attributes on your allow-list;
- checks sign-in passwords (`POST /v1/verify-credentials`): VerifyX encrypts each password to a key that only this agent holds (HPKE, RFC 9180), so the tunnel and the connector transport never see it. The agent finds the user with the service account, binds as that user over TLS, and returns a result code, the user's allowed attributes and groups.
- stops forwarding wrong passwords before your directory locks the account: after the failure budget is used up within `auth.failure_window` it pauses that user without contacting the directory, and refuses even the right password until the cool-down ends. The budget is `auth.max_failures`; on Active Directory the agent also reads the lockout threshold (the domain policy, or the user's fine-grained password policy when the service account can read it) and caps the budget at the threshold minus 2 (at least 1). When `auth.cooldown` is not set, the cool-down is the directory's lockout duration if that is shorter than 15 minutes. `status` and `doctor` show the budget in force and warn when the policy cannot be read; on other directories set `auth.max_failures` below the lockout threshold yourself.

Use a dedicated, read-only directory account that is not an administrator.

The password-encryption key is created on first start as `bridge-hpke.key` beside the state file (owner-only, see below). Its public half goes to VerifyX with the heartbeat, over the agent's own HTTPS connection, never through the tunnel. Rotate it with `verifyx-agentd bridge key rotate`.

On Active Directory, a sign-in result that reveals account state (disabled, expired, password expired, must change password, outside logon hours or workstations) is reported with `password_verified: true`, because Active Directory returns those codes only for the right password (measured on Windows Server 2025; a locked account, code 775, is reported whatever the password and stays `false`). Set `ldap.trust_account_state_codes` to `false` to report all of them as not verified.

### Bridge endpoints

The bridge is a small HTTP server on the host's loopback address (`listen` in the bridge config, default `127.0.0.1:7391`). Nothing outside the host can open it: the only caller is your VerifyX tenant, whose requests arrive through the connector's outbound connection. The bridge turns each request into LDAP operations against your directory and answers in JSON. It has three routes; anything else is `404 not_found`.

| Method and path | What VerifyX uses it for | LDAP operations it performs |
| --- | --- | --- |
| `GET /v1/health` | The connection test and the health shown in the console | A bind as the service account |
| `POST /v1/search` | Looking up people and groups | A paged search as the service account, under your base DN |
| `POST /v1/verify-credentials` | Checking a user's password at sign-in | A search for the user as the service account, then a bind as that user on a separate connection, then a read of the user's attributes and groups |

There is no route that writes to the directory, and none that returns a password or a password hash.

**Every request must carry a request token.** `Authorization: Bearer <token>`, on all three routes including health. The token is a JWT signed with your tenant's token-signing key (ES256, type `verifyx-bridge+jwt`), checked against the keys published at `<issuer>/.well-known/jwks.json`. The bridge accepts it only when:

- `iss` equals the `issuer` in the bridge config, and `aud` holds `urn:verifyx:connector:<connector_id>` for this connector;
- it is fresh: a lifetime of at most 120 seconds, with 30 seconds of clock skew allowed;
- its `jti` has not been used before (a replayed request is refused);
- `htm` and `htu_path` equal the method and path of this request, and `body_sha256` equals the SHA-256 of the exact body, so a token for one request cannot be moved to another.

Anything else is `401 unauthorized`. A request with a query string is refused, and a body is limited to 1 MiB.

**`GET /v1/health`** answers `200` with:

```json
{ "status": "ok", "bridge_version": "0.1.0", "ldap": { "reachable": true, "tls": "ldaps", "server_name": "dc01.corp.example" } }
```

`status` is `degraded` and `reachable` is `false` when the directory cannot be reached. `tls` is `ldaps` or `starttls`.

**`POST /v1/search`** takes:

```json
{ "base_dn": "OU=Staff,DC=corp,DC=example", "scope": "sub", "filter": "(&(objectClass=user)(mail=a*))", "attributes": ["mail", "displayName"], "page_size": 100, "cookie": "" }
```

- `scope` is `base`, `one` or `sub`. `base_dn` is optional and must be your configured base DN or under it, in the same naming context.
- `filter` is a standard LDAP filter of at most 4096 characters and 256 terms.
- `attributes` holds at most 64 names, each on your allow-list (`ldap.allowed_attributes`); left out, the whole allow-list is returned.
- A page holds at most `max_page_size` entries (default 500, never more than 1000). Send the `cookie` from one answer to get the next page.

It answers `200` with the entries. Binary values such as `objectGUID` come base64-encoded, with the GUID also in its usual form:

```json
{ "entries": [ { "dn": "CN=Ada Lovelace,OU=Staff,DC=corp,DC=example", "attributes": { "mail": { "values": ["ada@corp.example"] }, "objectGUID": { "values": ["..."], "encoding": "base64", "uuid": "0f8fad5b-d9cb-469f-a165-70867728950e" } } } ], "cookie": "..." }
```

Errors: `400 invalid_request`, `409 cursor_busy`, `410 cursor_expired`, `422 result_too_large` (an answer over 4 MiB; ask for a smaller page), `502 directory_unavailable`, `503 too_many_cursors`.

**`POST /v1/verify-credentials`** takes the name the user typed and the password, encrypted to this agent's key:

```json
{ "login": "ada@corp.example", "login_attributes": ["userPrincipalName", "mail"], "password": { "kid": "...", "enc": "<base64url>", "ct": "<base64url>" }, "attributes": ["mail", "givenName"], "groups": "direct" }
```

- `login_attributes` and `attributes` are optional and must be subsets of what the bridge config allows. `groups` is `none`, `direct` (the default) or `nested`.
- `password` is an HPKE message (RFC 9180: X25519, HKDF-SHA256, ChaCha20-Poly1305). `kid` names the agent's current key, or the previous one during its grace period after a rotation.

A completed check always answers `200`, whatever the outcome:

```json
{ "result": "ok", "password_verified": true, "user": { "dn": "...", "object_guid": "...", "attributes": { "mail": { "values": ["ada@corp.example"] } } }, "groups": [ { "dn": "...", "object_guid": "...", "name": "Staff" } ], "directory": { "kind": "active_directory" } }
```

`result` is one of `ok`, `invalid_credentials`, `not_found`, `ambiguous` (the name matches more than one account; nobody is bound), `account_disabled`, `account_locked`, `password_expired`, `must_change_password`, `account_expired`, `logon_not_permitted`, `directory_unavailable` or `throttled` (with `retry_after_seconds`). `user` and `groups` are present only for `ok`. VerifyX shows the user a specific account state only when `password_verified` is `true`.

Errors: `400 invalid_request`, `429 rate_limited` (`auth.rate_per_minute`), `503 busy` (`auth.max_concurrent`), `503 not_configured` (no key or no login attributes).

Every error has the form `{"error": "<code>", "request_id": "..."}`. The reason behind a `400` or a `401` is written to the agent's log under the same `request_id`, not returned to the caller. These endpoints are separate from the agent's own [health endpoints](#health-endpoints) and [local admin console](#local-admin-console), which are for you on the host.

### Protecting the agent's files

The agent's secret files (the state file with the transport credential and agent credential, `bridge-hpke.key`, `status.token` and `console.token`) are written owner-only and atomically. On Linux that is mode 0600. On Windows the agent creates each file with a protected access list (nothing inherited from the folder) that gives full control only to SYSTEM, the Administrators group and the account the agent runs as, which also becomes the owner, so the files stay private even in a folder that `Users` can read. The agent refuses to load the state file or the key when anyone else can read or change it; `doctor` reports each file and the bind password file you provide, with the exact command to fix it, for example:

```powershell
icacls "C:\ProgramData\verifyx-agentd\state.json" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F *<agent account SID>:F /remove *S-1-5-32-545
```

If a key or state file was readable by others, restrict it and also rotate the key (`bridge key rotate`) or re-enroll, since it may already have been read.

Example bridge config (JSON; unknown fields are an error):

```json
{
  "issuer": "https://acme.verifyx.example",
  "connector_id": "conn_abc",
  "ldap": {
    "url": "ldaps://dc1.corp.example:636",
    "ca_file": "/etc/verifyx/ad-ca.pem",
    "bind_dn": "CN=svc-verifyx,OU=Service,DC=corp,DC=example",
    "bind_password_file": "/etc/verifyx/bind.pw",
    "base_dn": "DC=corp,DC=example",
    "trust_account_state_codes": true
  },
  "login_attributes": ["userPrincipalName", "sAMAccountName", "mail"],
  "user_filter": "(&(objectCategory=person)(objectClass=user))",
  "default_attributes": ["userPrincipalName", "sAMAccountName", "mail", "givenName", "sn", "displayName"],
  "group_name_attribute": "cn",
  "nested_group_limit": 500,
  "auth": {
    "max_failures": 5,
    "failure_window": "15m",
    "max_concurrent": 8,
    "rate_per_minute": 120
  },
  "hpke": { "previous_key_grace": "24h" }
}
```

`trust_account_state_codes` and everything after `ldap` are optional and shown with their defaults. `auth.cooldown` (default 15 minutes) is left out on purpose: when you set it, it is used as is; when you leave it out, it is shortened to the directory's lockout duration. For OpenLDAP and other directories without `objectCategory`, use a `user_filter` such as `(|(objectClass=inetOrgPerson)(objectClass=posixAccount))`; `nested` groups are then answered with direct groups. Login attributes must be on `ldap.allowed_attributes` and be one of `userPrincipalName`, `sAMAccountName`, `mail`, `uid` or `cn`.

## Build from source

Requires Go 1.26.11 or later.

```sh
git clone https://github.com/Tanver-Hasan/verifyx-agentd.git
cd verifyx-agentd
go test ./...
CGO_ENABLED=0 go build -trimpath -o verifyx-agentd ./cmd/verifyx-agentd
```

A source build does not include the connector transport. Put the release's `verifyx-transport` beside the binary you built, or pass its path with `--transport`.

Container image:

```sh
docker build -t verifyx-agentd .
```

## Verify a release

Releases are signed with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) keyless signing. The signer is this repository's release workflow, so no long-lived key exists.

```sh
# Image
cosign verify ghcr.io/tanver-hasan/verifyx-agentd:<version> \
  --certificate-identity https://github.com/Tanver-Hasan/verifyx-agentd/.github/workflows/release.yml@refs/tags/v<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# Archives: download the archive and SHA256SUMS + SHA256SUMS.sigstore.json from the release
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/Tanver-Hasan/verifyx-agentd/.github/workflows/release.yml@refs/tags/v<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS
```

On Windows, compare `Get-FileHash <file> -Algorithm SHA256` with the matching line in `SHA256SUMS`.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability, and [THREAT-MODEL.md](THREAT-MODEL.md) for the threats the agent defends against and the known gaps.

## Third-party components

The release archives and the container image include the connector transport, a third-party component distributed under its own licence. [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) names it, its version and its licence; the licence texts are in each archive's `licenses/` folder and in the image under `/licenses/`.

## License

[Apache License 2.0](LICENSE).
