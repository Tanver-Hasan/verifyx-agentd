# verifyx-agentd

`verifyx-agentd` is the VerifyX connector agent. You run it inside your own network. It lets a VerifyX tenant reach private services, such as an internal API or an Active Directory domain controller, without opening any inbound firewall port.

It is a small Go daemon that:

- runs the **connector transport** (`verifyx-transport`, shipped with the agent), which dials **out** to the VerifyX connector network;
- enrolls with the VerifyX control plane and sends a heartbeat with a small health report (overall state and reason codes, tunnel readiness, route and bridge counts, uptime, OS and architecture, clock skew), so the VerifyX console can show how the connector is doing. The report carries no paths, host names, directory data or error text;
- keeps the list of routes the control plane has declared for this connector, and empties it if that list is ever invalid or the connector is revoked;
- optionally runs a **directory bridge** (preview): a loopback-only HTTP server that turns a narrow, authenticated API into LDAP calls against your directory over LDAPS or StartTLS.

The source is public so that you can read exactly what runs in your network.

## Contents

- [How it works](#how-it-works)
- [Status](#status)
- [Install](#install) ([Windows](#install-on-windows), [Linux](#install-on-linux), [Docker](#quick-start-docker))
- [Network requirements](#network-requirements)
- [Command reference](#command-reference)
- [Environment variables](#environment-variables)
- [Files and ports](#files-and-ports)
- [Protecting the agent's files](#protecting-the-agents-files)
- [High availability](#high-availability)
- [Directory bridge (preview)](#directory-bridge-preview)
  - [Bridge configuration reference](#bridge-configuration-reference)
  - [Bridge endpoints](#bridge-endpoints)
  - [Sign-in result codes](#sign-in-result-codes)
- [Status and health reference](#status-and-health-reference)
- [Diagnostics](#diagnostics)
- [Troubleshooting](#troubleshooting)
- [Operations](#operations)
- [Not supported yet](#not-supported-yet)
- [Build from source](#build-from-source)
- [Verify a release](#verify-a-release)
- [Security](#security)
- [Third-party components](#third-party-components)
- [License](#license)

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
- sends a heartbeat with a small health report every 30 seconds, on its own HTTPS connection, so the console can show the connector as operational, degraded or down;
- fetches the list of routes the control plane has declared for this connector every 30 seconds, and empties its copy if the list is ever invalid or the connector is revoked;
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
| Archives for Linux (amd64, arm64; `.tar.gz`) and Windows (amd64; `.zip`), with `SHA256SUMS` and its signature bundle `SHA256SUMS.sigstore.json` | the [Releases](https://github.com/Tanver-Hasan/verifyx-agentd/releases) page |

Each archive holds one folder, `verifyx-agentd_<version>_<os>_<arch>/`, with everything the agent needs: `verifyx-agentd`, the connector transport `verifyx-transport` (`.exe` on Windows), `LICENSE`, `THIRD_PARTY_NOTICES` and the licences of the bundled components under `licenses/`. Keep `verifyx-transport` in the same folder as `verifyx-agentd`; the agent finds it there. There is nothing else to install.

In the container image the agent is `/usr/local/bin/verifyx-agentd` (the entry point), the transport is `/usr/local/libexec/verifyx-transport` (found through `VERIFYX_TRANSPORT`), the state file is `/state/state.json` on the `/state` volume, and the image runs as the distroless `nonroot` user.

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

2. **Unpack it into a folder of its own.** The archive holds one folder; copy its contents so that `verifyx-transport.exe` sits beside `verifyx-agentd.exe` in the install folder.

   ```powershell
   New-Item -ItemType Directory -Force "C:\Program Files\verifyx-agentd", "C:\ProgramData\verifyx-agentd" | Out-Null
   Expand-Archive .\verifyx-agentd_<version>_windows_amd64.zip -DestinationPath "$env:TEMP\verifyx-agentd" -Force
   Copy-Item "$env:TEMP\verifyx-agentd\verifyx-agentd_<version>_windows_amd64\*" "C:\Program Files\verifyx-agentd" -Recurse -Force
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

5. **For a directory, add the bridge config.** Save a config like the example under [Bridge configuration reference](#bridge-configuration-reference) as `C:\ProgramData\verifyx-agentd\bridge.json`, with `connector_id` set to the id the enroll step printed and `issuer` set to your tenant's issuer URL. Put the service account's password in `C:\ProgramData\verifyx-agentd\bind.pw` and restrict it:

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

2. **Unpack it and create an account for it.** `--strip-components=1` drops the archive's top folder, so `verifyx-transport` lands beside `verifyx-agentd` in `/opt/verifyx-agentd`.

   ```sh
   sudo useradd --system --home-dir /var/lib/verifyx-agentd --create-home --shell /usr/sbin/nologin verifyx-agentd
   sudo mkdir -p /opt/verifyx-agentd
   sudo tar -xzf verifyx-agentd_<version>_linux_<arch>.tar.gz -C /opt/verifyx-agentd --strip-components=1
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

5. **For a directory, add the bridge config.** Save a config like the example under [Bridge configuration reference](#bridge-configuration-reference) as `/etc/verifyx-agentd/bridge.json`, and the service account's password as `/etc/verifyx-agentd/bind.pw`, both owned by `verifyx-agentd` with mode `0600`. Then test it:

   ```sh
   sudo install -d -o verifyx-agentd -g verifyx-agentd -m 0700 /etc/verifyx-agentd
   # create bridge.json and bind.pw there, then:
   sudo chown verifyx-agentd:verifyx-agentd /etc/verifyx-agentd/bridge.json /etc/verifyx-agentd/bind.pw
   sudo chmod 0600 /etc/verifyx-agentd/bridge.json /etc/verifyx-agentd/bind.pw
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
- **Upgrade, move, rotate keys or uninstall:** see [Operations](#operations).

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

For a directory, mount the bridge config, the bind password file and the CA file read-only, and pass `--bridge-config` with the path inside the container (or set `VERIFYX_BRIDGE_CONFIG`). The bridge listens on the container's own loopback address, which is where the transport in the same container delivers requests.

`<version>` is a release version such as `0.1.0`. The enrollment code is shown once in the console. Enrollment codes start with `vxe_`; the agent sends one only to an `https://` control plane URL (plain `http://` is accepted only for a loopback address), stores the transport credential the control plane returns for it (never the code itself), and prints neither. Any other value is refused before anything is sent: a raw transport token copied from an older VerifyX console is no longer accepted, and the old `--token` and `--token-file` flags are gone. Agents already enrolled that way keep running; only a new enrollment needs a `vxe_` code.

**Enrollment is one-time.** The VerifyX control plane accepts a connector's enrollment code once. To enroll again (a new host, or a lost state volume), the tenant owner opens a re-enrollment window for the connector in the VerifyX console first. This is how the VerifyX service behaves; the agent does not enforce it.

### Windows notes

There is no Windows service yet; run the agent from a Scheduled Task (for example as `SYSTEM`, at startup). Keep its files in a folder of their own, such as `C:\ProgramData\verifyx-agentd`, and pass `--state C:\ProgramData\verifyx-agentd\state.json` (or set `VERIFYX_AGENTD_STATE`) to every command.

- Enroll from an elevated prompt or as the task's account. The agent writes the state file, `bridge-hpke.key`, `bridge-response.key`, `status.token` and `console.token` with an access list for SYSTEM, Administrators and the account that wrote them only, whatever the folder allows, so an administrator can enroll and a `SYSTEM` task can run it.
- Restrict the bind password file yourself, for example `icacls C:\ProgramData\verifyx-agentd\bind.pw /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F`.
- Run `verifyx-agentd doctor --state ... --bridge-config ...`: the `file_access:*` lines show who else can read each secret file and the `icacls` command that fixes it, and `ldap_lockout_policy` shows the domain's lockout threshold and the failure budget the bridge will use.
- A Scheduled Task does not keep the agent's log output. See [Logs](#logs) for a way to keep it in a file.

For a liveness probe, use `verifyx-agentd status --live` (exit 0 alive, 1 a loop is stuck, 2 not running) or `GET /healthz`. Use `GET /readyz` or `verifyx-agentd status` for readiness: they also fail on a control-plane, tunnel or directory problem, which a restart does not fix.

## Network requirements

Outbound only:

| Destination | Port | Used by |
| --- | --- | --- |
| Connector network endpoints `region1.v2.argotunnel.com` and `region2.v2.argotunnel.com` (and the addresses they resolve to) | UDP 7844 (QUIC, required) and TCP 7844 | the connector transport |
| The VerifyX control plane (for example `api.verify.tanver.xyz`) | TCP 443 (HTTPS) | enrollment, heartbeat, route sync |
| Your tenant's issuer (bridge only) | TCP 443 (HTTPS) | the directory bridge's key fetch |
| Your directory servers (bridge only) | TCP 636 for `ldaps://`, TCP 389 for `ldap://` with StartTLS (or the port in `ldap.url`) | the directory bridge |

The transport uses UDP 7844 (QUIC) and falls back to TCP 7844; allow both. `doctor` checks each endpoint. Its UDP check can only show that a socket opens and the name resolves; whether QUIC packets get through is seen at run time on the `tunnel` line of `status`.

The agent's HTTPS clients (enrollment, heartbeat, route sync, and the bridge's key fetch) use `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` (upper or lower case). `doctor` shows which proxy each destination uses (`proxy:control_plane`, `proxy:jwks`). LDAP connections never use a proxy. The same proxy variables are passed to the connector transport's environment.

A proxy that inspects TLS on these connections will break the agent.

## Command reference

```
verifyx-agentd <command> [flags]
```

Run any command with `--help` for its flags. Flags take one or two dashes (`-state` and `--state` are the same). Every command that takes `--state` uses, when it is not given, `VERIFYX_AGENTD_STATE`, else `~/.verifyx-agentd/state.json` in the home folder of the account that runs it. The files the agent keeps beside the state file (`routes.json`, `bridge-hpke.key`, `bridge-response.key`, `status.token`, `console.token`) are found from that path, so pass the same `--state` to every command.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Success. |
| 1 | The command ran and found a problem (an unhealthy agent, a failed check, a sign-in result other than `ok`), or it failed with an error printed on standard error. |
| 2 | Usage error, no running agent could be reached (`status`, `events`, `console url`), or a request the bridge's rules refuse before contacting the directory (`directory`). |

| Command | What it does |
| --- | --- |
| [`enroll`](#enroll) | Registers this host for a connector and writes the state file. |
| [`run`](#run) | Runs the agent: transport, heartbeat, route sync, status listener, and optionally the bridge and the local console. |
| [`status`](#status-1) | Shows the running agent's health. `--live` is the liveness probe. |
| [`doctor`](#doctor) | Runs the preflight checks. |
| [`bundle`](#bundle) | Writes a redacted support bundle. |
| [`diag`](#diag) | Tests every hop, explains the likely cause and writes one archive for support. Start here when something does not work. |
| [`console url`](#console-url) | Prints the local console's address and one-time sign-in code. |
| [`routes`](#routes) | Lists the route allow-list as last synced. |
| [`events`](#events) | Prints the running agent's recent events. |
| [`directory test`, `lookup`, `verify`](#directory-test-lookup-verify) | Tries the directory the way the bridge would. |
| [`bridge key show`, `rotate`](#bridge-key-show-rotate) | Shows or rotates the password-encryption key. |
| [`config show`](#config-show) | Prints the bridge configuration in force. |
| `version` | Prints `verifyx-agentd <version>`. `--version` and `-v` do the same. |

### enroll

Sends the enrollment code to the control plane (`POST <control plane>/connectors/enroll`, 60-second limit) and writes the state file owner-only. It prints the connector id and the state file's path, never a credential. Nothing is written when enrollment fails.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--code-file <path\|->` | none | Reads the enrollment code from a file, or from standard input with `-`. Trailing spaces and line breaks are removed; at most 64 KiB is read. |
| `--code <code>` | none | The enrollment code on the command line. It is visible in the process list; prefer `--code-file`. Give exactly one of `--code` and `--code-file`. |
| `--control-plane <url>` | `VERIFYX_CONTROL_PLANE` | The control plane's base URL. Required. Must be `https://` (`http://` only for a loopback address). |
| `--state <path>` | see above | Where to write the state file. An existing file is replaced. |

The code must start with `vxe_`: anything else, such as a raw transport token from an older console, is refused before any request with "Enrollment needs the one-time code from the console (vxe_…). Raw transport tokens are no longer accepted." and nothing is written.

The control plane's refusals are shown as fixed messages: the code was not accepted (wrong, used, replaced, expired, or the connector revoked); the connector cannot be enrolled now (open a re-enrollment window first); too many attempts; or the control plane requires HTTPS.

### run

Starts the connector transport, the heartbeat (every 30 s), route sync (at start, then every 30 s), the status listener, and, when configured, the directory bridge and the local admin console. It logs JSON lines on standard error. On SIGINT or SIGTERM it stops everything, waits up to 15 seconds for the bridge to finish, and exits 0. It exits 1 when the state file cannot be loaded, a listener cannot start, the bridge config is invalid or names another connector, the bridge key cannot be loaded, or the bridge or the transport supervisor fails.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--state <path>` | see above | The state file written by `enroll`. |
| `--transport <path>` | see below | The connector transport binary. |
| `--bridge-config <path>` | `VERIFYX_BRIDGE_CONFIG`, else off | The directory bridge config. Empty leaves the bridge off. |
| `--status-listen <addr>` | `127.0.0.1:7393` | Loopback address of the status listener. `""` turns it off (then `status`, `events`, `doctor`'s running-agent skew and the bundle's live sections cannot reach the agent). |
| `--tunnel-metrics <addr\|auto>` | `auto` | Loopback address the transport's metrics listener uses. `auto` picks a free `127.0.0.1` port at every start. |
| `--console-listen <addr>` | `VERIFYX_CONSOLE_LISTEN`, else off | Loopback address of the [local admin console](#local-admin-console), for example `127.0.0.1:7394`. |
| `--route-proxy-listen <addr>` | `VERIFYX_ROUTE_PROXY_LISTEN`, else off | Loopback address of the [route proxy](#route-proxy), for example `127.0.0.1:7395`, which checks every forwarded request against the route allow-list. |
| `--route-proxy-max-age <duration>` | `VERIFYX_ROUTE_PROXY_MAX_AGE`, else `10m` | How long the route proxy keeps forwarding on a route list that VerifyX has not confirmed (`1m` to `24h`). |
| `--log-level <level>` | `VERIFYX_LOG_LEVEL`, else `info` | `debug`, `info`, `warn` (or `warning`) or `error`. `debug` also logs the transport's raw output and keeps the last 300 lines for the support bundle's `debug/` section. |

The transport binary is looked for in this order: `--transport`; `VERIFYX_TRANSPORT`; `verifyx-transport` (`verifyx-transport.exe` on Windows) in the same folder as `verifyx-agentd`; `verifyx-transport` on `PATH`. `doctor` shows which one was used. The transport is started with its credential in its environment only (never on its command line), receives only an allow-listed set of environment variables, and is restarted when it exits, waiting 1 second after the first exit and doubling up to 5 minutes. On Linux and Windows the operating system stops the transport if the agent dies.

Listeners that would bind to a non-loopback address are refused at start. If another agent already answers on the same state folder's status listener, `run` logs `agentd_previous_agent_running`; if the previous agent was killed without a clean stop, it logs `agentd_previous_agent_unclean`.

### status

Reads the running agent's status listener, using `status.token` beside the state file, so run it as an account that can read that folder.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--state <path>` | see above | Locates `status.token`. |
| `--json` | off | Prints the full snapshot as JSON (see [The status snapshot](#the-status-snapshot)). |
| `--live` | off | Liveness only: prints `alive`, or `not alive: a loop is stuck (<loops>)`. |

The text output has one line each for `overall`, `agent`, `tunnel`, `heartbeat`, `routes`, and, with the bridge, `bridge`, `bridge key`, `sign-ins` and `lockout` (and `attributes` when never-returned names were dropped from the allow-list), followed by a "next steps" block that explains every reason code (see [Reason codes](#reason-codes)).

| Exit | Without `--live` | With `--live` |
| --- | --- | --- |
| 0 | overall is `ok` | the agent answers and its loops are ticking |
| 1 | overall is `degraded` or `down` | a loop is stuck (restart the agent) |
| 2 | no running agent can be reached | no running agent can be reached |

A control-plane, tunnel or directory outage does not fail `--live`, because a restart would not fix it.

### doctor

Runs the [preflight checks](#doctor-checks) and prints one line per check: name, `ok`, `WARN`, `FAIL` or `SKIP`, and a short detail, plus a hint for anything not `ok`. A check that depends on a failed one is skipped. It works before enrollment (pass `--control-plane`) and while the agent runs.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--state <path>` | see above | Only the connector id and control plane URL are read from it, never a credential. Also locates the files whose permissions are checked. |
| `--control-plane <url>` | the enrolled one, else `VERIFYX_CONTROL_PLANE` | Control plane to check. Without one, its checks are skipped. |
| `--bridge-config <path>` | `VERIFYX_BRIDGE_CONFIG` | Adds the bridge checks. It reads the bind password and binds as the service account. |
| `--transport <path>` | as `run` finds it | Transport binary to check. |
| `--json` | off | Prints `{"checks": [...], "ok": true\|false}` with full details, including endpoint host names and paths. |
| `--verbose` | off | Shows endpoint host names and paths in the text output. |

Exits 0 when no check failed (warnings and skipped checks do not count), 1 otherwise.

### bundle

Writes a support bundle zip (mode 0600) and prints its path. See [Support bundle](#support-bundle) for its contents. It never reads the transport credential, the agent credential or the bind password.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--output <file.zip>` | `verifyx-agentd-support-<UTC time>.zip` in the current folder | Where to write it. |
| `--force` | off | Overwrite an existing file. Without it an existing file is an error. |
| `--state <path>` | see above | Only the connector id and control plane URL are read. |
| `--bridge-config <path>` | `VERIFYX_BRIDGE_CONFIG` | Includes the redacted bridge config and the bridge checks that need no password. |
| `--transport <path>` | as `run` finds it | Transport whose version is recorded. |

### diag

Tests every hop the agent depends on, prints a checklist as each step finishes, and writes one archive for support. See [Diagnostics](#diagnostics). It needs no running agent (it uses one when it finds it), takes about 30 to 60 seconds, and exits 0 when no check failed, 1 when one failed, 2 on a usage or file error.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--output <file.zip>` | `verifyx-agentd-diag-<UTC time>.zip` in the current folder | Where to write the archive (owner-only). |
| `--force` | off | Overwrite an existing file. Without it an existing file is an error (exit 2). |
| `--state <path>` | see above | Only the connector id and control plane URL are read. Without a state file, diag reports "not enrolled" and still runs. |
| `--bridge-config <path>` | `VERIFYX_BRIDGE_CONFIG` | Adds the issuer and directory tests, including a bind as the service account (as `doctor` does), and the redacted config. |
| `--transport <path>` | as `run` finds it | Transport to check and fingerprint. |
| `--json` | off | Prints a machine-readable summary (with the archive's path, size and file list) instead of the checklist. |
| `--quick` | off | Skips the path test (repeated connections to each destination). |
| `--no-directory` | off | Skips every directory test, including the bind. |
| `--duration <d>` | `15s` | Live capture window when an agent runs (1 to 60 seconds). |

### console url

Prints the [local admin console](#local-admin-console)'s address and its current one-time sign-in code, read from `console.token` beside the state file. Flag: `--state <path>`. Exits 2 when the console is not running or the file cannot be read.

### routes

Lists the route allow-list as last synced, from `routes.json` beside the state file: name, kind (`agent` or `first_party`), upstream, and the allowed methods and paths (`all` when not restricted). It works whether or not the agent is running.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--state <path>` | see above | Locates `routes.json`. |
| `--json` | off | Prints `{"routes": [...], "readable": true\|false}`. |

Exits 1 when `routes.json` exists but cannot be read; the running agent then denies all routes until the next successful sync. The last sync time and the fail-closed state are on the `routes` line of `status`.

### events

Prints the running agent's recent events (the last 500), newest first, through the status listener.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--state <path>` | see above | Locates `status.token`. |
| `--level <level>` | all | Only `debug`, `info`, `warn` or `error`. |
| `--event <text>` | all | Only events whose name contains this text, for example `bridge`. |
| `--json` | off | One JSON object per line. |

Events keep only an allow-listed set of fields (codes, counts, durations, states); error text, DNs, filters and credentials are never stored. Exits 2 when no running agent can be reached.

### directory test, lookup, verify

These run in their own process from the bridge config, with the same rules and the same service account as the bridge, and print to your terminal only. They read the bind password. `--bridge-config` (or `VERIFYX_BRIDGE_CONFIG`) is required. Each has a 60-second limit.

| Command | Flags | What it does |
| --- | --- | --- |
| `directory test` | `--filter <filter>` (default `(objectClass=*)`), `--scope base\|one\|sub` (default `sub`) | Runs one search at the base DN (one page of at most 100 entries, or `max_page_size` if smaller) and prints the count and the first 5 entries with their allow-listed attributes. |
| `directory lookup` | `--attribute <name>`, `--value <login>` | Looks up one user by a sign-in attribute (`sAMAccountName`, `userPrincipalName`, `mail`, `uid` or `cn`, if on `ldap.allowed_attributes`; value at most 256 bytes) and prints the attributes the bridge would return. Says so when more than one entry matches. |
| `directory verify` | `--login <value>` (required), `--password-file <path\|->`, `--groups none\|direct\|nested` (default `direct`), `--attributes a,b` (default `default_attributes`), `--json` | Checks a password the way a VerifyX sign-in would: finds the user, binds as them, and prints the [result code](#sign-in-result-codes), whether the password was verified, the directory kind, and for `ok` the user's DN, GUID, attributes and groups. `--json` prints the bridge's wire format. |

**`directory verify` performs a real bind, so a wrong password counts toward the account's lockout policy** (a smart-card-only Active Directory account is the exception: it is never bound). It runs outside the running agent, so the agent's failure throttle does not see it. Without `--password-file` it prompts for the password without echo; when standard input is not a terminal, pass `--password-file -`. A password file is read up to its first line break.

Exit codes: 0 for a result (`test`, `lookup`) or for `ok` (`verify`); 1 for a directory error, or any `verify` result other than `ok`; 2 for a usage error or a request the bridge's rules refuse (printed as `refused: <reason>`, for example `filter_attribute_not_allowed` or `lookup_attribute_not_allowed`).

### bridge key show, rotate

Shows or replaces the bridge's password-encryption key (`bridge-hpke.key`) and its response-signing key (`bridge-response.key`), both beside the state file. `rotate` always rotates both. Neither command prints a private key.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--state <path>` | see above | Locates `bridge-hpke.key` and `bridge-response.key`. |
| `--bridge-config <path>` | `VERIFYX_BRIDGE_CONFIG` | Read for `hpke.previous_key_grace` only, which applies to both keys (no password is read). |
| `--json` | off | `show` only: prints `{"bridge_keys": [...], "bridge_response_keys": [...]}` as the heartbeat sends them (`bridge_response_keys` is left out while there is no response key). |

`show` prints, for the current key and any previous key in its grace period, the key id (`kid`), the suite (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305), the public key, the creation time and, for the previous key, when it stops working. It fails when no key exists yet. It then prints the response-signing key the same way (key id, ES256 on P-256, the public coordinates `x` and `y`, the creation time and, for the previous key, until when it stays published), or `none yet` when the agent has not started with the bridge since response signing was added.

`rotate` creates a new current key; the old current key becomes the previous key until `hpke.previous_key_grace` (24 h by default) has passed, replacing any older previous key. The response-signing key rotates with it: the old key stays published for the same grace period and keeps signing until VerifyX confirms the new key in a heartbeat answer (normally within 30 s); from then on only the new key signs. A running agent picks the new key up and publishes it with its next heartbeat (within 30 s). Pass the same `--bridge-config` the agent uses: these commands remove a previous key whose grace period has passed, measured with the grace they are given (24 h without a config).

`rotate` reads and checks both key files (owner-only, valid) before it writes either, so a key file it refuses leaves both keys unchanged (`nothing was rotated: ...`). Both new keys get the same creation time. If the response-signing key cannot be written after the password-encryption key was, the command says so and exits non-zero; fix the cause and run `rotate` again: a run that finds the password-encryption key rotated within its grace period and the response-signing key older than it (or missing) rotates only the response-signing key, so the previous password-encryption key is kept for its grace period.

### config show

Prints the state file's path and the bridge configuration in force, with defaults filled in. The bind DN is shown only as `set` or `not set`; the bind password only as where it comes from (`file` or `environment variable <NAME>`), and it is never read.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--bridge-config <path>` | `VERIFYX_BRIDGE_CONFIG` | Without one, prints `none (bridge off)`. |
| `--state <path>` | see above | Shown, and used to locate the key file. |

### Health endpoints

`run` starts a status listener on `127.0.0.1:7393` (change it with `--status-listen`; an empty value turns it off). It never listens on another interface. Every request must use a `Host` header of exactly `127.0.0.1:<port>`, `[::1]:<port>` or `localhost:<port>`; only `GET` is allowed; answers are `Cache-Control: no-store` with no CORS headers.

| Endpoint | Auth | Answer |
| --- | --- | --- |
| `GET /healthz` | none | Liveness: 200 `ok` while the process is up and its loops tick, 503 `unavailable` when one is stuck. No detail in the body. |
| `GET /readyz` | none | Readiness: 200 when the overall state is `ok`, otherwise 503. The body holds only `{"state": ..., "reasons": [...]}`. |
| `GET /status`, `GET /events` | token | The full snapshot and recent events. `verifyx-agentd status` reads the token from `status.token` beside the state file, so only an account that can read the state directory can query it. |
| `GET /debug/transport` | token | The transport's raw output lines, kept only at `--log-level debug`. |

The token is 256 random bits, new at every start. A loop counts as stuck when it has not ticked for 4 of its intervals: 60 s for the transport supervisor, 120 s for the heartbeat and for route sync.

The agent also gives the connector transport a loopback metrics address (a free port by default; set one with `--tunnel-metrics 127.0.0.1:<port>`) and reads the transport's `/ready` endpoint every 15 seconds. That is how `status` knows whether the tunnel has an edge connection.

### Local admin console

`run --console-listen 127.0.0.1:7394` (or `VERIFYX_CONSOLE_LISTEN`) starts a small web console on that loopback address. It is off by default. Its screens, in the order of its sidebar:

| Screen | What it shows | Command-line equivalent |
| --- | --- | --- |
| Overview | One verdict that names the failing hop (VerifyX control plane, connector network, signing keys, directory server, service account, this host's clock) with the next step; uptime, connections, sign-ins since start, last successful sign-in; version, OS, host name, process id | `status` |
| Connection | Transport state, connections, restarts, last exit, current backoff; heartbeat times, round-trip time and its recent history, failures, last HTTP status, clock skew, health report answer; which proxy each destination uses; connect and disconnect history | `status`, `status --json`, `events --event transport` |
| Directory (bridge on) | Server, TLS, directory type, naming contexts, reachability, certificate expiry, service account bind result, the lockout policy in force, the test query and the user lookup with its steps | `status`, `directory test`, `directory lookup`, `doctor` |
| Sign-in activity (bridge on) | Results by cause, median, 95th percentile and longest check time, checks in progress, users paused by the failure limit (a count, never who), request authorisation by reason | `status`, `status --json` |
| Synced from VerifyX | The routes as received (with grant scopes and VPC type), sync state and Sync now, the last health report sent and VerifyX's answer, and which settings live on this host and which in VerifyX | `routes`, `status` |
| Keys (bridge on) | The password-encryption key (kid, age, previous key and its grace), how to rotate it, and the request-signing key ids fetched from VerifyX | `bridge key show`, `status --json` |
| Diagnostics | The `doctor` checks with status, time, summary and what to do | `doctor` |
| Events | Recent events by level and name, with request ids to match VerifyX's logs | `events` |
| Support | What each file of the support bundle holds, and the download | `bundle` |
| Configuration | The configuration in force, grouped (agent, bridge, directory, sign-in limits, key settings) | `config show` |

To sign in, run `verifyx-agentd console url` as an account that can read the agent's state directory. It prints the address and a one-time code. Enter the code on the sign-in page. Each code works once; a new one is written for the next sign-in, and all sessions end when the agent restarts. To reach the console from another machine, forward the port over SSH (`ssh -L 7394:127.0.0.1:7394 <host>`) and open `http://127.0.0.1:7394/`.

The console needs no JavaScript and loads nothing from the network: its pages, charts and two stylesheets (the VerifyX design system's, and its own) are built into the agent. It follows the browser's light or dark setting and needs a current browser (Edge, Chrome, Firefox or Safari). It is read-only: it cannot change the configuration, never asks for a user's password, and never shows a token, a password or the bind DN.

## Environment variables

| Variable | Meaning | Default | Read by |
| --- | --- | --- | --- |
| `VERIFYX_AGENTD_STATE` | Path of the state file; the agent's other files live beside it. | `~/.verifyx-agentd/state.json`; `/state/state.json` in the container image | every command with `--state` |
| `VERIFYX_CONTROL_PLANE` | Control plane base URL. | none | `enroll` (default of `--control-plane`); `doctor` (when neither the flag nor a state file gives one) |
| `VERIFYX_TRANSPORT` | Path of the connector transport binary (same as `--transport`). | `verifyx-transport` beside the agent; `/usr/local/libexec/verifyx-transport` in the image | `run`, `doctor`, `bundle` |
| `VERIFYX_BRIDGE_CONFIG` | Path of the directory bridge config (same as `--bridge-config`). | none (bridge off) | `run`, `doctor`, `bundle`, `directory`, `bridge key`, `config show` |
| `VERIFYX_CONSOLE_LISTEN` | Loopback address of the local admin console (same as `--console-listen`). | none (console off) | `run` |
| `VERIFYX_ROUTE_PROXY_LISTEN` | Loopback address of the route proxy (same as `--route-proxy-listen`). | none (proxy off) | `run` |
| `VERIFYX_ROUTE_PROXY_MAX_AGE` | Maximum age of an unconfirmed route list (same as `--route-proxy-max-age`). | `10m` | `run` |
| `VERIFYX_LOG_LEVEL` | `debug`, `info`, `warn` or `error` (same as `--log-level`). | `info` | `run` |
| The name in `ldap.bind_password_env` | The service account's password, when the bridge config names a variable instead of a file. The agent removes it from its own environment as soon as it is read, and it never reaches the transport. | none | `run`, `doctor --bridge-config`, `directory` (not `bundle`, `config show` or `bridge key`, which never read the password) |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` (and lower case) | Proxy for the agent's HTTPS clients: enrollment, heartbeat, route sync, the bridge's key fetch and `doctor`'s HTTPS checks. Never used for LDAP. Also passed to the transport. | direct | `enroll`, `run`, `doctor` |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | Standard locations of trusted CA certificates on Linux, for the HTTPS clients and for LDAP when `ldap.ca_file` is not set. Also passed to the transport. | system default | all HTTPS and LDAP clients |
| `TUNNEL_*` | Passed to the connector transport unchanged, except its credential variable, which the agent always sets itself. The agent's own `--metrics` setting takes precedence. Leave these unset unless support asks. | none | the transport |

The transport receives only an allow-list of the agent's environment: the variables above that are marked as passed to it, plus `PATH`, `HOME`, `USER`, `LOGNAME`, `TMPDIR`, `TZ`, `LANG`, `LC_ALL` and `NO_AUTOUPDATE`, and on Windows the usual system variables (`SystemRoot`, `TEMP`, `ProgramData`, `USERPROFILE` and similar). Nothing else, such as a bind password variable or cloud credentials, reaches it.

`bundle` records whether each of `VERIFYX_AGENTD_STATE`, `VERIFYX_TRANSPORT`, `VERIFYX_BRIDGE_CONFIG`, `VERIFYX_CONTROL_PLANE`, the proxy variables, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `TUNNEL_METRICS`, `TUNNEL_LOGLEVEL` and `TUNNEL_TRANSPORT_PROTOCOL` is set, never their values.

## Files and ports

### Files

"Beside the state file" means in the same folder as the state file. Owner-only means mode 0600 on Linux, and on Windows an access list that grants access only to SYSTEM, Administrators and the agent's account (see [Protecting the agent's files](#protecting-the-agents-files)).

| File | Location | Created by | Holds | Permissions | When they are wrong |
| --- | --- | --- | --- | --- | --- |
| State file (`state.json`) | `--state`, `VERIFYX_AGENTD_STATE`, or `~/.verifyx-agentd/state.json` | `enroll` | Connector id, control plane URL, the transport credential and the agent credential | Owner-only, written atomically; the folder is created with mode 0700 | `run` refuses to start and names the command that fixes it. Restrict the file, and re-enroll if someone may have read it. |
| `routes.json` | Beside the state file | `run`, at every successful route sync | The route allow-list (no secrets) | Mode 0600 on Linux | Unreadable or invalid: the agent denies all routes until the next sync; `routes` exits 1. |
| `routes.json.fail-closed` | Beside the state file | `run`, when the control plane revokes the connector (401, 403, 404) or sends an invalid route list; removed at the next successful sync | The fail-closed reason (no secrets) | Mode 0600 on Linux | Present: the agent keeps denying all routes after a restart until the next successful sync. |
| `bridge-hpke.key` | Beside the state file | `run` with a bridge config (first start), or `bridge key rotate` | The bridge's password-encryption private keys (current and previous) | Owner-only | `run` and `bridge key` refuse it. Restrict it, then run `bridge key rotate`. |
| `bridge-account-ref.key` | Beside the state file | `run` with a bridge config (first start) | A random key that turns an account's immutable id into the opaque `account_ref` VerifyX uses to count failed sign-ins per account | Owner-only | `run` refuses it. Restrict it; if others may have read it, delete it (a new key is made at the next start, and failure counts start over). |
| `bridge-response.key` | Beside the state file | `run` with a bridge config (first start), or `bridge key rotate` | The bridge's response-signing private keys (current and, during its grace period, the previous one, which signs only until VerifyX confirms the new key) | Owner-only | `run` and `bridge key` refuse it. Restrict it, then run `bridge key rotate`. |
| `status.token` | Beside the state file | `run`, at every start, while the status listener is on; removed on a clean stop | The status listener's address and a random token | Owner-only | Only accounts that can read it can use `status`, `events`, `doctor`'s skew reading and `bundle`'s live sections. A file left behind after a crash is reported and replaced at the next start. |
| `console.token` | Beside the state file | `run` with `--console-listen`; removed on a clean stop | The console's address and its current one-time sign-in code | Owner-only | Only accounts that can read it can sign in to the console. |
| Bridge config | `--bridge-config` or `VERIFYX_BRIDGE_CONFIG` | You | The [bridge configuration](#bridge-configuration-reference) (JSON, at most 1 MiB) | Not checked by the agent; keep it writable by administrators only | An invalid file stops `run`. |
| Bind password file | `ldap.bind_password_file` | You | The service account's password, at most 4096 bytes; trailing line breaks are removed | Not enforced; `doctor` warns (`file_access:bind_password_file`) and prints the fix. Make it readable by the agent's account only. | A missing, empty or oversized file stops `run`. |
| Directory CA file | `ldap.ca_file` | You | PEM certificates the directory's certificate must chain to | Not checked | A file with no PEM certificate stops `run`. |
| Support bundle | `bundle --output`, else the current folder | `bundle` | See [Support bundle](#support-bundle) | Mode 0600 | |

Relative paths inside the bridge config (`ca_file`, `bind_password_file`) are resolved against the agent's working directory; use absolute paths. While writing an owner-only file the agent briefly creates `<file>.tmp` beside it.

The agent writes no log file: logs go to standard error (see [Logs](#logs)).

### Listeners

Every listener is checked at start to be on a loopback address (`127.0.0.0/8`, `::1` or `localhost`); anything else stops `run`.

| Listener | Default | On when | Change it with |
| --- | --- | --- | --- |
| Directory bridge | `127.0.0.1:7391` | a bridge config is given | `listen` in the bridge config. The route declared for the bridge in VerifyX must point at the same address; `verifyx-agentd routes` shows its upstream. |
| Status listener | `127.0.0.1:7393` | always (default) | `--status-listen`; `""` turns it off |
| Local admin console | off; `127.0.0.1:7394` in the examples | `--console-listen` or `VERIFYX_CONSOLE_LISTEN` is set | the same flag or variable |
| Transport metrics | a free `127.0.0.1` port, new at each start | always | `--tunnel-metrics 127.0.0.1:<port>` |
| Route proxy | off; `127.0.0.1:7395` in the examples | `--route-proxy-listen` or `VERIFYX_ROUTE_PROXY_LISTEN` is set | the same flag or variable |

### Route proxy

`run --route-proxy-listen 127.0.0.1:7395` puts the agent in the data path. The connector transport forwards each route to this loopback address, with the Host header set to the route's upstream `host:port`. The proxy forwards a request only when a route in the allow-list has that scheme, host and port, and only to that upstream. Anything else gets `403`. The directory bridge's route is checked like any other.

It refuses every request (`403`) when there is no route list yet, when the list was emptied (revoked, invalid or unreadable), or when VerifyX has not confirmed the list for longer than `--route-proxy-max-age` (10 minutes by default; route syncs run every 30 seconds). Redirects are passed back and never followed. Hop-by-hop and `Proxy-*` headers are removed in both directions. WebSocket and other upgrades are refused. TLS to an `https` upstream is always verified against the system's trusted roots. `status` shows a `route proxy` line, and the overview of the console shows it under *Route enforcement*.

The proxy is off by default, and nothing changes until VerifyX registers the proxy's address as each route's target.

### Outbound connections

| Destination | Port | Protocol | From | Proxy |
| --- | --- | --- | --- | --- |
| Connector network endpoints (see [Network requirements](#network-requirements)) | 7844 | UDP (QUIC) and TCP | the transport | no |
| Control plane `POST /connectors/enroll` | 443 | HTTPS, 30 s timeout | `enroll` | yes |
| Control plane `POST /connectors/<id>/heartbeat` | 443 | HTTPS every 30 s, 15 s timeout | `run` | yes |
| Control plane `GET /connectors/<id>/routes` | 443 | HTTPS every 30 s, 15 s timeout | `run` | yes |
| Tenant issuer `<issuer>/.well-known/jwks.json` | 443 (or the issuer URL's port) | HTTPS | the bridge, `doctor` | yes |
| Directory servers | 636 (`ldaps://`) or 389 (`ldap://` with StartTLS), or the port in `ldap.url` | LDAP over TLS 1.2 or later | the bridge, `doctor`, `directory` | never |

## Protecting the agent's files

The agent's secret files (the state file with the transport credential and agent credential, `bridge-hpke.key`, `bridge-account-ref.key`, `bridge-response.key`, `status.token` and `console.token`) are written owner-only and atomically. On Linux that is mode 0600. On Windows the agent creates each file with a protected access list (nothing inherited from the folder) that gives full control only to SYSTEM, the Administrators group and the account the agent runs as, which also becomes the owner, so the files stay private even in a folder that `Users` can read. The agent refuses to load the state file or the key when anyone else can read or change it; `doctor` reports each file and the bind password file you provide, with the exact command to fix it, for example:

```powershell
icacls "C:\ProgramData\verifyx-agentd\state.json" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F *<agent account SID>:F /remove *S-1-5-32-545
```

```sh
chmod 600 /var/lib/verifyx-agentd/state.json
```

The agent never loosens or repairs a file's permissions itself. If a key or state file was readable by others, restrict it and also rotate the key (`bridge key rotate`) or re-enroll, since it may already have been read.

## High availability

What keeps one agent available:

- **Restarts.** If the transport stops, the agent starts it again, waiting a little longer after each failure (1 second, doubling up to 5 minutes). If the agent itself stops, the service manager starts it again (`Restart=always` under systemd, the restart settings of the Scheduled Task on Windows, `--restart unless-stopped` under Docker). The transport never outlives the agent on Linux and Windows.
- **Several tunnel connections.** The transport can hold more than one connection to the connector network at once; `status` shows how many are up (`tunnel.connections`).
- **Nothing to lose on the host.** The agent keeps no queue and no user data. After a restart it reads its state file, reconnects, fetches its routes and is ready, usually within seconds.
- **No inbound dependency.** There is no load balancer, public address or inbound firewall rule to keep available.

What takes it down is the host, or the host's path to your directory. Plan for those:

- **Point the bridge at more than one directory server.** Use a name that resolves to several domain controllers or LDAP servers rather than one machine's name, with a certificate that covers the name you use.
- **Watch it.** Probe `GET /healthz` and `GET /readyz` (see [Health endpoints](#health-endpoints)) from your monitoring, and alert on a connector that is not Operational in the VerifyX console.
- **Use more than one connector for a directory** (below).

### Several connectors for one directory

The VerifyX service lets a directory use up to 20 connectors: one primary and up to 19 additional ones.

- Each connector is a separately enrolled agent on its own host, with its own credentials and its own password-encryption key.
- All healthy connectors share the directory's sign-ins. One user's sign-ins stay on one agent while that agent is healthy. If an agent is unreachable, sign-ins move to the next one.
- Set each agent up with the same directory settings: the same `ldap`, sign-in, `auth` and `hpke` settings in its bridge config, with only `connector_id` different.
- Add a connector in the VerifyX console under the directory's Connectors, then install and enroll an agent for it as under [Install](#install), and add its bridge config.
- Put the agents on hosts that fail independently of each other (different hypervisors, sites or network paths to the directory).

Each agent counts failed sign-ins on its own (see [`auth`](#auth-sign-in-limits)). When a user's sign-ins move to another agent, that agent starts its own count.

### One agent per connector

**Running two agents for the same connector at once is not supported.** A connector has one enrolled agent. Do not copy the state file or `bridge-hpke.key` to a second host to run both: each agent would keep its own record of used request tokens, its own count of failed sign-ins (so together they could pass your directory's lockout threshold), and its own open searches (so a second page could reach the agent that does not hold it), and the console would show whichever reported last. Use several connectors instead, as above.

### Single-connector setup: a standby host

If a directory uses only one connector, you can keep a standby host. Install the agent on a second host and leave it stopped, with the bridge config, the bind password file and your directory's certificate in place. When the first host is lost, an owner opens a re-enrollment window for the connector in the VerifyX console, reveals a new code, and you enroll and start the standby. The old host's credentials stop working when the standby enrolls. A new password-encryption key is created and sent to VerifyX with the first heartbeat; sign-in resumes once it has arrived. Sign-ins fail until then, so several connectors are the better choice when you can run them.

## Directory bridge (preview)

Off unless you pass a bridge config. When on, it:

- listens on a loopback address only;
- accepts only requests carrying a short-lived token signed by your VerifyX tenant, verified against the tenant's published keys, bound to this connector and to the exact request;
- connects to your directory with LDAPS, or with LDAP followed immediately by StartTLS. There is no cleartext mode and no option to skip certificate checks;
- searches only under the base DN you configure, and only in the naming context that holds it (on Active Directory a base such as `CN=Configuration,<your base>` or `DC=DomainDnsZones,<your base>` is refused even though it is spelled under it), and returns only attributes on your allow-list;
- never returns, or lets a filter test, a password or other secret-bearing attribute, even one on your allow-list (see [Never returned](#never-returned));
- checks sign-in passwords (`POST /v1/verify-credentials`): VerifyX encrypts each password to a key that only this agent holds (HPKE, RFC 9180), so the tunnel and the connector transport never see it. The agent finds the user with the service account, binds as that user over TLS, and returns a result code, the user's allowed attributes and groups.
- stops forwarding wrong passwords before your directory locks the account: after the failure budget is used up within `auth.failure_window` it pauses that user without contacting the directory, and refuses even the right password until the cool-down ends. The budget is `auth.max_failures`; on Active Directory the agent also reads the lockout threshold (the domain policy, or the user's fine-grained password policy when the service account can read it) and caps the budget at the threshold minus 2 (at least 1). When `auth.cooldown` is not set, the cool-down is the directory's lockout duration if that is shorter than 15 minutes (at least 1 minute). `status` and `doctor` show the budget in force and warn when the policy cannot be read; on other directories set `auth.max_failures` below the lockout threshold yourself.

Use a dedicated, read-only directory account that is not an administrator.

The password-encryption key is created on first start as `bridge-hpke.key` beside the state file (owner-only, see [Protecting the agent's files](#protecting-the-agents-files)). Its public half goes to VerifyX with the heartbeat, over the agent's own HTTPS connection, never through the tunnel. Rotate it with `verifyx-agentd bridge key rotate`.

The bridge signs every answer to an authenticated request (header `VerifyX-Bridge-Signature`, ES256), so VerifyX can tell this agent's answers from forged or altered ones. The signing key is created on first start as `bridge-response.key` beside the state file (owner-only), its public half goes to VerifyX with the heartbeat in the same way, and `verifyx-agentd bridge key rotate` rotates it together with the password-encryption key.

On Active Directory, a sign-in result that reveals account state (disabled, expired, password expired, must change password, outside logon hours or workstations) is reported with `password_verified: true`, because Active Directory returns those codes only for the right password (measured on Windows Server 2025; a locked account, code 775, is reported whatever the password and stays `false`). Set `ldap.trust_account_state_codes` to `false` to report all of them as not verified.

The bridge reads its config, the bind password and the CA file once, when the agent starts. Restart the agent after changing any of them.

### Bridge configuration reference

The config is one JSON object. Unknown fields, trailing data after the object, and files larger than 1 MiB are refused. A value left out, or a number set to `0`, takes its default. Durations are strings such as `"90s"`, `"15m"` or `"1h30m"`.

Example for Active Directory, with every optional field shown at its default (except `ldap.ca_file`, which has none):

```json
{
  "listen": "127.0.0.1:7391",
  "issuer": "https://acme.verifyx.example",
  "connector_id": "conn_abc",
  "max_page_size": 500,
  "timeouts": { "dial": "5s", "tls_handshake": "5s", "operation": "15s" },
  "ldap": {
    "url": "ldaps://dc1.corp.example:636",
    "ca_file": "/etc/verifyx-agentd/ad-ca.pem",
    "bind_dn": "CN=svc-verifyx,OU=Service,DC=corp,DC=example",
    "bind_password_file": "/etc/verifyx-agentd/bind.pw",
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

`auth.cooldown` (default 15 minutes) is left out on purpose: when you set it, it is used as is; when you leave it out, it is shortened to the directory's lockout duration. `ldap.allowed_attributes` is left out, so the Active Directory default list applies.

Example for OpenLDAP or another LDAP directory, with StartTLS and the password in an environment variable:

```json
{
  "issuer": "https://acme.verifyx.example",
  "connector_id": "conn_abc",
  "ldap": {
    "url": "ldap://ldap.corp.example:389",
    "start_tls": true,
    "ca_file": "/etc/verifyx-agentd/ldap-ca.pem",
    "bind_dn": "cn=verifyx,ou=services,dc=corp,dc=example",
    "bind_password_env": "VERIFYX_BIND_PASSWORD",
    "base_dn": "dc=corp,dc=example",
    "allowed_attributes": ["uid", "mail", "cn", "givenName", "sn", "displayName", "memberOf", "objectClass", "entryUUID"]
  },
  "login_attributes": ["uid", "mail"],
  "user_filter": "(|(objectClass=inetOrgPerson)(objectClass=posixAccount))",
  "default_attributes": ["uid", "mail", "givenName", "sn", "displayName"],
  "auth": { "max_failures": 3 }
}
```

#### Top level

| Field | Type | Required | Default | Allowed values | Meaning |
| --- | --- | --- | --- | --- | --- |
| `listen` | string | no | `127.0.0.1:7391` | loopback `host:port` (`127.0.0.0/8`, `::1`, `localhost`) | Where the bridge listens. |
| `issuer` | string | yes | | `https://` URL without user info, query or fragment, at most 2048 characters | Your tenant's issuer. A request token's `iss` must equal it byte for byte; keys are fetched from `<issuer>/.well-known/jwks.json`. |
| `connector_id` | string | yes | | 1 to 128 of `A-Z a-z 0-9 - _` | Must equal the enrolled connector's id; `run` refuses to start and `doctor` fails otherwise. |
| `max_page_size` | integer | no | 500 | 1 to 1000 | Most entries in one page of `POST /v1/search`. |

#### `timeouts`

| Field | Type | Default | Allowed values | Meaning |
| --- | --- | --- | --- | --- |
| `timeouts.dial` | duration | `5s` | up to `2m` | TCP connection to the directory. |
| `timeouts.tls_handshake` | duration | `5s` | up to `2m` | TLS handshake (LDAPS or StartTLS). |
| `timeouts.operation` | duration | `15s` | up to `2m` | Each LDAP operation (bind, search page). |

A connection that fails at the network level is tried up to 3 times. A certificate error and a refused bind are never retried.

#### `ldap`

| Field | Type | Required | Default | Allowed values | Meaning |
| --- | --- | --- | --- | --- | --- |
| `ldap.url` | string | yes | | `ldaps://host[:port]` (port 636 by default), or `ldap://host[:port]` (389) with `start_tls: true`. No path, query or user info. | The directory. Use a name that resolves to several servers for redundancy. |
| `ldap.start_tls` | boolean | no | `false` | must be `true` with `ldap://` and `false` with `ldaps://` | Use StartTLS as the first operation on an `ldap://` connection. |
| `ldap.ca_file` | path | no | system trust store | PEM file with at least one certificate | When set, the directory's certificate must chain to a certificate in this file; the system trust store is not used. |
| `ldap.server_name` | string | no | the host in `ldap.url` | | Name checked against the directory's certificate, when it differs from the host you connect to. |
| `ldap.bind_dn` | string | yes | | a valid DN | The service account. |
| `ldap.bind_password_file` | path | one of the two | | file of at most 4096 bytes; trailing line breaks are removed; must not be empty | The service account's password. |
| `ldap.bind_password_env` | string | one of the two | | an environment variable name (`[A-Za-z_][A-Za-z0-9_]*`, at most 128 characters); the value must not be empty | The variable that holds the password. It is removed from the agent's environment once read. |
| `ldap.base_dn` | string | yes | | a valid, non-empty DN | Every search, and every user lookup, stays under it and in its naming context. |
| `ldap.allowed_attributes` | array of strings | no | `objectGUID`, `sAMAccountName`, `userPrincipalName`, `mail`, `givenName`, `sn`, `displayName`, `memberOf`, `userAccountControl`, `distinguishedName`, `cn`, `objectClass`, `objectCategory`, `whenChanged`, `uSNChanged`, `member`, `primaryGroupID` | attribute names (a letter, then letters, digits or `-`, at most 128) | The only attributes a search may filter on or return, and the only user attributes a sign-in returns. Names are matched without regard to case. A [never-returned](#never-returned) name is dropped from the list, with a warning, rather than refused. |
| `ldap.trust_account_state_codes` | boolean | no | `true` | | Active Directory only: report `password_verified: true` for the account-state codes that AD returns only after checking the password (see [Sign-in result codes](#sign-in-result-codes)). |

#### Sign-in

These settings drive `POST /v1/verify-credentials` and `directory verify`.

| Field | Type | Default | Allowed values | Meaning |
| --- | --- | --- | --- | --- |
| `login_attributes` | array of strings | those of `userPrincipalName`, `sAMAccountName`, `mail` that are on `ldap.allowed_attributes` | each one of `sAMAccountName`, `userPrincipalName`, `mail`, `uid`, `cn`, on `ldap.allowed_attributes`, listed once; an empty list is refused | Attributes the typed sign-in name is matched against; any of them may match. When none is left, sign-in checks answer `503 not_configured`. |
| `user_filter` | string | `(&(objectCategory=person)(objectClass=user))` | a valid LDAP filter of at most 1024 characters | Which entries count as users. For OpenLDAP and other directories without `objectCategory`, use `(\|(objectClass=inetOrgPerson)(objectClass=posixAccount))` or your own. |
| `default_attributes` | array of strings | those of `userPrincipalName`, `sAMAccountName`, `mail`, `givenName`, `sn`, `displayName` that are on the allow-list | each on `ldap.allowed_attributes` | User attributes returned when the request does not name any. |
| `group_name_attribute` | string | `cn` | on `ldap.allowed_attributes` | Attribute used as a group's name. |
| `nested_group_limit` | integer | 500 | 1 to 5000 | Most groups returned for one user; the answer says `groups_truncated` when the limit is reached. |

#### `auth` (sign-in limits)

| Field | Type | Default | Allowed values | Meaning |
| --- | --- | --- | --- | --- |
| `auth.max_failures` | integer | 5 | 1 to 100 | Wrong passwords for one user within `failure_window` before the bridge pauses that user. On Active Directory it is capped at the lockout threshold minus 2 (at least 1). |
| `auth.failure_window` | duration | `15m` | `1m` to `24h` | Window in which wrong passwords are counted. |
| `auth.cooldown` | duration | `15m` | `1m` to `24h` | How long a paused user is answered `throttled`, even with the right password. When left out, it is shortened to the directory's lockout duration if that is shorter (at least 1 minute). |
| `auth.max_concurrent` | integer | 8 | 1 to 256 | Sign-in checks in progress at once; more answer `503 busy`. |
| `auth.rate_per_minute` | integer | 120 | 1 to 10000 | Sign-in checks per minute (bursts up to this number); more answer `429 rate_limited`. |

The failure count is kept in memory, per agent, for up to 10,000 users at a time (it holds a salted hash of each user's DN, never the DN). A successful sign-in clears the user's count; a restart clears all counts. If the table is full of users who are paused or mid-check, a new user is answered `throttled` rather than forgetting a pause.

#### `hpke`

| Field | Type | Default | Allowed values | Meaning |
| --- | --- | --- | --- | --- |
| `hpke.previous_key_grace` | duration | `24h` | `1m` to `720h` | How long the previous password-encryption key still works after `bridge key rotate`. |

#### Rules that reject a config

`run`, `doctor`, `directory` and `config show` refuse a config, and name the field, when:

- a field is unknown, the JSON is invalid, or there is data after the object;
- `listen` is not a loopback `host:port`;
- `issuer` is missing, not `https://`, or has user info, a query or a fragment;
- `connector_id` is missing or has other characters (and `run` and `doctor` also refuse one that is not the enrolled connector);
- `ldap.url` uses `ldap://` without `start_tls: true` (**there is no cleartext LDAP**), uses `ldaps://` with `start_tls: true`, uses another scheme, or has a path, query or user info;
- not exactly one of `ldap.bind_password_file` and `ldap.bind_password_env` is set, or the password it gives is empty;
- `ldap.ca_file` cannot be read or holds no PEM certificate;
- `ldap.bind_dn` or `ldap.base_dn` is missing or not a valid DN;
- an attribute name is invalid, or `login_attributes`, `default_attributes` or `group_name_attribute` names an attribute that is not on `ldap.allowed_attributes`;
- `login_attributes`, `default_attributes`, `group_name_attribute` or `user_filter` names a [never-returned](#never-returned) attribute (in any case, with or without an option such as `;binary`);
- `user_filter` is not a valid LDAP filter or is longer than 1024 characters;
- a number or duration is outside the range in the tables above.

There is no setting to skip certificate verification or to allow TLS below 1.2.

#### Never returned

These attributes hold passwords, password hashes or history, or other secrets. The bridge never returns them and never lets a filter name them, whatever `ldap.allowed_attributes` says. Names are matched without regard to case, and on the base name: `UNICODEPWD`, `unicodePwd;binary` and `msLAPS-Password;range=0-1499` all match.

| Group | Attributes |
| --- | --- |
| Active Directory password data | `dBCSPwd`, `lmPwdHistory`, `msSFU30Password`, `ntPwdHistory`, `supplementalCredentials`, `unicodePwd`, `unixUserPassword`, `userPassword` |
| Account and trust secrets | `currentValue`, `initialAuthIncoming`, `initialAuthOutgoing`, `msDS-ManagedPassword`, `priorValue`, `trustAuthIncoming`, `trustAuthOutgoing` |
| LAPS | `ms-Mcs-AdmPwd`, `msLAPS-EncryptedDSRMPassword`, `msLAPS-EncryptedDSRMPasswordHistory`, `msLAPS-EncryptedPassword`, `msLAPS-EncryptedPasswordHistory`, `msLAPS-Password` |
| BitLocker and TPM | `msFVE-KeyPackage`, `msFVE-RecoveryPassword`, `msTPM-OwnerInformation` |
| Credential roaming | `msPKIAccountCredentials`, `msPKIDPAPIMasterKeys` |
| Other directories | `authPassword`, `ipaNTHash`, `krbMKey`, `krbPrincipalKey`, `passwordHistory`, `pwdHistory`, `sambaLMPassword`, `sambaNTPassword`, `sambaPasswordHistory`, `userPKCS12` |

| Where the name appears | What happens |
| --- | --- |
| `ldap.allowed_attributes` | Dropped when the config loads; the agent still starts. It logs one warning (`bridge_config_secret_attribute_dropped`, with the count and the names), `doctor` warns on `bridge_config` and names them, `status` shows a count (`bridge.secret_attributes_dropped`), `config show` lists them under `dropped attributes`, and the console shows the list without them. Remove them from the file. |
| `login_attributes`, `default_attributes`, `group_name_attribute`, `user_filter` | The config is refused. |
| `attributes` or `filter` of `POST /v1/search`, `attributes` or `login_attributes` of `POST /v1/verify-credentials`, `directory test` and `directory lookup` | Refused like any name off the allow-list: `400 invalid_request`. |
| A directory answer | Removed before the answer leaves the agent, even if the directory sends it unasked. |

This is a list of known secret-bearing names, not a classifier: an attribute not on it is governed only by your allow-list. Keep the allow-list to the attributes VerifyX needs.

#### Active Directory and other LDAP directories

The bridge treats a directory as Active Directory when its rootDSE lists the Active Directory capability (`1.2.840.113556.1.4.800`); everything else is generic LDAP.

| | Active Directory | Other LDAP directories |
| --- | --- | --- |
| Defaults | The default allow-list, login attributes and `user_filter` fit as they are. | Set `ldap.allowed_attributes`, `login_attributes` (for example `uid`, `mail`) and `user_filter`. |
| User and group id (`object_guid`, a lower-case UUID) | `objectGUID` | `objectGUID` when the entry has one, otherwise `entryUUID` |
| Direct groups | `memberOf` (read in full, past Active Directory's 1500-value limit, up to `nested_group_limit`), groups under the base DN whose `member` holds the user, and the primary group (marked `primary`) | `memberOf` and groups under the base DN whose `member` holds the user |
| Nested groups (`groups: nested`) | All groups that contain the user through nesting (`groups_mechanism: in_chain`), under the base DN | Not supported: direct groups are returned with `groups_mechanism: direct_fallback` and `groups_fallback: direct` |
| Lockout policy | Read at start, then again by the first sign-in check once 5 minutes have passed: the user's fine-grained password policy when the service account can read it, otherwise the domain's `lockoutThreshold` and `lockoutDuration`. `auth.max_failures` is capped below it. | Not read. Set `auth.max_failures` below your directory's lockout threshold. |
| Account-state results | From the bind error's sub-code (see [Sign-in result codes](#sign-in-result-codes)) | From the LDAP result code, and from a password-policy control for an expired password or a required change |

A group outside the base DN (for example in another domain) is returned with its DN and the value of its first name component as its name, and with `guid_unavailable: true`, because the bridge never reads outside the base DN.

### Bridge endpoints

The bridge is a small HTTP server on the host's loopback address (`listen` in the bridge config, default `127.0.0.1:7391`). Nothing outside the host can open it: the only caller is your VerifyX tenant, whose requests arrive through the connector's outbound connection. The bridge turns each request into LDAP operations against your directory and answers in JSON. It has four routes; anything else is `404 not_found`.

| Method and path | What VerifyX uses it for | LDAP operations it performs |
| --- | --- | --- |
| `GET /v1/health` | The connection test and the health shown in the console | A bind as the service account |
| `POST /v1/search` | Looking up people and groups | A paged search as the service account, under your base DN |
| `POST /v1/verify-credentials` | Checking a user's password at sign-in | A search for the user as the service account, then a bind as that user on a separate connection, then a read of the user's attributes and groups |
| `POST /v1/resolve-groups` | Refreshing a known user's groups and account state without a password | A search for the user by `objectGUID` (or `entryUUID`) as the service account under your base DN, then a read of the user's groups; never a bind as the user |

There is no route that writes to the directory, and none that returns a password or a password hash.

**Every request must carry a request token.** `Authorization: Bearer <token>`, on all four routes including health. The token is a JWT signed with your tenant's token-signing key (ES256, type `verifyx-bridge+jwt`), checked against the keys published at `<issuer>/.well-known/jwks.json`. The bridge accepts it only when:

- `iss` equals the `issuer` in the bridge config, and `aud` holds `urn:verifyx:connector:<connector_id>` for this connector;
- it is fresh: a lifetime of at most 120 seconds, with 30 seconds of clock skew allowed;
- its `jti` has not been used before (a replayed request is refused);
- `htm` and `htu_path` equal the method and path of this request, and `body_sha256` equals the SHA-256 of the exact body, so a token for one request cannot be moved to another.

Anything else is `401 unauthorized`. A request with a query string is refused, and a body is limited to 1 MiB. Every answer carries an `X-Request-Id` header (the caller's, when it sends a valid one) and `Cache-Control: no-store`.

**`GET /v1/health`** answers `200` with:

```json
{ "status": "ok", "bridge_version": "0.1.0", "ldap": { "reachable": true, "tls": "ldaps", "server_name": "dc01.corp.example" } }
```

`status` is `degraded` and `reachable` is `false` when the directory cannot be reached. `tls` is `ldaps` or `starttls`. The bridge's `ldap_reachable` state in `status` comes from these health calls.

**`POST /v1/search`** takes:

```json
{ "base_dn": "OU=Staff,DC=corp,DC=example", "scope": "sub", "filter": "(&(objectClass=user)(mail=a*))", "attributes": ["mail", "displayName"], "page_size": 100, "cookie": "" }
```

- `scope` is `base`, `one` or `sub`. `base_dn` is optional and must be your configured base DN or under it, in the same naming context.
- `filter` is a standard LDAP filter of at most 4096 characters and 256 terms, using only attributes on your allow-list.
- `attributes` holds at most 64 names, each on your allow-list (`ldap.allowed_attributes`); left out, the whole allow-list is returned. A name may carry only the Active Directory range option (`member;range=0-1499`).
- A page holds at most `max_page_size` entries (default 500, never more than 1000). Send the `cookie` from one answer to get the next page.

A search with more pages keeps its directory connection open behind the `cookie`: one request at a time, closed after 60 seconds without a request, after the last page, on an error and at shutdown, and at most 32 open at once.

It answers `200` with the entries. Binary values such as `objectGUID` come base64-encoded, with the GUID also in its usual form:

```json
{ "entries": [ { "dn": "CN=Ada Lovelace,OU=Staff,DC=corp,DC=example", "attributes": { "mail": { "values": ["ada@corp.example"] }, "objectGUID": { "values": ["..."], "encoding": "base64", "uuid": "0f8fad5b-d9cb-469f-a165-70867728950e" } } } ], "cookie": "..." }
```

Errors: `400 invalid_request`, `409 cursor_busy`, `410 cursor_expired`, `422 result_too_large` (an answer over 4 MiB; ask for a smaller page), `502 directory_unavailable`, `503 too_many_cursors`.

**`POST /v1/verify-credentials`** takes the name the user typed and the password, encrypted to this agent's key:

```json
{ "login": "ada@corp.example", "login_attributes": ["userPrincipalName", "mail"], "password": { "kid": "...", "enc": "<base64url>", "ct": "<base64url>" }, "attributes": ["mail", "givenName"], "groups": "direct" }
```

- `login` is 1 to 256 characters after leading and trailing spaces are removed; a control character is refused.
- `login_attributes` and `attributes` are optional and must be subsets of what the bridge config allows. `groups` is `none`, `direct` (the default) or `nested`.
- `password` is an HPKE message (RFC 9180: X25519, HKDF-SHA256, ChaCha20-Poly1305) holding 1 to 1024 bytes. `kid` names the agent's current key, or the previous one during its grace period after a rotation.

A completed check always answers `200`, whatever the outcome:

```json
{ "result": "ok", "password_verified": true, "user": { "dn": "...", "object_guid": "...", "attributes": { "mail": { "values": ["ada@corp.example"] } } }, "groups": [ { "dn": "...", "object_guid": "...", "name": "Staff" } ], "groups_mechanism": "member_of", "directory": { "kind": "active_directory" } }
```

`user` and `groups` are present only for `ok`. `directory.kind` is `active_directory`, `ldap` or `unknown`. Optional members: `groups_mechanism` (`member_of`, `in_chain` or `direct_fallback`), `groups_truncated`, `groups_fallback`, and on a group `primary` and `guid_unavailable`. `retry_after_seconds` comes with `throttled`. The possible `result` values are under [Sign-in result codes](#sign-in-result-codes).

Errors: `400 invalid_request`, `429 rate_limited` (`auth.rate_per_minute`), `503 busy` (`auth.max_concurrent`), `503 not_configured` (no key or no login attributes).

**`POST /v1/resolve-groups`** returns the groups and account state of a user VerifyX already knows, by the `object_guid` that `verify-credentials` returned, without a password:

```json
{ "object_guid": "0f8fad5b-d9cb-469f-a165-70867728950e", "groups": "direct" }
```

- `object_guid` is the UUID that `/v1/verify-credentials` returned (either case is accepted); on other LDAP directories the bridge matches it against `objectGUID` or `entryUUID`. Any other form (braces, no hyphens) is `400 invalid_request`. `groups` is `direct` (the default) or `nested`; `none` is refused.
- The agent searches for the user under your base DN with `user_filter`, as the service account, and reads the groups exactly as `verify-credentials` does. It never binds as the user.

A completed lookup always answers `200`:

```json
{ "result": "ok", "account_enabled": true, "account_state_known": true, "groups": [ { "dn": "...", "object_guid": "...", "name": "Staff" } ], "groups_mechanism": "member_of", "directory": { "kind": "active_directory" } }
```

`result` is `ok`, `not_found`, `out_of_scope` (the id exists in your directory, but outside the base DN or not matching `user_filter`), `ambiguous`, `directory_unavailable` or `throttled` (reserved; this version does not return it). `account_enabled`, `account_state_known` and `groups` come only with `ok`. On Active Directory `account_enabled` is `false` for a disabled account (`userAccountControl`) or one whose `accountExpires` has passed; a locked-out account still counts as enabled. On other directories `account_state_known` is `false`. Lookups share the `auth.rate_per_minute` and `auth.max_concurrent` limits with password checks.

Errors: `400 invalid_request`, `429 rate_limited`, `503 busy`, `503 not_configured`.

Every error has the form `{"error": "<code>", "request_id": "..."}`. The reason behind a `400` or a `401` is written to the agent's log under the same `request_id`, not returned to the caller. These endpoints are separate from the agent's own [health endpoints](#health-endpoints) and [local admin console](#local-admin-console), which are for you on the host.

#### Bridge error codes

| HTTP | `error` | Route | Meaning | What to do |
| --- | --- | --- | --- | --- |
| 400 | `invalid_request` | search, verify, resolve | Bad JSON or a value outside the rules: an attribute not on the allow-list, a base DN out of scope or in another naming context, a filter too long or complex, a bad cursor, an unknown key id, a password that does not decrypt. | The reason is in the agent log (`events --event bridge`). |
| 401 | `unauthorized` | all | The request token is missing or fails a check (issuer, audience, lifetime, replay, method, path, body hash, signature, or keys unavailable). | Check `status` for `jwks_unavailable` or `clock_skew`; the denial reason is counted in the `/status` snapshot's `bridge.requests.denied_by_reason`. |
| 404 | `not_found` | other | Unknown method or path. | |
| 409 | `cursor_busy` | search | Another request is reading the same paged search. | Retry after the first finishes. |
| 410 | `cursor_expired` | search | The paged search was closed (idle for 60 s, finished, or the agent restarted). | Start the search again. |
| 422 | `result_too_large` | search | The page would exceed 4 MiB. | Ask for a smaller page or fewer attributes. |
| 429 | `rate_limited` | verify, resolve | More than `auth.rate_per_minute`. | Raise the limit if the load is expected. |
| 502 | `directory_unavailable` | search | The directory could not be reached or answered with an error. | Run `doctor --bridge-config ...`. |
| 503 | `too_many_cursors` | search | 32 paged searches are already open. | Retry later. |
| 503 | `busy` | verify, resolve | `auth.max_concurrent` checks are already in progress. | Raise the limit if the load is expected. |
| 503 | `not_configured` | verify | No password-encryption key, or no login attribute is on the allow-list. | Check `bridge key show` and `login_attributes`. |
| 500 | `internal_error` | search, verify, resolve | An unexpected failure. | Collect a support bundle. |

### Sign-in result codes

The `result` of a completed check, as returned to VerifyX and printed by `directory verify`. VerifyX shows a person a specific account state only when `password_verified` is `true`; otherwise the person sees a general sign-in failure, so the answer does not reveal whether an account exists or what state it is in.

| `result` | `password_verified` | Meaning | What the person sees, in general |
| --- | --- | --- | --- |
| `ok` | `true` | The password is right and the account may sign in. `user` and `groups` are included. | Signed in. |
| `invalid_credentials` | `false` | Wrong password (AD `52e`; LDAP result 49 or 48). Counts toward the failure budget. | General sign-in failure. |
| `not_found` | `false` | No user matches the sign-in name under the base DN and `user_filter` (AD `525`; LDAP result 32). The bridge still performs one bind with a made-up name, so the answer takes as long as a wrong password. | General sign-in failure. |
| `ambiguous` | `false` | The sign-in name matches more than one entry. Nobody is bound. | General sign-in failure. Make the attribute unique, or narrow `login_attributes` or `user_filter`. |
| `account_disabled` | AD: `true`* | The account is disabled (AD `533`). | The account state when verified, else a general failure. |
| `account_locked` | `false` | The directory has locked the account (AD `775`). AD returns this whatever the password. | General sign-in failure. |
| `password_expired` | AD: `true`*; LDAP: `true` with a password-policy control | The password has expired (AD `532`). | That the password must be changed, when verified. |
| `must_change_password` | AD: `true`*; LDAP: `true` with a password-policy control | The password must be changed at next sign-in (AD `773`). | That the password must be changed, when verified. |
| `account_expired` | AD: `true`* | The account has expired (AD `701`). | The account state when verified, else a general failure. |
| `logon_not_permitted` | AD `530`, `531`: `true`*; otherwise `false` | Outside allowed logon hours or workstations (AD `530`, `531`); on other directories LDAP result 50, 53 or 19. On AD also, with `password_verified: false` and without counting toward the failure budget: a member of Protected Users (AD `52f`), a user in too many groups for a logon token (AD `568`), an account without the network logon right (AD `569`), and a smart-card-only account (`userAccountControl` has "Smart card is required for interactive logon"; the bridge reads it with the service account and does not bind as the user). `directory verify` prints the cause; the answer to VerifyX does not carry it. | The account state when verified, else a general failure. |
| `directory_unavailable` | `false` | The directory could not be reached or gave an unexpected answer. | A temporary error. |
| `throttled` | `false` | The user used up the failure budget within `auth.failure_window`; the bridge did not contact the directory. `retry_after_seconds` says when the pause ends. A right password is refused too until then. | Asked to try again later. |

\* Only on a directory identified as Active Directory and while `ldap.trust_account_state_codes` is `true`; `false` otherwise.

## Status and health reference

### Overall states

| State | When |
| --- | --- |
| `ok` | No reason code applies. |
| `degraded` | The tunnel may work, but something you rely on does not: one or more of the degraded reasons below. |
| `down` | The tunnel cannot carry traffic: any of the down reasons. Reasons of both kinds are listed, down reasons first. |

### Reason codes

| Code | Makes it | Means | What to do |
| --- | --- | --- | --- |
| `tunnel_stopped` | down | The tunnel is stopped, so VerifyX cannot reach anything through this connector. | Restart the agent. If it stops again, read the agent log for `agentd_tunnel_exited` events. |
| `tunnel_not_running` | down | The transport is starting, or restarting after it exited. | Wait a minute. If it keeps restarting, run `doctor` and read the last exit reason on the `tunnel` line. |
| `tunnel_not_ready` | down | The transport is running but has no connection to the connector network. | Run `doctor` and allow outbound TCP and UDP 7844 to the [connector network endpoints](#network-requirements); QUIC must not be blocked. |
| `tunnel_readiness_unknown` | degraded | The agent could not read the transport's readiness endpoint. | Run `doctor` to check the transport, and make sure nothing else uses its metrics port. |
| `heartbeat_failing` | degraded | Two heartbeats in a row failed, or none has succeeded yet and the last one failed. The console may show the connector as offline. | Run `doctor` to check HTTPS to the control plane, the proxy settings and the clock. |
| `routes_fail_closed` | degraded | The route list was emptied to deny every route: the stored list was unreadable (`load_failed`), or the control plane answered 401, 403 or 404, or sent an invalid list. | Check the connector in the VerifyX console; re-enroll if it was revoked or deleted. |
| `ldap_unreachable` | degraded | The bridge could not bind to or read the directory on its last health check. | Run `doctor --bridge-config ...` to check the LDAP connection, certificate and service account. |
| `jwks_unavailable` | degraded | The bridge could not fetch its issuer's signing keys, so it denies every request. | Allow outbound HTTPS to the tenant issuer and run `doctor --bridge-config ...`. |
| `clock_skew` | degraded | This host's clock differs from the control plane's by more than 120 seconds, which makes request tokens fail. | Synchronise the clock with NTP (on Windows `w32tm /resync`) and wait for the next heartbeat. |

A network error, a 5xx or a 429 from the route endpoint keeps the last good route list.

### Endpoints

See [Health endpoints](#health-endpoints). In short: `/healthz` and `status --live` are liveness and fail only when a loop is stuck; `/readyz` and `status` are readiness and fail on any reason code; `/status` and `/events` need the token from `status.token`.

### The status snapshot

`status --json` and `GET /status` return this object. Times are RFC 3339 in UTC; a value that has not been measured yet is `null`.

| Group | Fields |
| --- | --- |
| `overall` | `state`, `reasons` |
| `agent` | `version`, `os`, `arch`, `pid`, `started_at`, `uptime_seconds`, `connector_id`, `control_plane_host`, `state_path`, `stuck_loops` (`supervisor`, `heartbeat`, `route_sync`) |
| `control_plane` | `last_heartbeat_attempt_at`, `last_heartbeat_success_at`, `last_http_status`, `consecutive_failures`, `last_error_kind` (for example `timeout`, `dns`, `tls`, `connect_failed`, `proxy_failed`, `http_status`), `health_report` (`stored`, `rejected`, `absent` or `unknown`), `clock_skew_seconds` |
| `routes` | `count`, `count_by_kind` (`agent`, `first_party`), `last_sync_attempt_at`, `last_sync_success_at`, `last_sync_error_kind`, `fail_closed`, `fail_closed_reason` |
| `tunnel` | `state` (`starting`, `running`, `backing_off`, `stopped`), `restart_count`, `last_exit_reason`, `transport_version`, `metrics_address`, `ready`, `connections`, `last_metrics_read_at`, `last_metrics_error_kind` |
| `bridge` | `enabled`, `listen`, `ldap_tls_mode`, `ldap_server_name`, `ldap_reachable`, `ldap_checked_at`, `open_cursors`, `secret_attributes_dropped` (never-returned names dropped from `ldap.allowed_attributes`; a count), `jwks` (`last_fetch_at`, `last_fetch_ok`, `last_success_at`, `key_count`), `requests` (`authorized`, `denied`, `denied_by_reason`), `authentications` (`total`, `by_result`), `hpke_key` (`kid`, `created_at`, `previous_kid`, `previous_not_after`), `response_key` (the response-signing key: `kid`, `created_at`, `previous_kid`, `previous_not_after`, and `signing_kid`, the key that signs now: the newest one VerifyX confirmed, else the current key), `lockout` (`policy`: `domain`, `unreadable`, `not_active_directory` or `unknown`; `directory_threshold`, `directory_lockout_duration_seconds`, `configured_max_failures`, `effective_max_failures`, `effective_cooldown_seconds`, `reduced`, `read_at`) |

### What the heartbeat reports to VerifyX

Every 30 seconds the agent sends the control plane its version and a health report, in full each time. The report is built from named fields only and clamped to fixed limits:

| Group | Fields |
| --- | --- |
| Overall | state and up to 16 reason codes (`heartbeat_failing` is never sent, since a heartbeat that arrives has succeeded) |
| Agent | uptime, OS and architecture |
| Tunnel | whether it is ready, the number of connections, the transport's version number |
| Routes | count, count per kind, whether the list is failing closed |
| Bridge | whether it is on, whether the directory was reachable, `ldaps` or `starttls`, open paged searches, denied requests |
| Clock | the measured clock skew in seconds |
| Bridge keys | the current password-encryption public key and, during its grace period, the previous one (key id, suite, public key, creation and end times) |

It never contains a credential, a password, a file path, a host name, a DN, a filter, a sign-in name, directory data or error text. The control plane answers whether it stored the report; `status` shows that as `health report stored` on the `heartbeat` line.

### Doctor checks

In the order they run. A check marked "skipped" did not run because one it depends on failed, or because its input was not given.

| Check | What it tests | Fails or warns when |
| --- | --- | --- |
| `transport` | The transport binary runs and reports its version. | Fails when it is missing or not runnable, or older than 2025.7.0. |
| `tunnel_tcp:edge-1`, `tunnel_tcp:edge-2` | TCP 7844 to each connector network endpoint (5 s). | Fails when the connection is refused or times out. |
| `tunnel_udp:edge-1`, `tunnel_udp:edge-2` | A UDP socket to port 7844 opens and the name resolves. It cannot prove QUIC delivery. | Fails when the socket cannot be created or the name does not resolve. |
| `control_plane_https` | An unauthenticated HTTPS request to the control plane (15 s); any HTTP status proves reachability and TLS. | Fails on a network, DNS, TLS or proxy error; warns when the answer came without TLS. |
| `clock_skew` | This host's clock against the control plane's `Date` header, plus the skew the running agent measured. | Warns above 30 s; fails above 120 s. |
| `proxy:control_plane` | Which proxy the agent would use for the control plane. | Warns when a proxy variable is not a valid URL. |
| `file_access:<state file>`, `file_access:bridge-hpke.key`, `file_access:bridge-account-ref.key`, `file_access:bridge-response.key`, `file_access:status.token`, `file_access:console.token` | Who can read or change each file that exists (metadata only; nothing is opened). | Warns when anyone but the owner can, with the `chmod` or `icacls` command that fixes it. |
| `bridge_config` | The bridge config loads and names the enrolled connector. | Fails on any [rejecting rule](#rules-that-reject-a-config) or a different `connector_id`. Warns, naming them, when `ldap.allowed_attributes` lists [never-returned](#never-returned) attributes (they are dropped). |
| `file_access:bind_password_file` | Who can read the bind password file. | Warns when it is not owner-only. |
| `bridge_hpke_key` | The password-encryption key loads. | Warns when there is none yet; fails when it cannot be read or is not owner-only. |
| `proxy:jwks` | Which proxy the agent would use for the issuer. | As `proxy:control_plane`. |
| `bridge_jwks` | The issuer's keys can be fetched. | Fails when they cannot. |
| `ldap_tcp` | TCP to the directory. | Fails when the connection fails. |
| `ldap_tls` | The TLS handshake and the directory's certificate. | Fails on an untrusted or mismatched certificate; warns when it expires within 30 days. |
| `ldap_bind` | A bind as the service account (one attempt, never retried). | Fails when the credentials are refused or the directory is unavailable. |
| `ldap_base_dn` | The base DN can be read. | Fails when it does not exist or the service account cannot read it. |
| `ldap_lockout_policy` | The lockout policy, read the way the bridge does, and the failure budget that results. | Warns when the policy cannot be read, or when it lowers `auth.max_failures`. |

The `ldap_*` checks after `ldap_tls`, and `ldap_bind` in particular, need the bind password; the support bundle skips them.

## Diagnostics

When something does not work, run `verifyx-agentd diag` on the agent host first. It is one command that tests every hop the agent depends on, explains the most likely cause in plain words, and writes one archive (`verifyx-agentd-diag-<UTC time>.zip`) to attach to a support request.

```sh
# Linux (as the account that runs the agent, so it can read the state folder)
sudo -u verifyx-agentd /opt/verifyx-agentd/verifyx-agentd diag --state /var/lib/verifyx-agentd/state.json --bridge-config /etc/verifyx-agentd/bridge.json

# Windows (PowerShell as an administrator; the Scheduled Task runs as SYSTEM)
& "C:\Program Files\verifyx-agentd\verifyx-agentd.exe" diag --state "C:\ProgramData\verifyx-agentd\state.json"

# Container: run it inside the running container, so it sees the same network and state
docker exec verifyx-agentd /usr/local/bin/verifyx-agentd diag --output /state/diag.zip
docker cp verifyx-agentd:/state/diag.zip .
```

Use the same `--state` (and `--bridge-config`) as `run`. A run takes about 30 to 60 seconds; `--quick` skips the path test.

### What it tests and collects

| Step or file | What it holds |
| --- | --- |
| Checklist (`summary.txt`, `summary.json`) | Every step with ok, warn, fail or skipped, its duration and finding, the next step for anything not ok, and the single most likely cause naming the failing hop (the running agent's own reason when it has one). |
| `system.json` | Operating system and version, kernel or build, architecture, CPUs, memory, uptime, time zone, whether the command runs elevated, the account name, container detection, Go and agent versions, the path and SHA-256 of the agent and transport binaries, and free disk space for the state folder. |
| `time.json` | This host's clock against the control plane's, and the limits (warn above 30 s, fail above 120 s, the longest a bridge token lives). |
| `network.json` | **This host's network interfaces and addresses** (with private or public class), MTU, default route (Linux), DNS servers (Linux; on Windows run `ipconfig /all`), and which proxy variables are set, with the proxy as `scheme://host:port` and never its user name or password. |
| `reachability.verbose.json` | For the connector network endpoints, the control plane, the issuer and the directory server: DNS answers, every connection attempt, the TLS version, cipher suite and certificate (subject, issuer, expiry, whether it verifies with this host's trust store), the HTTP status and time to first byte, the JWKS key count, and the path test (repeated connects with min/avg/max and failures). **It names host names and addresses, including the connector network's.** |
| `doctor.json` | The `doctor` checks, including the service account bind, base DN read and lockout policy when a bridge config is given. |
| `agent/` | With a running agent: the route list, the health report as the heartbeat builds it, and a live capture (one snapshot a second for `--duration`) that shows intermittent drops. |
| `status.json`, `events.jsonl`, `environment.txt`, `bridge-config.redacted.json`, `version.txt`, `debug/` | The [support bundle](#support-bundle)'s files. |
| `service.json` | On Linux, whether a `verifyx-agentd` systemd unit is installed and its state (from one fixed `systemctl show` call). Not collected on Windows. |
| `manifest.json` | Every file with its size and SHA-256, the flags used, the start and end time, and what the archive never holds. |

A TLS certificate that this host does not trust, or one whose chain ends at a CA that is not a well-known public CA, is reported as **TLS inspection**: a proxy or firewall replaces the certificate. The agent refuses such connections; exempt the control plane, the issuer and the connector network from inspection.

`diag` sends no ICMP and measures no packet loss. If the path test shows failures or slow connections, run a traceroute separately; the summary prints the command (`tracert -d <host>` on Windows, `traceroute -T -p 443 <host>` as root or `tracepath <host>` on Linux).

### What it never collects

The archive never holds the transport or agent credential, the bind password (it is read in memory for the bind test only, as `doctor` does), the bind DN or base DN (shown as set), the bridge's private key, the status or console token or a one-time code, proxy user names or passwords, user passwords, or directory user data (no user DNs, login names or attribute values).

It does hold host names and addresses of this host, the directory server and the network path, because support needs them. The archive is created owner-only. Share it only with VerifyX support.

### Reading the summary

Read the `most likely cause` line first: it names the hop (connector network, control plane, this host's clock, signing keys, directory server or service account) and the next step. Then look at the first `FAIL` line; a step that depends on a failed one is skipped. `WARN` lines do not fail the run.

## Troubleshooting

Start with `verifyx-agentd diag` (see [Diagnostics](#diagnostics)): its `most likely cause` line usually names the row below that applies.

| Symptom | Check | Fix |
| --- | --- | --- |
| Anything | `verifyx-agentd diag --state <path> --bridge-config <path>` | Follow the `most likely cause` and `next step` lines; attach the archive to a support request. |
| `enroll` says the code was not accepted | The code in the console | Codes work once and expire. Reveal a new code (an owner opens a re-enrollment window for an enrolled connector first). |
| `enroll` says the control plane URL must use https | `--control-plane` | Use the `https://` URL. |
| `enroll` or `doctor` cannot reach the control plane | `doctor`: `control_plane_https`, `proxy:control_plane` | Allow outbound HTTPS 443, set `HTTPS_PROXY`/`NO_PROXY` if you need a proxy, and do not let the proxy inspect TLS. |
| `run` stops with a state file error about permissions | `doctor`: `file_access:<state file>` | Run the command the message prints, then re-enroll if others could read the file. |
| `run` stops: listener address in use | Another program, or another agent, on port 7393, 7391 or 7394 | Stop the other agent, or move the listener (`--status-listen`, bridge `listen`, `--console-listen`). |
| `status` exits 2: no running agent found | Is the agent running? Is `--state` the same path `run` uses? Can this account read the state folder? | Start the agent; pass the same `--state`; run `status` as the agent's account or an administrator. |
| Connector shows Down; `status` says `tunnel_not_ready` or `tunnel_not_running` | `doctor`: `transport`, `tunnel_tcp:*`, `tunnel_udp:*`; `status` `tunnel` line | Allow outbound UDP and TCP 7844 to the connector network endpoints; keep `verifyx-transport` beside the agent. |
| `status` says `tunnel_readiness_unknown` | `status` `tunnel` line (`metrics ...`) | Make sure nothing else uses the `--tunnel-metrics` port; leave it at `auto`. |
| Connector shows offline; `status` says `heartbeat_failing` | `doctor`: `control_plane_https`, `clock_skew`, `proxy:control_plane`; `status` `heartbeat` line (last error, HTTP status) | Fix network, proxy or clock. HTTP 401 or 403 means the agent's credential is no longer accepted (the connector was revoked, deleted or enrolled on another host): re-enroll. |
| `status` says `routes_fail_closed` | `status` `routes` line (reason) | `unauthorized`, `forbidden`, `not_found`: check the connector in the console and re-enroll if it was revoked or deleted. `load_failed`: `routes.json` is unreadable; it is replaced on the next successful sync. |
| `status` says `clock_skew`, or sign-ins fail with `401 unauthorized` | `doctor`: `clock_skew` | Synchronise the clock with NTP (`w32tm /resync` on Windows, `timedatectl` or chrony on Linux). |
| `status` says `jwks_unavailable` | `doctor --bridge-config ...`: `proxy:jwks`, `bridge_jwks` | Allow outbound HTTPS to the issuer; check `issuer` in the bridge config. |
| `status` says `ldap_unreachable` (directory unreachable) | `doctor --bridge-config ...`: `ldap_tcp`, `ldap_tls`, `ldap_bind`, `ldap_base_dn` | Follow the first failing check, below. |
| `ldap_tcp` fails | Firewall and name resolution from the agent host | Allow TCP 636 (or 389 for StartTLS) to the directory. LDAP never uses a proxy. |
| `ldap_tls` fails: certificate not trusted | `ldap.ca_file`, `ldap.server_name` | Put the issuing CA in PEM form in `ldap.ca_file`; set `ldap.server_name` to a name on the certificate if you connect by another name. |
| `ldap_bind` fails: service account bind refused | `ldap.bind_dn`, the bind password file or variable | Correct the DN or password and restart the agent. The bridge never retries a refused bind, so repeated attempts do not lock the account by themselves, but each `doctor` run is one attempt. |
| `ldap_base_dn` fails | `ldap.base_dn` | Use a DN that exists and that the service account can read. |
| `ldap_lockout_policy` warns that the policy cannot be read | | Let the service account read `lockoutThreshold` and `lockoutDuration` on the domain object, or set `auth.max_failures` at least 2 below the domain's lockout threshold. |
| Users are answered `throttled` | `status` `sign-ins` and `lockout` lines | Expected after repeated wrong passwords; it ends after the cool-down. If the budget is lower than you want, see the `lockout` line: on AD it is capped at the lockout threshold minus 2. |
| Sign-ins answer `503 busy` or `429 rate_limited` | `auth.max_concurrent`, `auth.rate_per_minute` | Raise them if the load is expected. |
| Sign-ins answer `503 not_configured` | `bridge key show`; `config show` (`login_attributes`) | Start the agent with the bridge so it creates a key; make sure at least one login attribute is on `ldap.allowed_attributes`. |
| A user always gets `not_found` or `ambiguous` | `directory lookup --attribute <attr> --value <login>` | Check `ldap.base_dn`, `user_filter` and `login_attributes`; make the sign-in attribute unique. |
| A user with the right password gets `logon_not_permitted` | `directory verify --login <login>` on the agent host prints a `cause:` line | A Protected Users member (AD `52f`) or a smart-card-only account cannot sign in with a password through the bridge; sign in another way or take the account out of that group or setting. `568`: reduce the user's group memberships. `569`: grant the account network logon on the domain controllers. Hours and workstation limits (`530`, `531`) are set on the account. |
| `doctor` shows a proxy you did not expect, or `WARN` on `proxy:*` | `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` in the agent's environment (the service's, not your shell's) | Fix or unset them; add the control plane or issuer to `NO_PROXY` to bypass the proxy. |
| `doctor` warns on `file_access:*` | The hint on that line | Run the `chmod` or `icacls` command it prints. For the state file or the key, also re-enroll or rotate the key. |
| `run` or `bridge key` refuses `bridge-hpke.key` | `doctor`: `file_access:bridge-hpke.key`, `bridge_hpke_key` | Restrict the file, then `bridge key rotate`. |
| `run` or `bridge key` refuses `bridge-response.key` | `doctor`: `file_access:bridge-response.key` | Restrict the file, then `bridge key rotate`. |

## Operations

### Upgrade

1. Download and verify the new archive or image ([Verify a release](#verify-a-release)).
2. Stop the agent (`sudo systemctl stop verifyx-agentd`, `Stop-ScheduledTask -TaskName verifyx-agentd`, or `docker rm -f verifyx-agentd`).
3. Replace `verifyx-agentd` and `verifyx-transport` in the install folder with the new archive's (on Linux, unpack again with `--strip-components=1`), or start a container from the new image with the same volume and flags.
4. Start it again and run `status`.

The state file, `bridge-hpke.key`, `routes.json` and the bridge config are kept; there is no migration step.

### Move to another host or re-enroll

Enrollment is one-time. An owner opens a re-enrollment window for the connector in the VerifyX console and reveals a new code. Install the agent on the new host, copy the bridge config, the bind password file and the CA file (not the state file, `bridge-hpke.key` or `bridge-response.key`), then `enroll` and start it. The old host's credentials stop working when the new host enrolls; stop and uninstall the old agent. The new host makes new password-encryption and response-signing keys and sends them with its first heartbeat; sign-ins resume once it has arrived.

Re-enroll in place the same way when the state file was lost or may have been read by someone else.

### Rotate the password-encryption and response-signing keys

```sh
verifyx-agentd bridge key rotate --state <state file> --bridge-config <bridge config>
```

The running agent publishes the new keys within 30 seconds. The previous password-encryption key keeps working for `hpke.previous_key_grace` (24 h by default), so sign-ins in flight during the change succeed; the previous response-signing key stays published for the same time and keeps signing until VerifyX confirms the new key in a heartbeat answer (normally the next heartbeat); then only the new key signs. On a first start, before any key was confirmed, the agent signs with its current key. Run it as the agent's account (or an administrator on Windows) so the key file stays owner-only.

### Rotate the service account password

1. Change the password in the directory.
2. Write the new password to the bind password file (or update the variable named by `ldap.bind_password_env` in the service's environment).
3. Restart the agent; the password is read only at start.
4. Run `doctor --bridge-config ...` and check `ldap_bind`.

Until the restart, the bridge binds with the old password and its health checks fail.

### Logs

`run` writes one JSON object per line to standard error, each with a snake_case `event` name, for example `agentd_starting`, `agentd_transport_connected`, `agentd_routes_synced` or `bridge_request`. Logs never contain credentials, passwords, filters, user DNs, sign-in names or the attributes a sign-in returns; a sign-in check logs one event with the result code, the duration, whether the user was found and the directory kind.

| Level | Logs |
| --- | --- |
| `error` | Failures only. |
| `warn` | Also problems the agent works around, such as a failed route sync. |
| `info` (default) | Also starts, stops, syncs and each bridge request. |
| `debug` | Also the transport's raw output (credential masked), kept for the support bundle's `debug/` section. |

Where to read them:

- systemd: `journalctl -u verifyx-agentd`.
- Docker: `docker logs verifyx-agentd`.
- Windows Scheduled Task: the output is not kept. Use `verifyx-agentd events` for the last 500 events, or have the task write to a file through `cmd.exe`:

  ```powershell
  $action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument '/c ""C:\Program Files\verifyx-agentd\verifyx-agentd.exe" run --state "C:\ProgramData\verifyx-agentd\state.json" 2>> "C:\ProgramData\verifyx-agentd\agent.log""' -WorkingDirectory "C:\Program Files\verifyx-agentd"
  ```

On any platform, `verifyx-agentd events` shows recent events from the running agent with an allow-listed set of fields.

### Support bundle

`verifyx-agentd bundle` (or the console) writes a zip with:

| File | Contents |
| --- | --- |
| `version.txt` | The agent's version. |
| `status.json` | The running agent's status snapshot, when it can be reached. |
| `doctor.json` | The doctor checks, run without the bind password (so `ldap_bind`, `ldap_base_dn` and `ldap_lockout_policy` are skipped), with full details. |
| `events.jsonl` | Recent events, allow-listed fields only. |
| `bridge-config.redacted.json` | With a bridge config: its settings in force, with `bind_dn` and `base_dn` replaced by `[set, not included]`, the password source as `file` or `environment`, and whether a CA file is set. |
| `environment.txt` | OS and architecture, Go version, transport version, whether the state file and a bridge config were found, and which known environment variables are set (names only). |
| `debug/transport-output.log` | Only at `--log-level debug`: the transport's raw output, with its credential masked. |

It contains no tokens or passwords, but it names hosts and addresses. Review it before you share it.

### Uninstall

First remove or revoke the connector in the VerifyX console, so its credentials stop working.

Linux:

```sh
sudo systemctl disable --now verifyx-agentd
sudo rm /etc/systemd/system/verifyx-agentd.service
sudo systemctl daemon-reload
sudo rm -rf /opt/verifyx-agentd /var/lib/verifyx-agentd /etc/verifyx-agentd
sudo userdel verifyx-agentd
```

Windows (elevated PowerShell):

```powershell
Stop-ScheduledTask -TaskName "verifyx-agentd"
Unregister-ScheduledTask -TaskName "verifyx-agentd" -Confirm:$false
Remove-Item -Recurse -Force "C:\Program Files\verifyx-agentd", "C:\ProgramData\verifyx-agentd"
[Environment]::SetEnvironmentVariable("VERIFYX_AGENTD_STATE", $null, "Machine")
```

Docker:

```sh
docker rm -f verifyx-agentd
docker volume rm verifyx-agentd-state
```

Deleting the state folder removes the credentials and the password-encryption key for good.

## Not supported yet

- Directory sync: the bridge checks each sign-in live and copies nothing.
- Kerberos sign-in.
- Password change or reset through the bridge.
- Two agents running at once for the same connector (use [several connectors](#several-connectors-for-one-directory)).
- A native Windows service (use a Scheduled Task).
- Checking each request to a private service against the route list inside the agent.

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

The Windows executables are not Authenticode-signed yet, so Windows may show a SmartScreen or "unknown publisher" warning. Their integrity rests on the signed `SHA256SUMS` above: check the signature and the hash first, then run `Unblock-File` on the extracted `.exe` files.

The image also carries an SPDX SBOM attestation and a build-provenance attestation, and the archives a build-provenance attestation, which `gh attestation verify <file> --repo Tanver-Hasan/verifyx-agentd` checks.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability, and [THREAT-MODEL.md](THREAT-MODEL.md) for the threats the agent defends against and the known gaps.

## Third-party components

The release archives and the container image include the connector transport, a third-party component distributed under its own licence. [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) names it, its version and its licence; the licence texts are in each archive's `licenses/` folder and in the image under `/licenses/`.

## License

[Apache License 2.0](LICENSE).
