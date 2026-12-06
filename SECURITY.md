# Security policy

`verifyx-agentd` runs inside customer networks and can hold a connector transport credential and a directory service account. Please report security problems privately.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting for this repository: open the **Security** tab and choose **Report a vulnerability**.

Please do not open a public issue for a suspected vulnerability.

Include, where you can:

- the version (`verifyx-agentd version`) and platform;
- what an attacker needs (network position, credentials) and what they gain;
- steps or a proof of concept.

## Supported versions

Until 1.0, only the latest release receives fixes.

## Scope

In scope: this repository's code, its container image and its release binaries.

In scope as well: the third-party components bundled with the agent (see [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES)). Report problems in them here too; we coordinate with their maintainers. Out of scope here: the VerifyX service (report through VerifyX support).

## Protecting the agent's files

The agent keeps its secrets (transport credential and agent credential in the state file, the bridge's password-encryption key `bridge-hpke.key`, the account reference key `bridge-account-ref.key`, and the local `status.token` and `console.token`) in files that only the agent's account and administrators can read: mode 0600 on Linux, and on Windows a protected access list for SYSTEM, Administrators and the agent's account, set when each file is created. It refuses to load a state file or key that anyone else can read or change. Run `verifyx-agentd doctor` to check them and the bind password file you provide; it prints the command that fixes any of them. If one of these files was readable by others, also rotate the key (`verifyx-agentd bridge key rotate`) or re-enroll. See [THREAT-MODEL.md](THREAT-MODEL.md) T14.

## Verifying what you run

Every release is signed with cosign keyless signing by this repository's release workflow. The README shows the commands to verify the image and the binaries before you install them.
