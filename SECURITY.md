# Security policy

`verifyx-agentd` runs inside customer networks and can hold a tunnel credential and a directory service account. Please report security problems privately.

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

Out of scope here: cloudflared itself (report to Cloudflare) and the VerifyX service (report through VerifyX support).

## Verifying what you run

Every release is signed with cosign keyless signing by this repository's release workflow. The README shows the commands to verify the image and the binaries before you install them.
