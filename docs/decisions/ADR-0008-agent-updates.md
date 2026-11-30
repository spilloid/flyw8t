# ADR-0008: No agent auto-update until updates are signed

**Status:** accepted · **Date:** 2026-10-29

**Default policy confirmed by the operator:** 2026-11-26.

## Decision

The agent has **no update mechanism** in 0.1. Administrators install and upgrade agents. Auto-update ships only with all of:

1. A release manifest signed with an Ed25519 key held **outside** the flyw8t server (a release-signing key, as PortGlass's updater uses; `portglass-core::update` is the reference). A compromised flyw8t server must not be able to push a binary.
2. Authenticode-signed Windows binaries (Azure Artifact Signing, as netviz, PortGlass and tuldMi already do), checked by the agent before replacing itself.
3. Version monotonicity (no downgrade unless explicitly allowed by a signed manifest), staged rollout by organization, and automatic rollback if the new agent fails to reconnect within a bound.
4. The update is itself a job with a lifecycle and evidence: success means "the device reconnected and reported the new version", not "the download finished".

## Preparing a signed release manifest

`flyw8t-sign update keygen` creates a passphrase-protected release key and prints its Ed25519 public key in hex. Keep the private key offline and distribute the public key through a trusted channel. Script trust keys and agent release keys use separate key files.

Use the original Windows x64 agent from the release build after verifying its Authenticode publisher, timestamp and version. The manifest signs the numeric release version, artifact size and SHA-256 under a domain dedicated to the Windows x64 agent. The signer and verifier check that the manifest version matches the version embedded in the executable. Store the manifest beside the original executable in release staging.

```sh
flyw8t-sign update keygen --out release.key
flyw8t-sign update sign --key release.key --version 0.3.0 \
  --artifact flyw8t-agent-v0.3.0-x86_64-pc-windows-msvc.exe
flyw8t-sign update verify --public-key "$FLYW8T_RELEASE_PUBLIC_KEY" --release-version 0.3.0 \
  --artifact flyw8t-agent-v0.3.0-x86_64-pc-windows-msvc.exe
```

Both signing and verification use `flyw8t-agent-windows-x64-update.json` by default. The signer flushes a temporary file in the destination folder before publishing the manifest at its final path. An existing manifest keeps its contents, including when two signing processes target the same file.

Use `--release-version` to verify a staged pair before publication. The release version should come from the intended tag and the public key from the trusted channel used to distribute it. This mode checks the exact signed version, filename, embedded build version and artifact bytes. Use `--current-version` to check that a candidate is newer than an installed version. Both modes require the same plain Windows x64 agent image that the endpoint accepts and refuse a site enrollment installer. Authenticode verification remains part of release qualification.

Published 0.2.0 Windows binaries remain usable as manual installers. Update candidates and fallbacks require the embedded build version, which those binaries predate. The offline verifier accepts `--current-version 0.2.0` when evaluating a newer compatible candidate. From elevated managed deployment, verify the new stock executable, run `service uninstall` on the existing agent, then `service install` from the verified executable. Keep the existing state directory and enrollment. Verify the endpoint reconnects with its existing device ID before importing its baseline. Upgrade the managed assignment and its detection rule to that version together.

Run `update-trust pin` as Administrator after enrollment. Supply the verification key from the offline signer through your trusted channel. The pin lives in the protected default Windows agent state directory. The first successfully stored key is the pin. Repeating it succeeds, and a request to pin a different key returns an error. Use `update-trust status` to inspect the local pin.

On the Windows x64 agent, `update-check` verifies an update against the running agent's version, the pinned release key, the signed byte count and SHA-256, and Windows Authenticode. The candidate must be a plain Windows x64 release executable with the Flyw8t publisher and a trusted timestamp. The command holds the candidate open for read sharing through both checks. It reports the verified version and which release key source it used.

```powershell
flyw8t-agent update-trust pin --public-key $env:FLYW8T_RELEASE_PUBLIC_KEY
flyw8t-agent update-trust baseline --manifest C:\Managed\flyw8t-agent-windows-x64-update.json
flyw8t-agent update-trust status
flyw8t-agent update-check --manifest flyw8t-agent-windows-x64-update.json --artifact flyw8t-agent-v0.3.1-x86_64-pc-windows-msvc.exe
```

For an offline diagnostic, `update-check --public-key KEY` uses the explicitly supplied key for that invocation. The saved pin applies when the argument is omitted.

Run `update-trust baseline` from the stock agent build you just installed. Supply the separately signed manifest for that exact installed executable. The command validates the standard service registration, pinned manifest, exact embedded version and Authenticode publisher and timestamp before persisting a protected baseline keyed by version and SHA-256. It can run while the service is connected. This also bootstraps endpoints upgraded by an older controller that did not retain a baseline. Later replacements retain the exact installed candidate or fallback manifest automatically.

After the enrolled server supports update preflight, add `--fleet-policy` to check whether a verified local candidate is eligible under the current fleet preference. This mode requires the locally pinned release key and queries the existing enrollment over a short-lived authenticated socket. Run as an administrator on the enrolled device. An organization pause or device opt-out yields an error. An unavailable server, revoked credential or unsupported policy query also yields an error. The long-lived agent connection and its work continue during the check.

```powershell
flyw8t-agent update-check --fleet-policy --manifest flyw8t-agent-windows-x64-update.json --artifact flyw8t-agent-v0.3.1-x86_64-pc-windows-msvc.exe
```

Audit records the effective policy and the candidate version, size and digest reported by the agent. The preflight and audit entry serialize with changes to the organization policy, device opt-out, and enrollment credential. The result captures the policy at that point in time. Automated rollout still needs an approved release, delivery, policy rechecks, service replacement, and rollback after a failed reconnect.

Device Activity shows the agent-reported candidate version alongside the preflight decision and the agent-reported runtime version on each authenticated connection. Use those events to follow changes on the same enrolled device across reconnects.

For rollback readiness, run the installed agent's `update-check` with `--rollback-manifest` and `--rollback-artifact` together. The saved release key must verify both pairs. The fallback must match the running version exactly and pass the same executable, digest, publisher and timestamp checks as the upgrade candidate. Supply the original signed fallback executable and its own manifest. The command reports verification of the local files at the time of the check.

## Approved release delivery

The control plane can serve one approved Windows x64 release through the existing agent WebSocket. Set these four variables together on the server.

| Setting | Value |
| --- | --- |
| `FLYW8T_AGENT_UPDATE_RELEASE_DIRECTORY` | Absolute directory containing the original release executable and `flyw8t-agent-windows-x64-update.json` |
| `FLYW8T_AGENT_UPDATE_RELEASE_VERSION` | Approved numeric release version, such as `0.3.1` |
| `FLYW8T_AGENT_UPDATE_RELEASE_SHA256` | Independently verified SHA-256 of the approved executable |
| `FLYW8T_AGENT_UPDATE_RELEASE_PUBLIC_KEY` | Public Ed25519 release key obtained from the release operator |

Promote the exact original `flyw8t-agent-vX.Y.Z-x86_64-pc-windows-msvc.exe` after verifying its publisher, timestamp, embedded version, and offline-signed manifest. Put the verified files in a read-only deployment directory. The server checks the manifest against the separately configured version, digest and key and snapshots the exact verified bytes at startup. The agent's release pin is provisioned independently. Changing the approved release requires a server configuration rollout. Leave the four variables unset when no release is approved.

The fetch uses a dedicated socket to the enrolled origin. The device proves possession of its active enrollment key, and the server records its current organization and device policy for that exact release. An eligible device checks the signed manifest against its own release key and installed version before accepting the exact release identity and receiving bounded binary frames. The server rechecks the active enrollment and fleet policy after that acceptance and before sending bytes. It reserves room for one transfer per device and returns a retryable notification while the transfer slots are busy. The fetch verifies the exact byte count, digest, and embedded version. The delivery audit records the eligibility decision. The replacement receipt and authenticated reconnect establish the installed version.

The authenticated Windows service checks at most once per minute. It preserves an existing local queue and checks the protected baseline before asking for a release. The service verifies both signed images and their Authenticode publishers on protected local copies before publishing a new queue. The controller applies a fresh fleet policy check before attempting replacement. A later check retries an interrupted fetch. After a verified rollback, the exact failed version and digest are recorded locally so the same approved bytes are skipped on later automatic checks. An administrator can still explicitly stage a signed bundle.

## Fleet policy

When the signed updater ships, automatic updates are enabled by default for enrolled agents that support it. An eligible agent receives the approved release as its rollout cohort opens and the device checks in. Its enrollment and job journal carry forward. An update waits for active jobs and technician sessions to finish before restarting the agent.

On a supported Windows service, accepted jobs and both terminal account types hold a shared reservation in the protected agent state directory. A terminal holds it while asking for consent, while attached, and through the disconnect grace period until cleanup. An unconfirmed terminal cleanup keeps automatic replacement deferred for the life of the current agent process.

For automatic queued replacement, the agent reserves exclusive access through the launch of its protected controller. The controller obtains its own exclusive reservation after checking policy. It checks that SCM still reports Running before consuming the queue and requires SCM to accept its own Stop request before replacing the image. The service publishes Stop Pending when it receives a stop or shutdown control. An occupied work reservation or a refused stop leaves the signed update queued. The controller holds the reservation through replacement and reconnect. Job and terminal offers that reach the agent during the reservation receive the existing busy response.

The manual `update-apply` and `update-recover` commands also honor a provisioned service work lock. An active reservation leaves the current service and any pending recovery record available. Recovery accepts a stopped service, and existing states that predate the lock retain their managed bootstrap or signed recovery path.

If an interrupted controller leaves a pending record and the service subsequently authenticates, the service checks the enrolled device, registered running process, and exact signed installed image under the replacement lock. It finalizes a matching authenticated candidate. If the original image reconnects and both signed images are still staged, the service verifies the bundle again and returns a previously queued update to that queue. A verified fallback records the candidate as rejected only when the protected move record and the staging files show the candidate image was moved into place. When neither image can authenticate or the files leave the replacement progress unknown, use `update-recover` from the original signed release copy with the recovery files intact.

Expose **Automatic agent updates** to administrators at the organization and device levels. A device can opt out or inherit the organization setting. Turning updates off for the organization pauses its whole fleet. An explicit opt-out persists across reconnects and upgrades, and policy changes appear in audit history. This also lets an administrator keep an Intune-managed fleet on its own update schedule.

The console now saves those preferences. Organizations default to enabled. Devices default to following their organization. A fleet pause takes precedence and preserves device opt-outs when the fleet resumes. Changes appear in the Audit log and in the affected devices' Activity views. The settings are available before the signed updater can install releases.

Start with a small Windows canary after the 0.2.0 sprint. Verify a signed upgrade through reconnect on a real enrolled PC, then exercise a broken release and confirm rollback preserves the same enrollment. Include a device with updates turned off and an offline device that rejoins later. Show the installed version and update result in Device Activity. Older agents need a managed upgrade to a build that contains the updater before they become eligible.

## Why

A remote-execution product's update channel is its most powerful attack path (threat T9). Shipping it unsigned "for now" would quietly make a server compromise into an arbitrary-code fleet compromise.
