# Roadmap and release gates

Every candidate must pass the [MCP parity release invariant](mcp-parity.md) for the revision being published. Keep existing debt visible. Block new gaps, lost evidence and authority beyond the caller's grants.

**Accepted by the operator on 2026-11-12.** These milestones track the evidence required for supported releases.

On 2026-11-26 the operator scoped the **0.2.0 pre-release** to Windows agent setup and enrollment, including silent deployment of a site package. Broader foundation checks remain listed below with their own evidence requirements.

## 0.3.0 sprint acceptance

- [x] Device workspace with stored inventory trends and a refresh action.
- [x] Approved scripts with one-time and recurring schedules, delivery windows, and run-on-reconnect.
- [x] Device Activity with operator and job evidence, including linked browser screen-share activity.
- [x] Background PowerShell on an enrolled Windows PC, including interactive prompts and Ctrl+C while the employee continues working.
- [x] Export a site-specific Intune Win32 kit with the signed Windows agent. On Windows, validate quiet install, packaged detection, setup retry after restored connectivity, and identity preservation on later retries.
- [x] Attended browser viewing, permission and revocation for MCP screenshots, and Network access through a selected opted-in device.
- [x] Default-on signed agent updates, including device and organization opt-outs, reconnect evidence, and rollback.
- [ ] Verify final CI and signing, the published GitHub assets and image, and the HomeLab deployment and enrolled Windows canary.

The checked items have candidate evidence. Repeat their checks against the release commit. For background PowerShell, the enrolled Windows lab completed an actual second-account sign-in and an operator-authorized two-host meeting test with an automated participant. The Device Activity scope above covers browser screen sharing. On December 1 the operator moved browser and MCP keyboard and mouse, physical pre-login viewing, and native desktop session audit to the 0.3.1 target. [Desktop follow-up #75](https://github.com/spilloid/flyw8t/issues/75)

Gate 5 passed on reviewed commit `e85f314`. The protected Windows run exported the signed site-specific kit and verified quiet installation, detection and identity preservation through retry. Tenant assignment belongs to the downstream deployment process. [Signed Intune validation](https://github.com/spilloid/flyw8t/actions/runs/46334924863/job/141577897582)

Gate 7 passed on the same commit. The enrolled Windows lab installed the signed 0.3.1 rehearsal agent after reconnect, held the upgrade under both policy opt-outs, and recovered its signed 0.3.0 fallback after a forced reconnect failure. Both replacements preserved device identity. [Signing run for the two agent versions](https://github.com/spilloid/flyw8t/actions/runs/46334924863)

## MCP-assisted support workflows

- **Now** Use Windows UI Automation and browser automation in the disposable lab to verify support controls, recovery, and audit. Use MCP for scoped status and authenticated browser handoff during technician sessions.
- **Soon** Pilot short, previewable sequences in one approved application during a consented support session. Use Windows UI Automation to identify controls. Stop when the expected window changes or consent ends, and report each step in Device Activity.
- **Long term** Add reusable, reviewed workflows with version history, device and application scope, approval checkpoints for consequential steps, and technician takeover or cancellation.

## Product contract

| Release | Required scope |
|---|---|
| **1.0.0** | Windows and macOS endpoints; Linux-hosted server/console; monitoring, authorized remediation, native attended and unattended control. Windows UAC and sign-in screens are mandatory. |
| **1.5.0** | Android endpoints **and** mobile technician administration, each proven on the supported device matrix. |
| Conditional | iOS with separate feasibility results and a capability contract. Android does not imply iOS parity. |
| Outside 1.0 | Linux endpoint agents, general Linux desktop control and mobile endpoints. Linux remains the server platform. Full parity with established RMMs is not the release criterion. |

Use the shared in-house flyw8t-desktop engine for the temporary attended helper and installed agent's desktop component ([ADR-0012](decisions/ADR-0012-remote-control-helper.md), [ADR-0013](decisions/ADR-0013-unattended-access.md)). MeshCentral is not a planned dependency. Reuse established transports, cryptography and OS capture/codec APIs.

Diagnostics stay allowlisted. Scripts follow [ADR-0014](decisions/ADR-0014-scripts-and-custom-fields.md) and [ADR-0015](decisions/ADR-0015-script-trust-and-running.md): agent-side verification, keys outside the server and explicit approval rules. Remote input and updates need their own reviewed authorization and compromise models; script signatures do not protect them automatically.

## Device operations and audit

The fleet follow-up includes a device workspace centered on stored telemetry and connection actions, an [audited background PowerShell terminal](background-terminal.md) through the enrolled agent, approved scripts with field inputs and scheduling, actual technician session evidence, and consented MCP screenshot and input operations. The background terminal acceptance test is software installation by an authorized technician while the employee stays in a meeting. The combined Windows workflow needs physical acceptance.

The next desktop pilot targets a browser viewer on a Mac and one enrolled Windows PC. Verify consented keyboard and mouse control and actual connection events in Device Activity. Windows pre-login console access has its own physical acceptance check.

Generate a site-scoped Intune Win32 kit from the same installer and deployment settings. Use the [SpoolSmith package workflow](https://github.com/spilloid/spoolsmith/blob/56801b87d0a4b334f3c459980549cb5682595ecd/docs/intune-deployment.md) as the reference for review, packaging and detection. Exercise the exported kit as LocalSystem on Windows. Retry setup after restoring connectivity, then check that reinstalling the service preserves the device ID and site. Tenant import and assignment are downstream deployment steps.

Opening a discovered asset's web interface through an opted-in device belongs under Network. See the [proposed node selection flow](network-operations.md#proposed-network-node-selection).

Company, site and device custom fields already ship. An administrator defines them in **Administration → Custom fields**. Technicians can edit values where the definition allows it. A device value overrides site, company and global values, and each change has a history entry.

1. **Device activity.** Show existing agent and operator audit events alongside the device's job history. Record actual technician connection, disconnect and session identity when the remote desktop path reports them. Opening a Windows desktop action does not establish a connection. Device Activity identifies linked screen-share media connections; native Technician session evidence remains open. A session connection requires separate evidence.
2. **Run approved revisions.** Integrate and review the signed Windows runner from [PR #35](https://github.com/spilloid/flyw8t/pull/35) and [the Windows hardening follow-up](https://github.com/spilloid/flyw8t/pull/37) against current main. Prove a real run from a device page, including who requested it, revision, approval, delivery, output and outcome. Resolve declared device/site/company inputs under the existing organization and signing rules.
3. **Run when the device comes online.** Offer an explicit delivery window and show queued work on the device, with its expiration and cancel action. A reconnect can deliver an eligible queued run once. An interrupted or unknown execution stays visible for review.
4. **Schedule one-time and recurring runs.** Pin the approved revision, target scope, timezone and delivery policy. Deduplicate each occurrence per device across restarts and workers. Show upcoming occurrences, cancellations, missed windows and results under the same device activity. Recheck authorization when materializing a run, including the lifetime and scope of any required signature.

## Browser access to the physical Windows console

The goal is to open an enrolled PC from a separate browser with RDP disabled, see the same sign-in screen as the person at the monitor and continue into the intended Windows session. [Pilot #57](https://github.com/spilloid/flyw8t/issues/57) records the H.264 and practice-board input trials. The current viewer uses browser WebRTC and a Rust sender. The terminal, native RDP handoff and **Check physical console** each solve a different part of remote administration. None proves a sign-in frame reached the browser.

The [desktop acceptance ledger](desktop-acceptance.md) tracks two separate VM paths on the real device page. The enrolled agent delivers the bounded Winlogon preview. The [internal alpha](../scripts/desktop-alpha/README.md) uses the hypervisor for continuous H.264 and general input. Carrying those capabilities through the approved Windows agent and repeating the trial on signed physical machines remain release requirements.

The [current feasibility and acceptance matrix](desktop-acceptance.md#windows-console-feasibility-and-evidence) distinguishes the installed participant from both experiments. A pinned grant can now protect signed-in admission. Signed-out, lock and authenticated handoff still require a separate provider and physical evidence.

1. **Prove capture first.** The original [worker launch failed](https://github.com/spilloid/flyw8t/issues/75). A local test-only follow-up to [03278cf](https://github.com/spilloid/flyw8t/blob/03278cfbed5f309b1b75648b98af4453ad8d98f0/scripts/windows-secure-desktop-probe/README.md) acquired a 1280×800 DXGI frame on signed-out Windows 11 VM 104. The final trial began with an idle black monitor. It woke without keyboard or pointer input. The worker reported dimensions only. Repeat the check on a physical Windows endpoint. Record the independently observed desktop, build, request ID, exit status and frame dimensions or error. Keep pixels and typed content out of the record.
2. **Verify one view-only session.** Bind a short-lived grant to the opted-in endpoint, MFA-verified technician, viewer peer and desktop incarnation. Use the enrolled connection for signaling and the [receipt channel](agent-protocol.md#native-desktop-receipts). Verify a decoded frame in the browser independently of the sender report. Compare session references in Device Activity. Test a dropped connection and forced TURN from another network.
3. **Add input under a separate grant.** Prove local Stop and revocation release held input. On desktop change, end the old attempt and reauthorize the new desktop before resuming. Verify sign-in, lock and user switching without forwarding stale events to another account.

## Delivery sequence

**Priority accepted 2026-11-15:** after SSO, bring forward a Windows logged-in desktop
preview of **Take control** on already-enrolled hosts, ahead of additional findings and
scheduling work. Use the shared engine, endpoint opt-in policy, a visible Notify state
with local Stop, tenant authorization and revocation, and signed upgrades that preserve
the device identity and journal. G02-TRUST and packaging evidence still gate delivery.
This priority does not pass secure-desktop/UAC, macOS, TURN or other platform gates and
does not renumber the full milestones below or promise a delivery date.

**Operator release split, 2026-11-21.** The 0.10.0 tag requires Windows browser control
of an enrolled machine's existing desktop under endpoint-authorized Notify with Stop
policy. Prove direct and forced TURN sessions on separate machines with RDP disabled,
revocation and measured stream quality. macOS implementation and operator-run physical
verification target 0.11.0. The numbered capability milestones and 1.0 platform
obligations below remain release gates. See [ADR-0019](decisions/ADR-0019-native-webrtc-streaming.md)
and the [Windows release evidence ledger](https://github.com/spilloid/flyw8t/issues/57).


| Milestone | Deliverable | Required demonstration |
|---|---|---|
| **0.2.0: Trustworthy foundation** | Journal hardening, reproducible deployment, signed packages, restore, unified threat model and early Mac experiments. | Failed writes never publish unsaved state; damaged history blocks startup without being discarded; fresh install/restore work; real Mac permissions and session limits are understood. |
| **0.3.0: Useful daily operations** | Persistent findings, alerts, suppression, maintenance windows, signed remediation, scheduling and post-condition verification. | A real fault creates one incident; authorized remediation runs once; recovery resolves it with evidence. Prove the loop on Windows and Mac. |
| **0.4.0: Native attended control** | Shared engine, Windows/Mac capture and input, browser viewer, explicit consent, indicator and local Stop. | Separate physical machines connect directly and through TURN. Loss of consent/connectivity stops input/capture and releases held keys. |
| **0.5.0: Native unattended control** | Service/session supervision, endpoint-enforced policy, reconnects, Windows secure-desktop support and proven Mac session behavior. | Reboot, lock/unlock, user switching, sleep/wake, helper crash and revocation pass the platform matrix. Windows UAC and sign-in control work. |
| **0.6.0: Fleet lifecycle** | Signed auto-update, canaries, staged rollout, rollback, version compatibility, uninstall and revocation. | Bad signatures, incompatible builds, interrupted updates and reconnect failures fail safely or roll back without manual reinstalls. |
| **0.7.0: Technician-complete workflows** | OIDC provider/deployment evidence, refined permissions, pagination, dependable presence, fleet policy, audit export, integrations and support diagnostics. | Another technician installs and operates supported workflows from the docs without author intervention or manual database repair. |
| **0.8.0: Feature complete** | Every promised 1.0 workflow on both endpoint platforms. | Pass the feature-freeze gate below. |
| **0.9.0: Pilot proven** | Mixed-platform fleet evidence, fault drills, capacity measurements, independent security review and candidate upgrades. | Pass the operational gates below. |
| **1.0.0: Supported release** | Verified artifacts, supported upgrades, recovery and support documentation. | Close all gates with evidence; pass final release review. |

Work already underway may finish before its milestone. A script library or server helper handshake does not prove the complete remediation or remote-control workflow.

Bring the first Windows [signed agent auto-update](decisions/ADR-0008-agent-updates.md#fleet-policy) pilot forward after 0.2.0. Automatic updates default on once the signed updater ships. Administrators can turn them off for an organization or a device. The 0.6.0 milestone still covers the full fleet lifecycle.

## 0.2.0 gate and first sprint

| Gate | Exit criterion | Evidence / remaining work |
|---|---|---|
| G02-JOURNAL | Corruption and failed acceptance/start/result/ack writes cannot replay work or expose unsaved state. Legacy quarantines cannot bypass checks after restart. | Journal regressions exercise filesystem failures and repeated reopen/retry. Record before/after failures in [dev-process.md](dev-process.md). Independent review remains required. |
| G02-DURABILITY | State exactly what Windows journal durability guarantees, including rename; verify rather than assume power-loss behavior. | Write/rename error injection is distinct from actual disk exhaustion and power loss. Those drills remain open ([reliability.md](reliability.md)). |
| G02-DEPLOY | Fresh Linux deployment reaches ready, permits real sign-in and enrolls a Windows agent. | Compose readiness/MFA sign-in passed at a48f7e6 ([CI run 43171178365](https://github.com/spilloid/flyw8t/actions/runs/43171178365)); the restored deployment also signs in without bootstrap credentials. Physical Windows enrollment against Compose remains open. |
| G02-RESTORE | Off-host backup restores into an empty stack; sign-in and agent reconciliation work. | Same-host empty-database round-trip passed in the CI run above. Off-host recovery, agent reconciliation and FLYW8T_FIELD_KEY/configuration/TLS/signer-key recovery remain open; measure RTO/RPO. |
| G02-PACKAGES | Actual downloaded Windows packages verify; installation authenticates what it installs. Mac signing/notarization prerequisites are documented. | A signing workflow is not artifact or install-time verification evidence. |
| G02-TRUST | One reviewed threat model covers diagnostics, scripts, remote viewing/input, enrollment, policy, revocation and updates. | State compromised-server, stolen-session and stolen-signing-key powers for each path. Script trust and TLS server identity are separate. |
| G02-MAC | Physical Mac capture/input/permission experiments inform the shared engine interface. | Test refusal/revocation, launchd/per-user lifecycle, lock/unlock and sleep/wake. Choose OS/CPU and login-screen support from results. Windows cannot provide this evidence. |
| G02-VALIDATION | Required checks pass at an exact ref/toolchain; new regressions fail without their fixes. | Windows unit/model; Linux PostgreSQL/TLS/browser; fmt, clippy, container checks and independent review. |

First sprint: repair and regression-test the journal; establish a reproducible full test run; reconcile roadmap, guidance and reliability docs; repair script-runner validation without approving its unreviewed implementation; then deployment/restore and Mac experiments.

### Prepared Mac feasibility probe

On a Mac with Xcode command-line tools, close any previous probe and run `bash scripts/mac-feasibility.sh`. It builds an ad-hoc-signed development app under the ignored target directory. No permission prompt, capture or input happens until the local operator presses the corresponding button. Capture is limited to that app's own test window for five seconds, with audio off and no saved images. Tagged keyboard events target only the probe's PID; manual keystrokes are not recorded. Each launch preserves its own JSON report under `target/mac-feasibility/report-<time>-<pid>.json`, always stating that no release gate has passed automatically.

Run interactive mode from a logged-in GUI session. Record a baseline without permissions; refuse/allow each OS prompt; refresh or relaunch as instructed by macOS; capture a complete frame; observe tagged key-down/key-up counts; revoke permissions and repeat. Repeat launches/capture after lock/unlock and sleep/wake and record OS/CPU and results. A successful process-targeted test does not establish system-wide input, mouse control, SSH/launchd behavior, login-screen access, unattended service behavior or transport performance. The build-only CI job checks SDK/API compilation and ad-hoc signature verification; it does not run GUI permission experiments or close G02-MAC. No Mac was available in the 2026-11-12 development session.

API references: [ScreenCaptureKit](https://developer.apple.com/documentation/screencapturekit), [content filtering](https://developer.apple.com/documentation/screencapturekit/sccontentfilter), [process-targeted events](https://developer.apple.com/documentation/coregraphics/cgevent).

## 0.8.0 feature-complete gate

All promised workflows work on **Windows and macOS**:

- Install, enroll, inventory, recover after reboot, revoke and uninstall.
- Detect, alert, suppress and resolve supported problems with evidence/freshness.
- Authorize, schedule and execute remediations; verify post-conditions. Exit code alone is insufficient where the contract requires an observed state change.
- Start attended/unattended sessions under device policy, end locally, deny unauthorized tenants/technicians/capabilities.
- Update through canary/staged rollout and roll back a deliberately broken build.

Remote acceptance covers multiple monitors, mixed DPI, resolution changes, keyboard layouts, text input, held-key cleanup, network changes, TURN-only paths, interrupted sessions and browser loss. Windows UAC/sign-in are required. Mac lock/login behavior requires an explicit demonstrated support contract. Permission refusal is actionable, never fake success.

- Freeze OS/CPU/browser/network matrices, launch capacity and numeric performance budgets. Publish hardware/workload; test physical endpoints and synthetic load.
- Complete independent reviews of the shared engine, unattended access, signing, updates and recovery.
- No essential placeholder, dead button or manual database intervention remains.
- Reconcile README, console, threat model, acceptance tests, release notes and operator guide with actual artifacts.
- Freeze features. Exceptions require a recorded decision and re-running affected gates.

The 1.0 patching baseline is visibility plus vetted remediation. Full patch orchestration remains an explicit scope decision. Clipboard/file-transfer features, if included, need separate permissions, disclosure and tests.

## 0.9.0 pilot-proven gate

- Run a mixed Windows/Mac fleet for **30 consecutive days**, using physical endpoints behind several network types. Record device/organization/network counts and coverage; synthetic agents do not replace endpoint evidence.
- Measure session establishment success/time, interactive latency, reconnects, crashes, resource use, readiness and per-action outcomes. Separate direct/relayed paths. Pass the numeric capacity/latency budgets frozen at 0.8; never silently loosen them after failure.
- Test normal fleet load, mass reconnect and supported version skew on published hardware.
- Restore off-host backup into an empty deployment with keys/configuration; measure recovery time and data-loss boundary. Upgrade the supported previous version using candidate artifacts.
- Inject disk-full, journal corruption, database outage, interrupted jobs, revoked access, bad updates and network loss; compare outcomes with documented contracts.
- No unexplained duplicate executions, false success or cross-tenant access. Investigate unknown outcomes without relabelling them to improve the numbers.
- Complete independent security review. No unresolved critical/high findings; lower findings need owner, disposition and evidence for claimed fixes.
- Another technician completes routine operations and recovery from published instructions.

Security-boundary or supported-workflow changes re-open affected gates. Screenshots and two localhost tabs cannot replace network, session or recovery evidence.

## 1.0.0 final release gate

Attach 0.8/0.9 evidence to the exact candidate ref and require:

1. Signed Windows and signed/notarized Mac artifacts; hashes, manifests and install-time checks verify what users actually download.
2. Fresh install, supported upgrade, rollback, restore and uninstall pass the platform matrix.
3. Findings/limitations have explicit dispositions; the threat model describes shipped capabilities and compromise limits.
4. Current operator docs, troubleshooting, support diagnostics and release notes; successful independent operator recovery.
5. Passing automated checks and independent release review. Record ref, date, environment, evidence, reviewer and remaining limits in the gate ledger.

Implementation tests cannot pass a physical-machine, fleet-duration or independent-review gate. Publish through the release workflow after the release decision.

## 1.1 to 1.5: Mobile

- **1.1-1.3:** Android enrollment, identity, permissions, inventory and supported remote support/control; mobile technician workflows over the same scoped API. Decide BYOD versus fully managed-device behavior early; prove it on physical devices.
- **1.4:** mobile freeze/pilot. Test background/foreground, revoked permissions, sleep, network changes, update/rollback and lost-device revocation. Mobile administration never widens role or organization scope.
- **1.5:** Android endpoints and mobile technician administration pass their gates. iOS requires a separately demonstrated, accepted contract.

Android's normal MediaProjection path requires consent per session ([Android documentation](https://developer.android.com/media/grow/media-projection)); enrollment or Accessibility permission alone does not establish silent unattended capture. Mac capture permissions/distribution are product workflows too ([ScreenCaptureKit](https://developer.apple.com/documentation/screencapturekit), [Developer ID/notarization](https://developer.apple.com/macos/distribution/)).

## Deferred direction

Linux endpoints; integrations as demand proves them; horizontal HA ([ADR-0009](decisions/ADR-0009-availability-and-scale-out.md)); extensions ([ADR-0007](decisions/ADR-0007-extension-runtime.md)). No mandatory SaaS, Redis, Kubernetes or broker without demonstrated need. AI follows a reliable core and real fleet.
