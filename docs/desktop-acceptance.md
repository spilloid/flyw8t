# Windows console acceptance ledger

[Tracking issue #57](https://github.com/spilloid/flyw8t/issues/57) remains open. The original VM pilot used a development build from the working tree based on `fe617e17e433e31dc2fa90362ae3e18e41da6c8e`. The Windows probe originated in the lab worktree based on `03278cfbed5f309b1b75648b98af4453ad8d98f0`. These builds have no release signature. The installed candidate trials below used VM 104 and VM 107. No production endpoint received it.

## Installed sign-in trial · 2026-12-30 UTC

Worktree based on `0cb8350`. Isolated Windows 11 VM 104, Windows GNU x64 development agent with `sign-in-console`, disposable PostgreSQL, server, administrator, virtual WebAuthn authenticator and a separate enrollment with a dedicated signing key. The operator was Chromium on Linux. The guest reported LogonUI without Explorer, RDP disabled and TermService stopped. No hosted changes.

### Latest result · 45-second cold-boot trial

**Passed on VM 104 through signed-out Control and Reconnect. Windows authentication and physical acceptance remain open.** The installed agent SHA-256 was `0f8b4b6fdffe0745bfa3d4fb49ef162d42e801f403977bf331cb328406c2409a`. The guest boot time changed from 06:25:58 to 06:32:47 UTC. Proxmox observed stopped at 06:32:31 and running at 06:32:37. The same enrollment reconnected. The initial device page showed pending policy. It recovered without operator interaction, a desktop socket or an access attempt. During the session a separate Windows check found the same executable hash, the participant alongside LogonUI in session 1, the services in session 0, no Explorer, RDP disabled and TermService stopped.

| Browser operation | Time to three decoded pictures | Endpoint outcome | Audit interval |
| --- | ---: | --- | ---: |
| View only | 3,646 ms | VM console shortcut produced `local_stop` | 6.7 s |
| Request control | 1,378 ms | Browser shortcut produced `local_stop` | 45.7 s |
| Reconnect with control | 1,415 ms | Browser Close produced `revoked` | 0.4 s |

Control averaged **6.9 decoded fps over 45 seconds**. Every five-second sample delivered at least 22 new pictures. The earlier development baseline was 1.5 fps over four seconds. Sample durations and VM load differed. This measures decoded delivery, without a claim about input latency or hardware acceleration.

The fixture checked all three fresh bindings and exactly one matching successful start and end audit pair per attempt. A separate SQL query confirmed each endpoint identity, outcome and duration. The view-only run caught a frame racing Stop in the service log. The final receipt correctly preserved local Stop. Ask first blocked the signed-out request in both the UI and the server with HTTP 409 and no fourth attempt. The participant exited. The final native agent suite passed 33 desktop tests, including queue pressure and cleanup, with zero ignored and 86 filtered.

The temporary enrollment, service, opt-in and test media were removed. The original service was running before graceful shutdown. VM 104 returned to its original powered-off state and optical image. Windows completed pending servicing during the runs. VM 107 was left running and unmodified. Reproduce with the [installed VM fixture](../scripts/desktop-qa/README.md#signed-out-windows-vm) and `FLYW8T_TEST_SOAK=1`. A human still needs a trusted interactive browser and the physical pilot to verify the visible screen, Windows login, Notepad content, desktop handoff and physical Stop.

### Signed out after installation

The first run missed policy confirmation. A regression reproduced the lack of immediate workstation policy delivery. The server now sends the committed revision to the authenticated connection and retries on heartbeats. The next failure reached notice authorization but stopped at Media Foundation initialization. Providing [system variables only](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-createenvironmentblock) instead of an empty environment allowed the same signed-out route to encode video.

With installed SHA-256 `8f30cdc40870f1aeb64f7e6b69205a1b22332de4207b605d262ce4cfad9436bc`, an independent guest check saw the service in session 0 and a participant alongside LogonUI in session 1. The [installed browser test](../scripts/desktop-qa/README.md#signed-out-windows-vm) confirmed three decoded pictures and nonuniform canvas output after 3,964 ms for View, 3,839 ms for Control and 2,601 ms for Reconnect. Control sustained 1.5 decoded fps over a four-second sample. All three attempts recorded the expected signed-out binding, capability and a terminal receipt. The viewer cleared on close. Switching to Ask first blocked the next connection.

These observations establish delivery while signed out. They cannot confirm the contents of the Windows screen, keyboard delivery, local Stop, persistence through reboot or the identity of a subsequently logged-in user. The cold-start trial requires an independently confirmed powered-off interval. The first cycle timed out during Windows servicing. The hypervisor later reported stopped at 05:51:04 UTC. After startup the guest reported boot at 05:51:44 UTC with the candidate service running, LogonUI present, Explorer absent and RDP still disabled. The expired browser fixture supplied no post-boot evidence.

### Reproduced cold-boot failures

The next power cycle restored the service but the browser timed out waiting for the device header. A policy check could reuse the old page on a fragment navigation. The installed fixture now retires the previous document, checks the connection ID and requires a fresh server-rendered sign-in target and confirmed policy before opening. The following run showed the pending state first, then delivered three decoded pictures after 2,508 ms. That session ended before the Stop cue could be acted on. The endpoint recorded revocation. The relay cause of this earlier interruption remains unknown.

The next run confirmed the view-only console Stop via the VM keyboard. The browser Control shortcut instead ended with a generic endpoint revocation. Closing the input queue or receiving a late frame could hide the participant’s earlier Stop. The service now transports the observed reason with the release acknowledgment even when cancellation wins the queue race. Missing release evidence still cannot confirm cleanup.

### Integrated cold boot with confirmed Stop

The revised Windows GNU development binary had SHA-256 `79700dc680154ce0b69788b559d2505124a946486fec661a943147ad21386a2b`. Proxmox reported stopped at 06:11:13 UTC, then running at 06:11:20 UTC. Windows reported a new boot at 06:11:30 UTC, the same installed hash, LogonUI in session 1, both services in session 0, no Explorer, RDP disabled and TermService stopped. The isolated server saw the same enrollment on a new authenticated connection. The browser saw pending policy before confirmed opt-in and the signed-out target. The test performed a page refresh during this run.

| Browser operation | Time to three decoded pictures | Independent confirmation |
| --- | ---: | --- |
| View only | 3,081 ms | Ctrl + Shift + F11 from the hypervisor console ended the attempt. PostgreSQL recorded `local_stop`. |
| Request control | 992 ms | The same chord from Chromium ended the attempt. A distinct endpoint receipt recorded `local_stop`. |
| Reconnect with control | 1,070 ms | A new sign-in binding opened. Close cleared the viewer and the endpoint recorded `revoked`. |

The Control sample yielded 7.5 decoded fps over four seconds versus 1.5 for the earlier development build. The optimized helper, cold-boot timing and VM load all differed. This comparison cannot isolate the effect of any one change. After the policy returned to Ask first, the control button was disabled and direct admission returned HTTP 409 without a ticket, resume value or fourth attempt. This trial exercised a real installed service with a virtual console keyboard, test MFA and a virtual passkey. It did not identify the pictured screen visually or authenticate to Windows.

### Sustained-stream failure and recovery

The first 45-second trial recovered from pending policy on the untouched browser page. The control stream nevertheless ended after 20.7 seconds. On the diagnostic build the participant reported transport loss while the service still held an active grant and its last keepalive was only 1,266 ms old. A frame waiting behind the closure also caused a generic revocation receipt. The private pipe now permits one outstanding picture. The service acknowledges each picture after its live authorization check. The capture pacer slows down when the bounded worker queue fills, leaving the Stop and input paths independent. This acknowledgment only confirms service consumption.

### Native tests

On the signed-out VM, hash-checked Windows GNU x64 test executables ran from read-only media. The agent suite (`desktop_`, including ignored cases, one thread) passed 31 tests with zero failures, zero ignored and 95 filtered. The updated build also passed 32 desktop tests with the Stop regression included, zero failures, zero ignored and 86 filtered. The helper suite (`windows_encoder::`) passed two tests with zero failures, zero ignored and 12 filtered. For 32 synthetic 640 × 360 inputs, the hardware-preferred run emitted 29 pictures in 120 ms and the software run emitted 29 in 112 ms. Both reported **zero** hardware pictures. These are encoder timings without the display, network or browser.

The Chromium replacement-session regression first showed an unusable **Reconnect with control** action after target invalidation. It now shows **Refresh Windows session**. Pressing it loaded an idle page without another desktop attempt or socket. Both desktop browser tests passed using a simulated endpoint. The real MCP adapter passed discovery and calls in both feature configurations. The boundary test rejected private browser actions and the admission suite rejected native receipt IDs as support credentials.

## Lifecycle verification · 2026-12-26 UTC

See the [pinned reference comparison and implementation order](research/windows-console-continuity.md). Issue #57 remains open. No reboot, policy or account change was needed for this round.

**VM 107 guest management.** The first recorded Proxmox timeout was a guest execution request at 04:02:35 UTC, then repeated guest ping timeouts. Windows logged a ping at 04:02:29. The VM kept running, the agent was enabled, and the virtio port showed a guest listener and a host connection during a probe. [QEMU guest-sync-delimited](https://www.qemu.org/docs/master/interop/qemu-ga-ref.html) returned the matching fresh identifier. Proxmox ping and independent Windows service queries then worked. Further pings timed out at 14:18:47 and 14:24:38 UTC. The final ping succeeded. This supports intermittent channel or framing trouble. It does not establish the original cause or a permanent repair. For a recurrence, check VM status, channel and service state before a bounded resynchronization. Never replay the timed-out guest action on the assumption that it did not run.

**Windows 11 Pro x64 build 26200.** The installed agent and QEMU guest agent were running automatically, RDP disabled and TermService stopped. Explorer and LogonUI coexisted in session 1. The unsigned GNU library test executable built with Rust 1.100.0 matched SHA-256 `9abfa1ed08cf84019a5c089bf84eb971513146bb5e145af429702b254542794e` on the worker, media and guest. Running `desktop_policy::` and `desktop_media::tests::queued_input_cannot_apply_after_the_monotonic_deadline` with default features, `--include-ignored --test-threads=1` produced 17 passes, no failures, no ignored cases and 87 filtered. This includes a temporary NTFS enrollment, GDI text measurement, signing, clock rollback and a queue callback. After the trial both temporary images and the private guest staging directory were removed. The virtual optical drive was empty, boot time and the installed service PID and binary hash were unchanged, and the final guest check confirmed RDP remained disabled. The earlier 1.101.0 executable faulted with 0xc0000005 before test entry from both optical and private disk staging. Source and toolchain changed between attempts, so the cause is unresolved.

**Evidence limits.** A measured rectangle cannot prove the notice appeared on the interactive desktop. No actual participant, held input, new installed agent, human consent or Windows authentication was exercised here. The provider in that trial refused a locked or signed-out console. The authorized alpha server deployment does not distribute an agent, provision a signer or enroll an endpoint.

## Hosted Flywat alpha · 2026-12-26 UTC

The server and viewer port [e75e116](https://github.com/spilloid/flyw8t/commit/e75e116c7c1ee3618f654e035d9d70ef523d7db6) retained the alpha migrations, delivery workflow and existing enrollment command. The [image checks](https://github.com/spilloid/flyw8t/actions/runs/51962166536) passed. The [promotion](https://github.com/spilloid/HomeLab_ac/actions/runs/51963162321) verified provenance and [pinned the image](https://github.com/spilloid/HomeLab_ac/commit/1a7c9b35790a4f106dfa0effd3c6d4fffe3267b7). Flux applied that commit. The ready pod reported the verified digest `sha256:fdca1e90846b76abdb6945c6bb2fa793aec0610cf50469081180608b57e9420f` with zero restarts. At 14:46 UTC HTTPS readiness returned 200 with build `alpha-e75e116c7c1ee3618f654e035d9d70ef523d7db6-1`. The served viewer matched the committed SHA-256 `4ecaaae8ed9e78fc3ecd353234ee6c194611f0f6db8e2ec5a6241d68fcb2fea3`. Unauthenticated devices returned 303, login returned 200 and stable readiness stayed at 200.

The new pod recorded the existing canary agent reconnect. This verifies management connectivity only. The Flywat desktop grant signer remains unconfigured. We left endpoint pins and installed agents unchanged. No temporary authorization, authenticated hosted desktop session, live consent or interactive Windows sign-in was exercised. The physical gates below still apply.

## Windows console feasibility and evidence

**2026-12-26 UTC · #57 open.** The installed agent cannot complete the reboot-to-desktop story. The first missing capability at that revision was a supervised Windows participant that can present a trusted notice and a working local Stop at sign-in, provide continuous video and accept authorized control there. The installed service still refuses this desktop. No Windows security settings, guest accounts, enrolled services, RDP settings or hosted deployments changed in this round.

### Windows platform findings

- **Available before logon.** The existing service can start, check in and identify the [attached physical console](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-wtsgetactiveconsolesessionid) independently of RDP. During attachment Windows can return no console. Refuse a target until the observation stabilizes. [WTSQueryUserToken](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsqueryusertoken) requires a logged-on user. The current participant cannot start at cold boot. Keep the [service noninteractive](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services).
- **Conditional capture.** Microsoft documents restricted [secure desktop duplication](https://learn.microsoft.com/en-us/windows/win32/api/dxgi1_2/nf-dxgi1_2-idxgioutput1-duplicateoutput). LocalSystem access is a prerequisite and does not guarantee a usable display. The earlier VM 104 preview supports further investigation. A [desktop switch can invalidate duplication](https://learn.microsoft.com/en-us/windows/win32/api/dxgi1_2/nf-dxgi1_2-idxgioutputduplication-acquirenextframe). Stop old media and input, discard frames and require fresh authorization before resuming.
- **Unproven interaction.** [Winlogon also hosts UAC and security dialogs](https://learn.microsoft.com/en-us/windows/win32/winstation/desktops). Its name cannot establish that Windows is at sign-in. [SendInput](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput) is subject to integrity restrictions. One earlier Escape gesture cannot establish general input, credential delivery or trusted local Stop. ADR-0013 describes a design hypothesis for secure desktops. It provides no platform guarantee.
- **Configuration blockers.** A machine requiring physical secure attention without existing permission for [software SAS](https://learn.microsoft.com/en-us/windows/win32/api/sas/nf-sas-sendsas), a preboot unlock, or a sign-in factor requiring a person at the endpoint may prevent this story entirely. Never change those policies to pass. The pilot starts when Windows reaches its normal sign-in screen. Authentication stays in Windows. There is no credential store or automated sign-in step.

### Nine independent checks

| Scenario | Strongest evidence and remaining boundary |
| --- | --- |
| 1. Signed in and unlocked | Earlier installed VM 107 passed attended and unattended typing, notice and Stop. This round used a simulated endpoint and a signed grant. |
| 2. Locked | VM 107 previously reported locked and online. Native viewing, control, unlock and Stop while locked remain unsupported. |
| 3. Signed out | The installed path previously reported signed out and refused access. The VM 104 bounded preview used local arming. No unattended installed provider. |
| 4. Cold boot to Windows sign-in | A separate probe acquired a frame. General native control with persistent opt-in and no local action remains unverified and unavailable. |
| 5. Windows sign-in to intended desktop | The agent model invalidated the old authorization and required a new signed attempt and notice. No real login, intended-user proof or single-viewer handoff. The hypervisor trial is excluded. |
| 6. Disconnect and reconnect | Earlier signed-in VM trials preserved an unsaved editor. Chromium reconnected to the same simulated target with a new attempt and rejected a replacement. |
| 7. Reboot and reconnect | No current signed build has demonstrated retained identity, retained opt-in and renewed access after reboot. A new connection needs a fresh target and grant. |
| 8. Revoke during control | Earlier installed VM 107 confirmed policy revocation. This round exercised signed browser control, policy demotion, Stop and receipt handling with a simulated endpoint. Pre-login and physical revocation remain open. |
| 9. Switch users and reject stale sessions | A simulated replacement on the same enrollment reproduced a stale Reconnect opening a new socket. The corrected viewer rejected it. Physical switching and held-input cleanup remain pending. |

### Current development evidence

Working tree based on `0cb802b` on 10t7, excluding the separate unfinished MCP job changes. The unsigned Windows x64 GNU debug agent built with SHA-256 `bd356889fa3e04cd103137e5f4f3f0988a251fcfc6c2a1761888005ed24eb5fa`. Windows cross-target Clippy passed. VM 107 was running but both guest-agent probes failed. VM 104 was stopped. No new installed Windows, physical, protected-signing or hardware MFA result.

- Linux library runs passed 238 checks across agent, domain, protocol, server and web with two ignored. The portable agent tests cover enrollment-bound pin parsing, signed field substitutions, missing signatures, replay, local opt-in, notice, expiry and invalidation of sign-in authority at a desktop change. The local notice in the model is a synthetic event.
- Disposable PostgreSQL passed four admission, one audit and one policy test. A missing or mismatched signer made the device unavailable for desktop while it remained online. Both viewer modes were refused and no attempt was inserted. The compiled MCP client was denied access using native desktop attempt IDs.
- Real Chromium and a simulated endpoint used the enrolled TLS gateway, a disposable signing key and the same verifier as the Windows agent. Before the reconnect fix, swapping the sole target after Stop increased the socket count from two to three. Afterward the count stayed at two, the attempt count stayed unchanged, the canvas stayed cleared and a fresh explicit view request reached the replacement. The separate passkey return test used a software authenticator and a mock provider.
- In a disposable server copy, replacing the displayed technician after signing failed the browser test at endpoint verification. After restoring the source, the test passed in 38.90 seconds. All 14 code, manifest and test files matched the local tree by SHA-256. The parity gate ran 23 Python checks, 19 adapter tests and four compiled integration cases. Existing desktop MCP gaps remain open.
- Reproduce with the [desktop QA checks](../scripts/desktop-qa/README.md), `cargo test --locked -p flyw8t-agent --lib desktop_policy::` and `cargo test --locked -p flyw8t-server --test desktop_admission --test desktop_policy --test desktop_audit -- --include-ignored` on the disposable worker. See [signer configuration](agent-protocol.md#signed-desktop-opens). Existing unpinned deployments retain the signed-in-only legacy path.

**Next physical decision point.** On an isolated enrolled pilot, first establish whether the protected sign-in participant can reliably identify the intended desktop, show the technician and provide a continuously available local Stop while independently delivering a real frame. Refuse control if any of those proofs is missing. Then test bounded control and cleanup before operator authentication. A single viewer must release held input, end the previous attempt, authenticate the intended new logon and obtain fresh authority before displaying it. An unexpected user switch must stop instead. Record only identities of test builds, opaque attempts, aggregate timings and outcome receipts. The physical release gates below remain open.

## Consent evidence follow-up · 2026-12-26

The original VM 107 rows below remain unchanged. They captured different browser messages for Deny and timeout, and two durable unknowns. No one can safely reconstruct those decisions from the browser.

The updated Windows participant reports a Deny button event or a displayed prompt's own 55-second deadline on an ordinary signed-in desktop. This leaves up to five seconds inside the existing 60-second admission window for startup and delivery. A timeout means the prompt expired without approval. It says nothing about who saw it. Pending window dismissal, service startup failure, legacy ambiguous events, transport loss and a browser deadline cannot establish either decision.

The server requires `desktop.prompt_outcome.v1` on the authenticated connection, Ask first, a pending matching binding, current authority and a timely transaction. Device Activity distinguishes `device.native_desktop.consent_declined` and `device.native_desktop.consent_timed_out`. Both refuse access. Neither records a session start. A confirmed end still needs the matching endpoint receipt. Missing evidence keeps its original uncertainty.

| Evidence | Observed result |
| --- | --- |
| Linux domain and PostgreSQL on 10t7 | Five desktop domain tests, three admission tests and the atomic receipt test passed. Cases include stale bindings, replay, forged notice responses, legacy agents, late reports and local Stop. |
| Chromium with a simulated enrolled endpoint | The visible viewer cleared on each refusal. SQL returned exactly one matching device audit event per attempt. Reconnect, input, Stop and policy revocation passed again. |
| Real MCP executable | A screenshot-scoped client could neither read support status nor capture with a native attempt ID after refusal, timeout, an unconfirmed attempt or an established session ending. |
| Windows | Cross-target agent Clippy passed for Windows GNU. Installed prompt, timer, local Stop and typing observer verification with this build are pending. No new VM 107 run, cold boot, lock-screen access or release acceptance is claimed. |

## Native cold-boot acceptance remains open

**Target for #57.** An authorized administrator uses **Request control** once in Edge on another computer. The enrolled Windows 11 x64 computer has booted with nobody present, RDP disabled and persistent endpoint opt-in. After Flyw8t MFA and any passkey check, the administrator sees the actual Windows sign-in screen, signs in through Windows, reaches the intended desktop, disconnects and reconnects to the same work. No local action, temporary approval, extra enrollment or hypervisor console may supply any part of this path.

| Check | Current limit |
| --- | --- |
| Console state | The service can report a Windows observation independently of available targets. VM 104 restarted with the same installed service and LogonUI active. A state report alone never grants access. |
| Consent | The device page shows the saved preference and the agent's confirmation separately. Missing local opt-in keeps the request attended. No eligible person means **Ask first** cannot proceed. |
| Sign-in and lock | The default service requires an unlocked user desktop. The x64 sign-in feature adds a separate signed-out target under Notify with Stop. Locked desktops remain unavailable. |
| Trust and continuity | VM 104 used pinned grants. A desktop change ends the old attempt and requires fresh admission. There is no verified handoff to the intended new desktop within the same viewer. |

For a physical pass, record signed server and agent revisions, Windows build, browser, device and attempt references, connection times, receipt outcomes and an independent confirmation of the intended user session. Verify the local notice, local Stop, loss of technician access, removal of opt-in, policy tightening and release of held input across transitions. Test lock, user switch, Ask first, view-only and reconnect separately. Keep credentials, screen content and typed input out of the record. A disabled button on a signed-out device is a reproducible failure of the unattended milestone.

## Repeatable desktop QA, 2026-12-26 UTC

Use the [focused desktop QA checks](../scripts/desktop-qa/README.md) before requesting operator time. The routine path uses Chromium, a disposable database, the Flyw8t viewer and a simulated enrolled endpoint. A separate Chromium process receives the relayed input on an offline test page. The driver reads only that page's trial ID, status and count.

On 10t7, attempt `7da081ad-c0b3-4776-a1ba-1bccdf57fa9e` rejected the missing period as incomplete on trial `bd5981579b4d`. Fresh trials `1bc667326d01` and `bc151ae3e666` both produced stable 29/29 matches. The browser run also checked pointer focus, approval, denial, timeout, Stop, view-only, reconnect, policy persistence and revocation from a second tab. The separate simulated passkey case passed. The offline fixture passed 64 synthetic trials and three browser sizes. Four Rust checks covered malformed or incomplete evidence, lost observation, a changed ID and failure after an initial match.

**Fault injection and recovery.** A disposable copy of the simulated receiving adapter dropped the period. The ordinary key sequence still passed, but the complete trial failed with 28 characters where it required a match. With the adapter restored, attempt `757ab879-5e69-4864-a503-8c76097b9423` recorded one incomplete trial and two fresh matches. The browser and passkey cases both passed again.

**Installed target pending.** The Windows observer parsed and its window checks compiled in PowerShell on Linux. VM 107 was locked with the existing 0.3.1 service. The guest management channel became unavailable during preflight. No new Windows delivery or consent result was recorded. The earlier Notepad evidence below came from the operator.

## VM 107 console status and consent, 2026-12-26 UTC

**Development verification only.** VM 107 (FLYWAT-ALPHA) was already running Windows 11 Pro x64 build 26200 with RDP disabled. The existing canary stayed installed. A second 0.4.0 Windows GNU development build used separate service, display and directory names to avoid touching the canary's enrollment. Its unsigned SHA-256 was `37d17f1a87f1b47ddbce5001b0ed6f9ec66c009f3244843ee141c1d35d1f2dfe` on the build worker, staging media and installed path. The consent and desktop code was unchanged by those naming adjustments. A disposable Flyw8t server, PostgreSQL and Chromium ran on 10t7 with a software passkey and test MFA. The server identified the enrolled Windows guest from its authenticated connection and inventory. Neither desktop lab provider was armed. The guest had a shared LAN adapter. The temporary TLS forward accepted the guest's address only.

| Check | Observed result |
| --- | --- |
| Signed out and connected | Guest management reported LogonUI with no interactive user or Explorer. The browser reported nobody available to approve. **Request control** was disabled. Attempting the action at 03:27 UTC produced zero sockets, zero frames and no desktop attempt. |
| Offline and reconnect | Stopping only the disposable service changed the refreshed page to offline at 03:28 UTC. After the service restarted at 03:29 UTC, the same page showed signed out and online again. The original canary remained running. |
| Signed-in attended control | The operator signed in locally and maximized a blank Notepad. Chromium completed a software passkey check before opening socket 1. The browser received an approval-required status with no picture. Attempt `b288e573-cbee-4064-9ce7-46156aa9b66e` started at 03:33:17 UTC. First picture took 51,916 ms including the local decision. The browser clicked the editor and typed the fixed 29-character sentence. The operator confirmed all characters including the period. |
| Local Stop | The operator pressed Stop on the Windows notice. The same attempt ended with a successful `local_stop` receipt at 03:34:32 UTC. The browser cleared the canvas, reset its frame count and disabled input. |
| No response | Request `8e1f4581-0bcd-48fe-b617-a3128354c7d3` waited from 03:34:45 to 03:35:45 UTC. The browser showed a timeout and closed with no frames or input. |
| Deny | Request `a14ffd80-ee50-4b31-8586-a2fed36d4f22` at 03:36:57 UTC showed denial and closed by 03:36:59 with no frames or input. Neither unsuccessful request had a start receipt. The audit recorded `outcome_unknown` for both, so the distinction is browser evidence only. |
| Consent changed during passkey verification | At 03:37:37 UTC the test administrator enabled the workstation preference with local opt-in in place. The browser paused at passkey verification. Removing endpoint opt-in before confirmation returned the browser to Ask first with a changed-request error. A second request started in Ask first. Restoring opt-in during verification produced the same error. At 03:38:47 UTC the counts were still three sockets and three attempts. Neither return opened a viewer. |
| Signed-in unattended control | A fresh **Request control** completed a software passkey check before socket 4. Attempt `43d08c28-42ca-4aca-b98a-2840759b3d8a` started at 03:40:04 UTC. The browser received `approval=false` and showed the first picture after 2,872 ms. The operator confirmed the complete second sentence, a visible Stop notice without an approval prompt and removal of that notice on revocation. |
| Live policy revocation | The administrator removed the workstation preference at 03:40:24 UTC during control. Flyw8t recorded a successful `revoked` end receipt at 03:40:25. The viewer closed, cleared its picture and disabled input. Refreshing the page showed Ask first. |
| Locked and connected | The operator locked Windows. At 03:41:39 UTC the refreshed page showed locked, online and unavailable for control. There were still four sockets, no picture and no input. |

The installed-agent fixture passed with zero support invitations. The test used a development tree based on `b64c390` and disposable device `def7f4de-64e9-4627-8a1c-e422a319f188`. Afterward the test service, its opt-in, files and staging disc were removed. The original service was running with its previous executable hash and RDP remained disabled.

**Regression coverage.** The running VM server predated one additional fix that discards a confirmed passkey return if the target becomes unavailable. A PostgreSQL regression exercised loss and restoration of the same target. On the final sources, 233 library tests, 18 fleet tests, four PostgreSQL cases and two simulated Chromium cases passed on 10t7. Two library cases remained ignored. A server integration test also verified that an online agent lacking desktop support and an offline device produce different messages and both disable control.

### What the remaining gaps mean

- **Windows session boundary.** The service runs in session zero. The current participant requires a signed-in user's token and the ordinary unlocked input desktop. A signed-out machine cannot supply that token. Lock changes desktop eligibility, and the participant stops when the desktop changes. See [Microsoft's service interaction guidance](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services).
- **Implementation scope.** This version has no installed sign-in or lock-screen provider, secure-desktop notice and Stop, or authorized transition into the intended desktop. It also lacks independent signed-grant enforcement in the live relay. The Windows session boundary alone does not establish that these product features are impossible.
- **Verification scope.** The VM exercise cannot establish signed physical-machine acceptance, live identity-provider MFA, UAC, headless behavior, direct WebRTC or forced TURN. The earlier hypervisor sign-in and short native preview remain separate experiments.

## VM 107 signed-in native desktop, 2026-12-23

**Passed on the isolated test server.** This test used the Flywat 0.3.1 line recorded at `f94d6db`. The successful sudo return ran before the final cancel-link correction. The simulated Chromium suite then passed both desktop admission tests including cancellation. Chromium on 10t7 used the device page and a software passkey. A second enrolled Windows service on FLYWAT-ALPHA used an unsigned x64 development build with SHA-256 `e0152f66627d8be7ae43a9b062a0282a154d4615b430304ce1c2137b9fb7a4df`. The Windows session was already signed in. The test had a separate database, enrollment and TLS listener. The operator added a shared LAN adapter. The Proxmox console bridge stayed disconnected. The Windows agent supplied display and input.

| Check | Evidence |
| --- | --- |
| Workstation policy | Endpoint opt-in plus an administrator policy change allowed a visible notice with Stop and no local approval prompt. The test reverted its policy to Ask first. Both changes were audited. |
| Separate browser | First visible frames arrived after 1,866 ms in view-only, 2,641 ms on control and 2,433 ms on reconnect. These are launch times including authentication, not input latency. |
| Expired sudo | The browser prompted before opening the control socket, verified the software passkey, returned to the device and resumed control once. |
| Interaction | The browser clicked the editor and typed “The factory is still running.” at 35 ms per key event. The operator confirmed the exact sentence and period in Notepad and its survival after reconnect. One paced trial does not establish burst reliability. |
| Local Stop | The operator pressed Stop. The viewer closed, cleared frames and disabled control. The fixture verified start and end receipts including `local_stop`, no unknown outcomes and zero support invitations. |

This trial does not establish hosted passkey acceptance, native pre-login, lock recovery, UAC, physical Windows support or release readiness. Simulated media and the VM 104 hypervisor run are separate evidence.

### Hosted Flywat on VM 107, 2026-12-23

**Signed-in unattended control confirmed by the operator.** [Alpha build and smoke test](https://github.com/spilloid/flyw8t/actions/runs/51407556686) produced `sha256:b58ea7268fb82bdd091a8a102c6e067acbbca746a98a4c207c1bed6f0a9e9a1c` from `f94d6db`. HomeLab commit `3bc7273` removed the pilot mount, init container and temporary canary configuration. The alpha pod was ready with zero restarts. Migration 27 applied. Public health, protected routes, Authentik redirect, viewer JavaScript and console assets passed verification. The stable deployment retained its previous 0.3.0 image.

The temporary enrollment, TLS listener, test database and staging disc were removed. The existing automatic Windows service retained its original enrollment key and connected to Flywat at 18:38:26 UTC using the same unsigned 0.3.1 executable tested above. The original signed 0.3.0 executable was verified and retained on VM 107 for rollback. Local desktop opt-in was confirmed. No hypervisor display or input adapter was used.

- At 18:39:32 UTC the first hosted connection still used **Ask first**. It required local approval and ended after about 4.1 seconds. The endpoint recorded `revoked`. The deployed relay also produces this cleanup reason after a server Stop, so the initiating cause is unresolved.
- At 18:43:11 UTC Flywat audited the administrator's workstation policy change. Only FLYWAT-ALPHA had unattended access enabled. The next session started at 18:43:35 UTC. The operator confirmed success after a request to check idle and pointer behavior. Flywat recorded `local_stop` at 18:47:00 UTC, about 3 minutes 25 seconds after the start. The enrollment stayed connected. This run ended before the five-minute expiry. After Stop, the automatic service and local opt-in were active, both adapters were up and neither disposable service nor temporary state directories remained.
- **Simulated follow-up only.** Local candidate `b68d739` separates failed access checks, transport loss and Windows helper exits. A session-row lock on the disposable database reproduced a verification timeout while the agent stayed registered. The regression verified that Stop was still sent. A simulated desktop change rejected access while locked and refused an earlier ticket and stale frame after a fresh target appeared. Chromium delivered a single burst of 60 alternating key events, a held Shift and the release on blur. This follow-up was kept local during hosted use. No claim of real Windows burst, lock, sign-in or UAC success follows from it.

## Enrolled Windows desktop candidate

**2026-12-23 · No-go for a signed personal pilot.** This pass started at local commit `307e3fb` on the 0.4.0 line. The server and header checkpoint is `c410f50`, the signed-in Windows participant is `79e2a23` and the integrated browser checkpoint is `eb122da`. Hosted Flywat still ran the 0.3.1 canary `f9be378` when checked. Its **Join Session** handler looks up existing attended support or offers an invitation. It cannot grant desktop access or initiate desktop sudo. The canary uses a separate operator-approved hypervisor provider. Its migration 24 adds browser RDP, while migration 24 on this branch records hosted workspace owners. Keep those database histories separate. No deployment or production endpoint update was part of this run.

### Installed Windows trial on VM 104, 2026-12-23

**Partial pass. Keep #57 open.** The unsigned x64 0.4.0 development agent from `6f7b4d7` had SHA-256 `566bc2b3666f864c94d8223fcf9f5de42b4c19a2601f302c5729e0788aa0adf5` in staging and after installation. The VM cold-booted from a stopped baseline before installation. The Windows service used a disposable enrollment and a private TLS server on 10t7. Chromium ran on 10t7, separate from Windows. Neither lab provider was armed. The hypervisor console bridge stayed disconnected. Guest management handled setup and process checks only. The operator signed in locally as a disposable standard user and opened Notepad. RDP was disabled. The operator added a shared-LAN NIC during the run, so network isolation of the guest was incomplete. The server, test identity and database were separate from both hosted environments.

The first fixture expired before a viewer opened. A fresh fixture received the following results with one enrolled device and agent connection. Times measure browser click to first visible frame including human and passkey delays. They do not measure input latency.

| Check | Evidence | Verdict |
| --- | --- | --- |
| Ask first | The operator denied view. A separate unanswered view expired. Both requests closed with the viewer hidden and zero frames. | Passed in browser. Both audit rows ended as `outcome_unknown` before any observed start. |
| Native view and local Stop | Approved view started in 7,996 ms. The decoder advanced from 37 to 342 frames in 41 seconds by worker samples. Local Stop cleared the picture and produced an `ended.local_stop` receipt. | Passed for this VM. |
| Expired sudo | The fixture expired sudo in its isolated database. The header action reached the passkey page at socket count 2. Confirmation through Chromium’s virtual authenticator returned to the same device, opened socket 3 in control mode once and cleared the pending action. First frame at 4,310 ms. A later ordinary control click also prompted at count 6 and resumed at 7. | Passed with a software authenticator. Operator MFA in Edge remains untested. |
| Control and reconnect | Three browser closes cleared the canvas and produced three `ended.revoked` receipts. Two Reconnect clicks required fresh consent. First frames arrived at 3,070 and 3,707 ms. Notepad PID 5068 in session 1 persisted. The operator confirmed both the original partial text and the later complete sentence survived disconnect and a fresh connection. | Passed for unsaved session continuity. |
| Pointer and keyboard | For the third trial the operator placed the caret on line 1, left line 3 empty and parked the pointer away from the target. The browser clicked low in the editor and typed the fixed sentence. The operator confirmed all 29 characters on line 3. The first two trials produced only 20 and 27 characters respectively. | Mouse placement passed. Keyboard delivery is unreliable. No measured key-to-pixel latency. |
| UAC investigation | Windows reported EnableLUA and PromptOnSecureDesktop enabled. The operator later confirmed triggering UAC twice. The browser recorded one closure as unavailable and cleared the picture. Only the session 0 service remained. The final audit outcome was unknown. | Interruption observed. No proof of secure-desktop viewing or input, exact timing relative to either prompt, or automatic recovery. The test called for cancellation without approving elevation. |
| Windows sign-in | After the operator signed out, LogonUI was present and the installed service was running in session 0. On refresh the header control was disabled. Requesting it again created no socket, attempt or frame. | Native sign-in unavailable. |
| Lifecycle and scope | Seven attempts, five visible sessions, zero invitations and no Support navigation. The operator-driven fixture finished with five first-frame observations. A denial or timeout can reach the viewer without a first-frame receipt. The receipt observer records loss of observation as unknown. | Preserve these unknowns until there is separate authenticated evidence for pre-start refusal and cleanup. |

The agent in this earlier trial advertised a target only for an unlocked signed-in console. `desktop_live.rs` rejects other desktop types. The participant in `desktop_policy/local_ui/consent_window.rs` requires the Default input desktop on WinSta0. An inaccessible or changed desktop fails that check. A supported sign-in path needs its own authorization and lifecycle evidence. Keep Windows protections in place.

**Restoration.** The original 0.3.0 executable, configuration and enrollment key passed the in-place comparison before test-account removal. The service retained its automatic startup path. The original agent was not started against the shared LAN during cleanup. The test account, profile, staging files, password handoff, private TLS listener, database and disposable worker directory were removed. VM 104 returned to stopped with the operator’s added NIC and the pre-test recovery snapshot retained. The snapshot predates the NIC. A subsequent boot and original-service reconnect have not been tested.

**Simulation follow-up.** The extended Chromium regression at `2e9400e` checked the exact sequence of all 60 press and release events at a simulated enrolled endpoint, including Shift, punctuation and repeated letters. Both browser regressions passed with the pilot feature, and server browser-test Clippy passed with warnings denied. The real VM run preceded the stricter final fixture assertions. No repeat of those assertions on Windows is claimed. The simulated pass leaves the cause of missing Windows characters unresolved.

**Console redesign, simulated endpoint, 2026-12-23.** Both Chromium desktop admission tests passed against the [redesigned device page](console.md) on the isolated Linux worker. The header displayed a live connection beside a 24-minute-old inventory report. The browser exercised passkey return, video decoding, control and reconnect. The T and R shortcuts reached the expected device-specific terminal policy form and script picker with navigation intercepted. VM and physical acceptance remain unchanged.

### How to use the local candidate

1. On a compatible enrolled Windows x64 workstation, sign in locally and leave the physical desktop unlocked. The installed service must report the current desktop policy and an eligible Windows session. Refresh the device page after a policy change or reconnect. Earlier agents lack this capability.
2. In an HTTPS browser with H.264 WebCodecs, open **Devices**, select the PC and click **Request control** or **View only**. Choose the intended session if prompted. Follow the passkey prompt when required. Cancelling starts nothing. Each successful return is good for one request in that tab.
3. Under **Ask first**, the local user must approve the named technician and requested mode. **Deny**, prompt failure and timeout leave the picture blank. Under **Notify with Stop**, the connection notice must be visible first. Click the picture for keyboard focus. **Close session** ends the viewer and leaves Windows running. **Reconnect** checks authorization again. A grant expires after five minutes even when sudo is refreshed elsewhere.
4. Administration is separate from connecting. Use **Organizations → company → Remote desktop** to require user approval. Enabling this setting clears workstation exceptions. Turning it off leaves the exceptions cleared. Under **Devices → PC → Manage → Remote desktop**, the workstation setting defaults off. Policy writes require an administrator with fresh sudo. The view reports whether the active connection has applied the current policy.
5. For an approved workstation, an administrator can enable the additional local opt-in in elevated PowerShell with `& "$env:ProgramFiles\flyw8t\flyw8t-agent.exe" desktop-policy enable`. Use `status` to inspect or `disable` to revoke it. The record is bound to the enrollment, stored in the protected agent state directory and checked during access. Only administrators can connect without an approval prompt. A technician always uses Ask first.

The signed-in participant runs as the user on the ordinary physical desktop. It captures the primary monitor through GDI and scales to at most 1280×720. Media Foundation encodes Annex B H.264 at a target of eight frames per second. The enrolled agent socket and browser socket terminate at the trusted server, which handles video and input. This path requires TLS and a trusted server. It has no peer-to-peer media or TURN path. The running agent checks local opt-in, user session, policy revision and attempt binding. It stops after loss of server renewal. The enrollment channel authenticates legacy grants. [Pinned grant verification](agent-protocol.md#signed-desktop-opens) requires independent provisioning. Installed verification and signed policy distribution remain open.

### Earlier component and simulated evidence

| Environment | Observation | Limit |
| --- | --- | --- |
| Hosted Flywat, VM 107, operator report | The operator saw Windows sign-in, first-profile creation and the user desktop without losing the picture during the transition. A viewer connection failure was also reported. | The canary used the hypervisor. The failure cause was not isolated by this run. |
| Simulated Windows, Chromium on 10t7 | A temporary enrollment answered the real gateway challenge over TLS. The device header opened the browser socket through admission. The fixture acknowledged policy, sent a synthetic blue 64×48 H.264 frame and supplied bound receipts. The test checked no picture before the receipt, decoded pixels, keyboard press and release, pointer down and up, reconnect with a new attempt, local Stop, view-only and zero invitations or Support visits. | The endpoint reports Windows in a disposable database. The browser and server shared a Linux host. No physical keyboard, user or Windows display participated. |
| Browser passkey and PostgreSQL | Chromium with a virtual authenticator and a mock lab provider tested cancellation and one-time return. Separate HTTP and socket tests exercised company scope, role refusal, stale sudo, target choice, wrong connection, approval denial, timeout, policy tightening and lifecycle evidence including unknown outcomes. | No operator MFA or production identity provider was used. |
| VM 104, bridge disconnected | Cold boot at 14:15:44 UTC. Windows 11 Pro build 26200, LogonUI in session 1, RDP disabled and original agent running. The signed-out console test refused the interactive participant. | **Native sign-in blocked.** There was no browser sign-in, first-profile setup or interactive signed-in control run. No foreground replacement agent ran. |
| VM 104, Windows components | Eleven policy, NTFS, input-mapping and signed-out checks passed. Two native Media Foundation tests passed. Each of two synthetic 1280×720 streams emitted at least 16 pictures for 24 submitted buffers and started with an independently decodable keyframe. Twelve additional endpoint receipt, update and rollback checks passed, including unsigned rollback rejection. | Synthetic pixels and disposable file fixtures only. Interactive prompt, Stop, Windows input delivery, held-key release, post-reboot opt-in and end-to-end latency remain unverified. |
| Packaging | The unsigned x64 Windows GNU debug agent built on 10t7. SHA-256 `d970cbc820b9153ff68513d3dc24bc619db0db2dba498e506db38a6a2ec3d91d`. The nine-file release inventory check accepted synthetic fixtures and rejected changed, extra and missing assets. | The installed lab image reported `NotSigned`. No signed MSVC candidate was available. The signing workflow requires a reviewed main revision and the release environment. No workflow dispatch, install, upgrade or rollback was performed. |
| Physical Windows pilot 1 | Pending | Separate Edge client, hardware capture, UAC and input latency required. |
| Physical Windows pilot 2 | Pending | Separate machine, network, reboot, local Stop and headless behavior required. |
| Direct WebRTC | Pending | Record selected ICE pair and timings on each pilot. |
| Forced TURN | Pending | Require relay-only evidence on each pilot. |

The optimized helper test took 0.54 seconds for two 24-buffer synthetic streams combined. The initial unoptimized run of both encoder tests took 18.69 seconds. These measure test execution on the VM. They cannot establish capture rate, first-frame, reconnect or keyboard latency. The VM's original service remained running, its enrollment remained present and RDP remained disabled before shutdown. All eight temporary files were removed and VM 104 returned to stopped.

The final worker runs passed 233 library tests across the agent, domain, protocol, server and web crates, 18 fleet tests, 21 PostgreSQL integration tests and both desktop browser cases. Two unrelated library cases were ignored. The default browser case was repeated with the lab feature enabled. Windows agent and Linux server/web Clippy checks passed with warnings denied. The existing workspace manifest warning about an unused server dependency remains. An isolated network initially broke the executor ping timeout fixtures. Both passed on the worker's normal container network. A discarded temporary database interrupted an intermediate run. The full database and browser checks passed on a fresh instance.

**Next acceptance run.** Repeat the full sentence at several typing rates with a stable foreground editor and compare aggregate input counts at the browser, relay and participant without storing keys or screen contents. Verify held-key release, Notify with Stop, policy tightening and UAC separately. Repeat the cold-boot case from Edge when a supported sign-in provider exists. Test both physical PCs and both network paths independently.

The regression tests are in `crates/flyw8t-server/tests/support_browser/desktop_admission.rs`. The simulated relay test runs without the pilot feature. The mock passkey test and the manual installed-agent fixture require `desktop-pilot`. Select individual ignored tests. Never run the complete ignored suite against a live installation.

For the manual test use a private disposable PostgreSQL database, Chromium, an empty protected `/check/private` directory (0700) and the isolated agent TLS path to loopback port 19445. Run `cargo test --locked -p flyw8t-server --features desktop-pilot --test support_browser installed_windows_console -- --ignored --nocapture`. Deliver the single-use enrollment handoff privately within 15 minutes. Never print it. Use only a dedicated disposable enrollment. The 45-minute operator loop reads one action at a time by atomic rename to `private/action` and reports non-content state in `private/status`. Start with `view` and local Deny, then `view` with Allow and local Stop. Use `expired-control` with Allow, then `notepad` only after the operator confirms an empty maximized test editor. Verify the result locally. Use `close` then `reconnect` with new consent and verify the same unsaved document. Use `close` then `finish`. For a signed-out check, have the operator sign out before `refresh`, verify the control stays disabled, then use `finish` from idle. The driver cannot attest text accuracy. Remove test identities and private files after the run.

### Repeat the VM 107 consent checks

Use the same private fixture with `FLYW8T_INSTALLED_WINDOWS_VM=107`, `FLYW8T_TEST_CONSENT_MATRIX=1` and the private listener address in `FLYW8T_TEST_AGENT_TLS_IP`. Start signed out with a disposable enrollment and local opt-in off. Wait for each status change before the next action.

1. Check signed out, stop only the disposable service and use `refresh` to check offline. Restart it, refresh and confirm signed out again.
2. Batch the local sign-in and consent decisions. Refresh after sign-in. Use `allow-stop`, `timeout` and `deny` for the three attended requests. Read the pending `cue` in status and send each cue only once per socket. The timeout needs no operator response. Let telemetry establish what happened. An unexpected decision leaves that case pending. Use the separate automated typing run for text delivery.
3. Enable local opt-in for this enrollment, then use `notify` to save the workstation preference. Use `hold-passkey`, wait for the sudo page, disable local opt-in, wait for the agent update and use `confirm`. Repeat in the other direction. Check for a changed request with no new socket or attempt each time.
4. With both settings enabled, use `expired-control`. Check for a passkey before the socket, a visible notice with Stop and no approval request. Use `revoke` during control to remove the workstation preference. Verify that the picture clears and input stops. Check the audit. Have the operator lock Windows and use `refresh` to verify that the workstation remains online with control disabled. Use `finish`. Remove the disposable opt-in and service.

## Evidence by environment

| Environment | Observation | Limit |
| --- | --- | --- |
| Simulated, 2026-12-22 | An enrolled Linux fixture on 10t7 sent lifecycle receipts for synthetic H.264. Chromium rendered blue pixels and the browser DTLS certificate matched. The fixture marked its database row as Windows. | No Windows console was present. |
| VM 104, component check | A Windows worker on the signed-out interactive console acquired a 1280×800 DXGI presentation. Local request `2a10d438-1bdf-4b5d-be29-d7a6299cbf5e` was spent. | Dimensions only. |
| VM 104, integrated still, 2026-12-23 05:08 UTC | After cold boot of Windows 11 Pro x64 build 26200, LogonUI ran in session 1 with no logged-in user. RDP was disabled. Chromium on 10t7 opened the enrolled device page, requested a fresh Winlogon presentation, rendered 640×400 grayscale in 10,450 ms and cleared the canvas on Close. All 256,000 pixels were opaque gray, 255,998 were nonblack and the range was 0–255. | One presentation. The test does not distinguish the lock curtain from the credential panel or prove text readability. |
| VM 104, live view, 2026-12-23 05:13 UTC | The separate Chromium browser rendered eight ordered, encrypted presentations of the Winlogon desktop. After the first appeared, the Proxmox operator sent Space to the virtual console. 252,277 of 256,000 pixels changed between the first and last frame. Close cleared the viewer and the audit showed exactly one successful start and one successful end for the same attempt. | Independent stimulus. This run tested live changes in view-only mode. It did not exercise Flyw8t input. |
| VM 104, interactive alpha, 2026-12-23 12:20–12:24 UTC | **Passed.** Chromium on 10t7 signed in to a cold-booted VM, opened Notepad, typed a complete test sentence, disconnected and verified it on reconnect. View-only and live logout also passed. | A separate live Windows enrollment gates the browser. The hypervisor supplies the display and input through the [lab adapter](../scripts/desktop-alpha/README.md). |
| Physical Windows | Separate test-window and practice-board results are recorded in #57. | No physical endpoint has passed this integrated pilot. No Edge, hardware GPU, physical console, UAC or headless acceptance follows from VM results. |

### Integrated still provenance

Local approval `6162220e-433c-46b2-be0c-da9d5e5eb2c3` authorized a pinned worker that exited with `0x42800320` (1280×800). The running installed service retained its original enrollment. A separate test instance of the Windows agent enrolled into a disposable TLS server, authenticated its outbound socket and sent Windows inventory. The server selected this device using its enrollment token hash and live connection. No OS override was used. The test admin completed password, TOTP and software passkey checks through the application router. The separate browser received that session cookie via its test driver. This does not exercise a real identity provider or an operator completing MFA in Edge.

The VM worker encrypted the frame for the browser's ephemeral key before handing it to the agent. The server checked the tenant, admin session, CSRF token, live connection and successful lifecycle receipts before returning the envelope. The application test checked visibility and pixel statistics in Chromium. No screenshot, password, session cookie, private key or token belongs in this ledger.

| Initial VM binary | SHA-256 |
| --- | --- |
| Agent test supervisor | `d519ab059b9c0c63b1857ac15490d4479f625136a45438484dd48ee36ab2a031` |
| DXGI worker | `4d7c4f9c40a2d14c8583984cdddb1490d3c87f086f88dba84853a522200aaf99` |

### Live view provenance

On VM 104, local request `756fc27b-2693-4e76-8d18-a4ffba4487af` produced eight successful worker exits reporting 1280×800 in session 1. Disposable enrollment `bf9f2adc-44a8-4fe5-b0ad-c2f269ca91ca` joined the pilot over TLS. Chrome/156.0.8078.108 on Linux displayed the first 640×400 frame at 12,612 ms and the last at 21,132 ms after Open. The Proxmox event was sent at 05:13:35 UTC. Both images spanned grayscale values 0 through 255. The test counted changed pixels in browser memory. These measurements describe a bounded preview over a forwarded TCP path. They do not establish H.264 performance, direct ICE, TURN or usability.

| Live view binary | SHA-256 |
| --- | --- |
| Agent test supervisor | `5e5075b78e34a3465153f4116c56c7a7f159503fb3d88ee16331b32af3bcec72` |
| DXGI worker | `c1eb8976bf0e6a7b866d774e264dde3ef9e99b25e6ef1982711739784c8132f9` |

### Browser interaction and lifecycle

All runs below used the same isolated Windows VM and a separate Chrome/156.0.8078.108 process on 10t7. Each row used a fresh private enrollment. The browser automation clicked the device-page controls through Chrome DevTools. No human entered Windows credentials.

| Trial | Local request | Evidence |
| --- | --- | --- |
| Escape with sign-in panel already open | `a6e35e73-f163-4174-8c9e-42b98f2e855e` | **Failed visual acceptance.** First frame at 10,599 ms. The browser got 202, a worker acknowledged the pair and replay failed. Zero pixels changed in 18,293 ms. An independent hypervisor check showed Escape could reveal the credential panel starting from the lock curtain. |
| Escape starting on lock screen | `dcb9e506-65f8-4f56-8e61-8099c4f104d3` | **Passed the limited gesture.** No setup key during the run. Device `6567c191-d01c-444f-aba1-5a03dde8319e` displayed frame one at 534 ms. The browser queued exactly one Escape. The Windows worker reported a complete press and release at sequence 2. The eighth frame appeared at 8,409 ms. 252,275 pixels changed and the two brightness counts matched independent console observations. Replay after Close was denied. The same attempt had successful start and worker-exit audit records. |
| Logout before explicit cancellation | `24859b1d-0334-4803-b655-50426ee4b555` | **Partial.** Chromium cleared after one frame. The observer recorded an unknown end and the agent reported an unexpected TLS EOF. The agent had already acquired a second frame. |
| Logout with explicit cancellation | `12a206f0-4b1a-43d1-9348-0157043cc7e1` | **Passed.** First frame at 10,358 ms, only one rendered. The revoked session received 401 on the gesture route. The original socket confirmed cleanup after the in-flight worker finished. The two successful audit rows shared the same attempt and the final reason was `revoked`. |
| Browser Close before completion | `5e508450-8559-4d59-81b8-b70e33f1bfb1` | **Passed.** On `ff13ed3f-de27-4025-a0c9-887460ee8ccf` the first frame arrived at 515 ms. The control was absent. The server returned 403 for a gesture request before and after Close. Only one frame rendered. The canvas remained cleared with the tab open. The Windows worker finished and the agent confirmed cleanup. |
| Escape on the cancellation-aware build | `057e3225-debe-4f2c-9367-2f7349584fe7` | **Passed.** On `42258608-57c8-464b-986f-7dcdca3b1795` the first frame arrived at 2,760 ms. The browser made one gesture request, the worker acknowledged Escape at sequence 2, and 252,275 pixels changed. The eighth frame arrived at 10,435 ms. The replay received 409 and both audit events matched. |

| Trial build | Agent test supervisor SHA-256 | DXGI worker SHA-256 |
| --- | --- | --- |
| Escape and first logout | `4fb7c7418083cca741c5fbbe5700065ac24e467f6406f2235897792cbd7f7df7` | `1b4623bd84cebc4ebbd140360bc69723a6e68dacea4ce869077c409fc7a1797f` |
| Explicit cancellation | `86a1f726ff894d2e0a8faf6e5a3ef1e059041fbd61c0c1a2e0591f38e88c5631` | `c21fff6e49c9343ddfe3fd80cb06aeb62133511427ff40c355f115991e6f14f1` |

The final Linux test executable containing the console and browser harness had SHA-256 `3f7ed214a3e93ae0c7610c6b0f2edd5d7450a31989b42bb2d8bb08ef31745e90`. This identifies the tested binary only. It is not a signed console revision. The installed agent's service was running with the same original device ID after cleanup. RDP remained disabled. The private test identities, staging directories and test executables were removed from VM 104.

The Escape test exercises one fixed, locally approved gesture. It does not demonstrate general keyboard or pointer input, Windows authentication, or any signed-in session. The worker exits between pulls. One-shot approval does not exercise persistent Notify with Stop, and browser Close is distinct from local Stop. The server trusts the endpoint's authenticated dispatch bit. No image or key data is retained as evidence.

## Interactive VM alpha

At local checkpoint `765a853`, VM 104 powered on from stopped at 12:20:39 UTC. It ran Windows 11 Pro 26200 with RDP disabled. A separate foreground Windows agent supplied inventory and maintained the enrollment connection for device `9feeb6ab-4db4-4742-83ce-a22e7d4e4607`. Chrome/156.0.8078.108 on 10t7 used a test administrator session established via application password, TOTP and software passkey checks. The browser opened the actual HTTPS device page. The browser and server shared the Linux worker. The Windows guest ran on a separate host.

| Stage | Observation |
| --- | --- |
| Browser open | First WebCodecs frame at 2,101 ms from the control request. The 1280×800 H.264 stream ran through the sign-in transition. |
| Windows login | The browser selected the disposable account with a pointer click, verified the centered heading and password field, and submitted once. Windows reported a login at 12:22:25 UTC and Explorer owned by the test account in session 1. The browser waited through first-login setup. |
| Interaction | The browser opened Run, launched Notepad and typed the test sentence. In-memory OCR identified the File and Edit menus and the sentence, ignoring case. |
| Disconnect and reconnect | The broker confirmed cleanup. A new control lease on the same agent connection rendered in 1,352 ms. OCR verified the sentence before further input. The browser drew 58 frames in 4,003 ms, about 14.5 fps. A separate guest check after reconnect saw Notepad PID 2752 in session 1, started at 12:23:52 UTC. |
| Lifecycle | A third lease rendered view-only with the canvas out of the tab order. Signing out of Flyw8t in another tab ended a fourth live lease with reason `access_revoked`. The observer saw no redraw after clearing. The test verified four unique paired start and successful end audits and release of the provider after each connection. |

**Repeat at `4fd5104`.** VM 104 cold-booted again at 12:26:09 UTC. The test opened device `77d87da7-c29e-4b0c-b622-40840df20d6f` in 1,667 ms, signed in, created a fresh unsaved Notepad tab, verified the sentence, and confirmed it again on reconnect in 1,667 ms. All four audited sessions passed. The browser counted 58 frames in 4,001 ms with a median gap of 68 ms and a 95th percentile gap of 86 ms. The first substantial canvas change near the Run dialog came 2,353 ms after the shortcut. This single cold application response includes Windows scheduling and UI startup. It does not isolate transport latency.

**Interaction sample at `9fd19cb`.** A third run began signed out after logoff on the second boot. Device `aef4e726-3646-4bd5-aa27-e74c06772f5f` rendered at 1,692 ms and reconnected at 1,982 ms. The Run shortcut produced the first substantial visual change in 375 ms. Guest checks found the same disposable user's Notepad process (PID 7604, session 2, started at 12:32:06 UTC) from 12:32:06 through 12:32:34, spanning the disconnect and reconnect. The browser verified the sentence before further input. It then alternated Select All and Right Arrow ten times and verified the sentence again. From the browser keydown to a visible change over a word in the document, the median was **145 ms**, the 95th percentile **211 ms** and the maximum **213 ms** across 20 changes. The viewer drew 59 frames in 4,001 ms with a median gap of 68 ms and a 95th percentile gap of 87 ms. The view-only and live sign-out checks passed again. These are canvas observations on a private LAN. No physical display latency or WAN performance was measured.

The initial runs stopped before credential entry because full-screen OCR could not confirm both labels. The next run submitted once and Windows rejected sign-in. The adapter now maps Shift to the corresponding US key symbol and remembers that symbol through key release. The interrupted follow-up exceeded the enrollment deadline. The successful run used a fresh disposable credential after the first expired. No existing Windows account was used for sign-in.

The staged Windows foreground agent SHA-256 was `6c1bb773737562aecd26c5b3a87c312fa6bd4880862570d13b69ac9fa7e8e539`. The Linux console adapter SHA-256 was `0bf53c6ef1a0600046f01989a64c12d63058659c7d4b09296bc21034568d0cea`.

The test checks visible text and session continuity. A measured frame may repeat an unchanged picture. Times start at browser requests, excluding boot and enrollment. The trusted lab server receives video and input via the private VM console bridge. This is separate from the agent's bounded DXGI preview, hardware testing and direct or relayed WebRTC. A human operating the standalone runner remains a separate check.

After the final trial, the operator stopped the temporary agent, signed out the disposable user, and removed its profile, account and protected staging directory. A separate guest check at 12:33:50 UTC confirmed their absence, the original installed agent ID and running service, disabled RDP and stopped TermService. The hypervisor confirmed a graceful shutdown to the original stopped state. The temporary operator certificates, worker directory, disposable database, relay listeners and test image were removed.

## Repeating the lab test

Use an isolated worker with PostgreSQL, Chromium and private temporary storage at `/check/pilot`. Limit access to the TLS listener to the test browser and the dedicated VM. The Windows VM must be signed out. The ignored tests require a trusted lab operator and have no automatic registration or startup path. Use a fresh enrollment, signing key and approval for every trial.

The Linux runner uses `cargo test --locked -p flyw8t-server --features desktop-pilot --test support_browser vm_sign_in_frame -- --ignored --nocapture` with `FLYW8T_TEST_DATABASE_URL` set to a disposable database. It publishes a single-use private enrollment handoff. Transport this through the lab management channel only. Keep it out of logs and Git. The runner removes it once the matching Windows inventory arrives. The test expects the enrolled agent to reach the TLS listener over the lab's existing restricted forwarding path.

| Browser harness setting | Local Windows test approval | Expected result |
| --- | --- | --- |
| Default | `arm_vm_preview` | Eight frames. The gesture is absent and a direct request is forbidden. |
| `FLYW8T_TEST_VM_CLOSE=1` | `arm_vm_preview` | Close after first frame, keep the tab alive, require no redraw and a confirmed end. |
| `FLYW8T_TEST_VM_REVOKE=1` | `arm_vm_preview` | Logout after first frame, require no further display, HTTP 401 and a confirmed end. |
| `FLYW8T_TEST_VM_ESCAPE=1` | `arm_vm_escape` | Begin on the lock curtain. One Escape, visual change, refusal of replay and a confirmed end. |

Build the [worker](../scripts/windows-secure-desktop-probe/README.md) and agent test executable with `desktop-pilot` enabled. The Windows test `winlogon_probe::enrolled_vm_viewer` consumes the protected handoff after the operator verifies the two binaries, the original device ID and the signed-out state. A five-minute local approval and a 25-second remote grant bound the trial. Do not reuse an approval or the disposable identity. These are private VM development checks. The production policy and signing gates remain below.

## Release gates

- [ ] Verify the exact signed console and agent revisions on two enrolled physical Windows 11 machines. Exercise the supported Edge and H.264 path on separate networks.
- [ ] Exercise protected grant signing, real technician MFA, endpoint policy and local opt-in. Test both organizations, wrong roles, replay, substitution and revocation under live traffic.
- [ ] Confirm unattended Notify with Stop and attended Ask first separately. Confirm local Stop and view-only refusal of input. Confirm no keyboard or pointer reaches a previous session after stop, policy change, lock, switch, disconnect or reconnect.
- [ ] Prove actual browser keyboard and pointer delivery, sign-in to the intended desktop and explicit selection of an existing session. Exercise UAC and headless control independently.
- [ ] Check background management while signed out, audit correlation, service recovery and MCP isolation.
- [ ] Record direct and forced TURN routes, time to first frame, pacing, readable text and latency distributions with hardware, driver and browser versions.
- [ ] Validate protected signing, exact-ref CI and clean install, upgrade and rollback with identity preservation. Publication and production upgrades are deferred by the operator.

## Hosted Flywat alpha canary, 2026-12-23

The Flywat branch carries the desktop changes through `df8e221` on top of its own `420379e` baseline. The alpha database already used migration 24 for browser RDP. The port kept that history and all existing alpha migrations intact. The separate alpha build requires a recent local passkey confirmation and a live, matching Windows enrollment. It accepts a one-use local approval for up to 15 minutes, with five-minute browser leases. No operator approval is supplied by GitOps.

| Check | Result |
| --- | --- |
| Server | [Alpha image workflow](https://github.com/spilloid/flyw8t/actions/runs/51335357413) built and smoke-tested `f9be378`. HomeLab commit `2d983c8` pinned `sha256:957799a51989b030d2f1d145001b40524865534c96ad384d69a1bb3b9faa3fa3` in the Flywat namespace. The rendered overlay and server dry run passed. Flux reported the revision applied and the rollout ready. The HomeLab ARC listener was unavailable. |
| VM 107 | The existing FLYWAT-ALPHA canary reported Windows 11 Pro, signed out, RDP disabled, 1280×800. The guest's installed agent identity matched its active Flywat enrollment. Its agent checked in after rollout. No agent or operating system setting was changed. |
| Transport | The first VM-side launch failed on a missing Python import. The operator used the corrected script from `6da80b2`. The pinned server uses the unchanged worker path. The pod confirmed eight H.264 access units, including IDR, SPS and PPS at 1,513 ms, and a clean helper close. No keyboard input was sent in this check. |
| Access | HTTPS readiness, sign-in, the viewer asset, unauthenticated device redirect and Authentik authorization redirect passed. The server confirmed the short test window at 12:58:16 UTC, with expiry at 13:13:15 UTC. This checks the hosted adapter and admission path up to the operator approval. Interactive acceptance with the user's browser is separate. |
| Stable | The separate stable deployment remained ready on 0.3.0 with its original image digest. No physical Windows acceptance or production rollout is inferred. |

### Hosted console redesign, 2026-12-23

- **Hosted alpha.** Flywat port `ed1743a` of the UI checkpoint `1b19692` preserved the 0.3.1 alpha schema, RDP and lab viewer. [Image build and smoke test](https://github.com/spilloid/flyw8t/actions/runs/51400885264) passed. HomeLab commit `643a5b1` pinned `sha256:3d87c23b608f14e694a9b3cc45bebe65d8df8c3bf33445e1323738f63e112683`. Flux applied the revision. The ready pod had zero restarts. The public health and readiness checks, login, Authentik redirect and unauthenticated redirects for the device page and search passed. JavaScript, CSS, mark, font and artwork matched the staged bytes.
- **Simulated.** The alpha branch passed 82 checks on 10t7 including Chromium layouts, passkeys, scoped device access and the disabled viewer outside an approved window. One Intune bundle assertion expected `service uninstall` and failed on both this revision and the previous image source `f9be378`. A disposable rerun checking the setup executable’s actual `--uninstall` invocation passed all six fleet checks. The deployed revision retains the original assertion.
- **VM 107.** The Flywat canary reconnected after rollout. No operator window was armed. No authenticated hosted viewer or input test took place.
- **Physical and stable.** No endpoint upgrades or physical tests. Stable remained ready on its original 0.3.0 digest.
