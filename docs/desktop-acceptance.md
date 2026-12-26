# Windows console acceptance ledger

[Tracking issue #57](https://github.com/spilloid/flyw8t/issues/57) remains open. The pilot uses a development build from the working tree based on `fe617e17e433e31dc2fa90362ae3e18e41da6c8e`. The Windows probe originated in the lab worktree based on `03278cfbed5f309b1b75648b98af4453ad8d98f0`. These builds have no release signature. The old hypervisor adapter is excluded from the native Flywat image.

## VM 107 signed-in native desktop, 2026-12-23

**Passed on the isolated test server.** Chromium on 10t7 used the device page and a software passkey. A second enrolled Windows service on FLYWAT-ALPHA used an unsigned x64 development build with SHA-256 `e0152f66627d8be7ae43a9b062a0282a154d4615b430304ce1c2137b9fb7a4df`. The Windows session was already signed in. The test had a separate database, enrollment and TLS listener. The operator added a shared LAN adapter. The Proxmox console bridge stayed disconnected. The Windows agent supplied display and input.

| Check | Evidence |
| --- | --- |
| Workstation policy | Endpoint opt-in plus an administrator policy change allowed a visible notice with Stop and no local approval prompt. The test reverted its policy to Ask first. Both changes were audited. |
| Separate browser | First visible frames arrived after 1,866 ms in view-only, 2,641 ms on control and 2,433 ms on reconnect. These are launch times including authentication, not input latency. |
| Expired sudo | The browser prompted before opening the control socket, verified the software passkey, returned to the device and resumed control once. |
| Interaction | The browser clicked the editor and typed “The factory is still running.” at 35 ms per key event. The operator confirmed the exact sentence and period in Notepad and its survival after reconnect. One paced trial does not establish burst reliability. |
| Local Stop | The operator pressed Stop. The viewer closed, cleared frames and disabled control. The fixture verified start and end receipts including `local_stop`, no unknown outcomes and zero support invitations. |

This trial does not establish hosted passkey acceptance, native pre-login, lock recovery, UAC, physical Windows support or release readiness. Simulated media and the VM 104 hypervisor run are separate evidence.

## Flywat alpha signed-in desktop follow-up

The installed Windows participant serves the unlocked physical console. A signed-out or locked device can remain online and report its state while desktop access is unavailable. The saved workstation preference takes effect for unattended administrator access after the enrolled agent reports local opt-in. **Ask first** remains available to eligible users on an unlocked desktop.

Device Activity records a denial or timeout when an authenticated agent confirms the matching Ask first prompt. A timeout is the displayed prompt's own deadline. Transport loss, an ambiguous legacy reply or a browser deadline can leave the start outcome unknown. A confirmed end still requires an endpoint receipt. When video stops arriving, the relay ends the browser session and sends Stop. Reconnect and renewal retain the admitted Windows logon. An endpoint replacement requires a fresh request.

The [optional signer](agent-protocol.md#signed-desktop-opens) binds the technician and attempt to a key independently provisioned for that enrollment. Use the installed service's state directory for its enrollment-bound local files. The [routine desktop QA](../scripts/desktop-qa/README.md) checks simulated enrollment, policy and passkey admission, prompt results, audit, media and input. With `FLYW8T_TEST_MCP_BINARY` set, the desktop admission test exercises both attended support calls against native attempt IDs through the compiled adapter.

### Native cold-boot acceptance remains open

Issue #57 calls for an authorized administrator on a separate Edge client to connect to a cold-booted, unattended Windows 11 workstation with RDP disabled, sign in through Windows and reconnect to the intended desktop. The installed participant requires an unlocked user desktop. Pre-login and lock-screen capture, input, trusted notice, local Stop and a verified handoff to the intended user remain open. The VM 104 component tests and hypervisor runs below cover separate environments.

### Repeat the VM 107 consent checks

Use a disposable enrollment with local opt-in off, private PostgreSQL, Chromium and an empty mode 0700 `/check/private`. Set `FLYW8T_INSTALLED_WINDOWS_VM=107`, `FLYW8T_TEST_CONSENT_MATRIX=1` and the private listener address in `FLYW8T_TEST_AGENT_TLS_IP`. Run the following on the test worker.

```sh
cargo test --locked -p flyw8t-server --features desktop-pilot --test support_browser installed_windows_console -- --ignored --nocapture
```

Deliver the single-use enrollment handoff privately. The fixture reads actions via atomic rename to `private/action` and reports non-content state in `private/status`. Keep the installed production enrollment and Windows protections in place.

1. Start signed out. Stop only the disposable service and use `refresh` to check offline. Restart it, refresh and confirm signed out again.
2. Refresh after local sign-in. Use `allow-stop`, `timeout` and `deny` for three attended requests. Use each pending cue once per socket. The timeout needs no operator response. Let telemetry establish the decision. Use the separate typing run for delivery evidence.
3. Enable local opt-in for this enrollment and use `notify` to save the workstation preference. Use `hold-passkey`, wait for sudo, disable local opt-in, wait for the agent update and use `confirm`. Repeat in the other direction. Verify a changed request with no additional socket or attempt.
4. With both settings enabled, use `expired-control`. Verify a passkey before the socket and a visible notice with Stop. Use `revoke` during control to remove the workstation preference. Verify audit, a cleared picture and stopped input. Lock Windows and use `refresh` to verify that the workstation remains online with control disabled. Use `finish` and remove the disposable opt-in, enrollment and service.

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
