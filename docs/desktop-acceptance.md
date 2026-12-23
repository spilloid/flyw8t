# Windows console acceptance ledger

[Tracking issue #57](https://github.com/spilloid/flyw8t/issues/57) remains open. The pilot uses a development build from the working tree based on `fe617e17e433e31dc2fa90362ae3e18e41da6c8e`. The Windows probe originated in the lab worktree based on `03278cfbed5f309b1b75648b98af4453ad8d98f0`. These builds have no release signature. No published or installed product has this lab capability enabled.

## Evidence by environment

| Environment | Observation | Limit |
| --- | --- | --- |
| Simulated, 2026-12-22 | An enrolled Linux fixture on 10t7 sent lifecycle receipts for synthetic H.264. Chromium rendered blue pixels and the browser DTLS certificate matched. The fixture marked its database row as Windows. | No Windows console was present. |
| VM 104, component check | A Windows worker on the signed-out interactive console acquired a 1280×800 DXGI presentation. Local request `2a10d438-1bdf-4b5d-be29-d7a6299cbf5e` was spent. | Dimensions only. |
| VM 104, integrated still, 2026-12-23 05:08 UTC | After cold boot of Windows 11 Pro x64 build 26200, LogonUI ran in session 1 with no logged-in user. RDP was disabled. Chromium on 10t7 opened the enrolled device page, requested a fresh Winlogon presentation, rendered 640×400 grayscale in 10,450 ms and cleared the canvas on Close. All 256,000 pixels were opaque gray, 255,998 were nonblack and the range was 0–255. | One presentation. The test does not distinguish the lock curtain from the credential panel or prove text readability. |
| VM 104, live view, 2026-12-23 05:13 UTC | The separate Chromium browser rendered eight ordered, encrypted presentations of the Winlogon desktop. After the first appeared, the Proxmox operator sent Space to the virtual console. 252,277 of 256,000 pixels changed between the first and last frame. Close cleared the viewer and the audit showed exactly one successful start and one successful end for the same attempt. | Independent stimulus. This run tested live changes in view-only mode. It did not exercise Flyw8t input. |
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
