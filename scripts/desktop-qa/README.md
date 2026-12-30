# Desktop behavior checks

## Routine Linux run

Use an isolated test worker with Chromium, H.264 WebCodecs and a disposable PostgreSQL database. Supply `FLYW8T_TEST_DATABASE_URL` privately. These cases need no VM, credentials from an operator or local approval.

```sh
export CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu
node scripts/desktop-qa/check-logic.cjs
cargo test --locked -p flyw8t-server --test support_browser desktop_admission::typing::
cargo test --locked -p flyw8t-server --test support_browser enrolled_desktop_header -- --ignored --nocapture
cargo test --locked -p flyw8t-server --features desktop-pilot --test support_browser -- --ignored --exact desktop_admission::desktop_header_admits_before_open_and_resumes_passkey_once
```

Expect four Rust checks and one browser test per browser command. Only the passkey case needs the pilot feature here. Never run the entire ignored pilot suite. With Node 20+, an existing Playwright installation and Chromium, `CHROMIUM_PATH=/usr/bin/chromium node scripts/desktop-qa/check-target.cjs` checks the offline page directly at three viewport sizes.

The enrolled test opens the real Flyw8t viewer against a simulated endpoint. One assertion checks every key event and release. For the delivery checks a separate Chromium process translates the received pointer and key events into input on the offline page. Only the page title supplies the result. Expect one incomplete trial at 28/29, then two stable matches with distinct IDs, all tied to the same active control attempt. The synthetic picture and input adapter do not exercise Windows. The test also checks approval waiting, Deny, timeout, Stop, reconnect, view-only, policy changes through Manage and revocation from a second tab.

The enrolled browser case provisions a disposable grant signer, verifies the signed identity with the agent library and counts sockets and database attempts across a simulated Windows logon replacement. Expect the stale **Reconnect** to show a changed-request error with no additional socket or attempt. A fresh explicit selection must succeed. Run the PostgreSQL case `desktop_key_mismatch_never_creates_an_unsigned_fallback` in `--test desktop_admission` for an online device with missing or inconsistent key configuration. Keep the [signer](../../docs/agent-protocol.md#signed-desktop-opens) separate from local opt-in and test credentials.

## Signed-out Windows VM

Use an isolated, disposable FLYW8T-LAB VM 104 with RDP disabled and a private test network. Build the installed Windows x64 agent with `--features sign-in-console`. Keep the isolated database, browser profile and TLS handoff private. The test never enters a Windows credential or approves an attended request.

```sh
FLYW8T_INSTALLED_WINDOWS_VM=104 FLYW8T_TEST_COLD_BOOT=1 \
FLYW8T_TEST_POWER_CYCLE=1 FLYW8T_TEST_STOP_SHORTCUT=1 \
cargo test --locked -p flyw8t-server --features desktop-pilot --test support_browser \
  -- --ignored --exact desktop_admission::installed_windows::installed_windows_console --nocapture
```

1. Make the fixture’s loopback TLS listener reachable only by this guest. If needed, supply the private test IPv4 address as `FLYW8T_TEST_AGENT_TLS_IP`. On the installation cue, use the single-use enrollment and CA from `/check/private/enroll.json` for a separate test service instance. Independently verify its organization and device before installing the [public signer pin](../../docs/agent-protocol.md#signed-desktop-opens). Enable standing opt-in for this test enrollment only.
2. After the fixture reports policy confirmation and requests a cold start, verify LogonUI, no active user, disabled RDP and the installed executable hash. Shut down gracefully, independently confirm the guest stopped, then start it. Compare boot time and hash. A new management connection by itself proves only a reconnect.
3. On the view-only Stop cue, use **Ctrl + Shift + F11** at the guest console. The control case submits the same shortcut through Chromium. Each must clear the viewer and produce its own endpoint Stop receipt. The remaining case reconnects, closes from the viewer and restores Ask first. Without `FLYW8T_TEST_STOP_SHORTCUT` all three sessions close from the viewer. Without `FLYW8T_TEST_POWER_CYCLE` the test covers an already signed-out guest only. With `FLYW8T_TEST_SOAK=1` the Control sample lasts 45 seconds instead of four. The cold-start check waits on the same untouched device overview for the first policy report. A refresh must never open a desktop socket.
4. Check for orphan participants, remove only the disposable enrollment and service, then restore the initial VM state. Record Windows login, typing into Notepad, physical Stop and hardware acceleration separately. A nonuniform decoded picture proves none of them.

## Lifecycle regression checks

- Run `cargo test --locked -p flyw8t-agent --lib clock_rollback` for the replay cache and a live attempt.
- Run `cargo test --locked -p flyw8t-server --test desktop_admission live_desktop_distinguishes -- --ignored` with disposable PostgreSQL. Expect a stalled picture to end the viewer, the agent to receive Stop, and the database to retain the started state until the matching cleanup receipt.
- The enrolled Chromium case also loses its first admission response before opening a socket. Confirm focus goes back to Request control, there is no unbound Reconnect and a fresh request works.
- On Windows exercise the library tests `notice_must_preserve_the_exact_technician`, `notice_measurement_rejects_a_clipped_technician` and `queued_input_cannot_apply_after_the_monotonic_deadline`. The last case uses a queue and a synthetic callback. A real foreground notice, visible Stop and end-to-end input cleanup still require the installed trial.

## Focused installed-agent trial

Use the [private installed-agent fixture](../../docs/desktop-acceptance.md#repeat-the-vm-107-consent-checks) on a dedicated signed-in, unlocked VM 107 with a single display and US keyboard. Check the service revision, agent connection, account availability, local opt-in for the disposable enrollment, effective workstation policy, Edge, Chromium and database before requesting operator time. Do not change any existing enrollment, account or permissions. This is an alternative to the consent matrix. It has no authority to grant consent.

1. Prepare the usual empty mode 0700 `/check/private` and a separate empty 0700 `/check/private/typing`. Only the latter directory is for exchanging probe and sample files with the test user through an existing private lab mount. The parent contains enrollment material. Do not share it. If an isolated exchange directory is unavailable, use the routine checks and leave the Windows case pending.
2. Set `FLYW8T_INSTALLED_WINDOWS_VM=107`, `FLYW8T_TEST_TYPING=1` and the private `FLYW8T_TEST_AGENT_TLS_IP`. Leave `FLYW8T_TEST_CONSENT_MATRIX` unset. Run the following on the same Linux worker and deliver the disposable handoff privately as in the installed fixture.

   ```sh
   cargo test --locked -p flyw8t-server --features desktop-pilot --test support_browser installed_windows_console -- --ignored --nocapture
   ```

3. Keep `observe.ps1` and `typing-target.html` together on the guest. In the interactive Windows test session run `.\observe.ps1 -Directory <private-typing-mount>`. This opens the local page in a dedicated maximized Edge app window with a temporary profile. The observer checks the foreground window and click point against that process and reads only its test title. It never activates the field or supplies input. Leave the window unobscured.
4. When `private/status` shows available control and Notify with Stop, atomically rename a file containing `expired-control` to `private/action`. The browser checks the software passkey, clicks the viewer and waits for the matching READY. A fresh probe binds each observation to the active receipt and a one-use random value. The page rotates its ID between trials. The driver checks focus and samples the title before each character and for at least a second after delivery. A mismatch, lost observer, stale response, focus loss or missing final period on a complete trial fails the check.
5. Wait for `testPageAttempt` in status. The runner closes the viewer, requires the matching end receipt and restores Ask first through the visible controls. Send `finish` to check the audit and finish the fixture. Remove only the temporary enrollment, opt-in, test files, profile and mount. If the run fails, stop the viewer and check restoration and cleanup independently before retrying from a blank target.

Only the older manual Notepad path accepts `typing-confirmed <manualAttempt>` while that attempt is live. Its evidence is labelled human. Never use that action for an automated trial. The fixture cannot establish native editor behavior, visual quality, actual consent, sign-in control or cold-boot acceptance.
