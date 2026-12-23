# Windows VM desktop alpha

This internal lab adapter connects the Flyw8t device page to the virtual keyboard, pointer and display of the isolated Windows 11 VM 104. The agent must be enrolled and connected. The hypervisor supplies the actual console. The trusted lab server handles decoded input and encoded pictures. Treat the worker, browser and VM host as sensitive. Keep traces, screenshots, recordings, credentials and private keys out of logs and Git.

## Interactive use

Use a disposable, isolated Linux server with the normal Flyw8t database and native TLS configuration. Enroll the dedicated VM under a separate identity before starting the example. Preserve the installed endpoint service and state. The example requires exactly one active enrolled Windows device named `FLYW8T-LAB`, its explicit UUID, a loopback bind and an HTTPS public URL. Use private port forwarding from the test browser and VM to that listener. Verify the lab certificate in both clients.

1. Prepare a private directory mounted at `/check` on the worker. Use mode 0700 for the root and its `bin`, `pilot` and `private` subdirectories. Build the helper with libvncclient, libx264, libswscale and libavutil development headers.

   ```sh
   cc -std=c11 -O2 -Wall -Wextra -Werror scripts/desktop-alpha/console.c \
     -lvncclient -lx264 -lswscale -lavutil -o /check/bin/console
   ```

2. Prepare short-lived, mutually trusted TLS identities on the two hosts. Use Python 3.11 or newer. The worker needs `private/worker.crt` with DNS SAN `flyw8t-worker`, `private/worker.key` and the public `private/lab.crt`. The VM operator needs `lab.crt`, `lab.key` and the public `worker.crt` in a separate private directory. Keep each private key on its own host. Restrict TCP 19446 to the VM host. From the worker directory run `python3 /path/to/relay.py worker WORKER_IP VM_HOST_IP`. From the operator directory run `python3 /path/to/relay.py operator WORKER_IP`. The operator needs existing permission to inspect VM 104 and open its console with `qm vncproxy`. Each attachment gets a fresh ticket. Both relays expire after 20 minutes.
3. Set the usual lab configuration including `FLYW8T_DATABASE_URL`, `FLYW8T_BIND`, `FLYW8T_PUBLIC_URL`, `FLYW8T_TLS_CERT` and `FLYW8T_TLS_KEY`. Run the following command from the repository. Choose `view` for read-only use or `control` to permit an explicit control request.

   ```sh
   cargo run --locked -p flyw8t-server --features desktop-pilot \
     --example vm_desktop_alpha -- "$LAB_DEVICE_UUID" view
   ```

4. Connect the lab agent within two minutes. Sign in to Flyw8t as a lab administrator with MFA. Open the device in an HTTPS browser supporting H.264 WebCodecs. Choose **Open view-only** or **Request control**. Click the picture to focus input. Ctrl+Shift+Enter moves focus to **Close session**. Closing or reconnecting leaves the Windows session running. Reconnecting creates a fresh authorization check and audit attempt. A change of agent connection requires starting a new runner.
5. Stop the example with Ctrl+C. Its maximum armed lifetime is 15 minutes and each browser lease lasts at most five minutes. End both relays, sign out the test user, remove only disposable identities and their private files, and return the lab VM to its prior state.

## Automated acceptance

The ignored Linux test supplies its own temporary TLS server and test administrator. Use a disposable PostgreSQL database, Chromium, Tesseract with English language data and the same private adapter. Set `FLYW8T_TEST_DATABASE_URL` through the private test environment. The enrollment handoff follows the [VM test procedure](../../docs/desktop-acceptance.md#repeating-the-lab-test). Use a separate foreground agent with an empty protected state directory. This test needs no DXGI approval file.

```sh
cargo test --locked -p flyw8t-server --features desktop-pilot \
  --test support_browser vm_desktop_alpha -- --ignored --nocapture
```

By default the test exercises streaming, disconnect, reconnect, view-only and logout. For the interactive acceptance path set `FLYW8T_TEST_VM_NOTEPAD=1` only with a cold-booted, signed-out 1280×800 English Windows VM, a US keyboard and a newly provisioned standard test user named `F8Alpha`. Use a private 0600 file at `/check/private/password` containing the test account's 25 ASCII characters without a newline. The fixture supports letters, digits and `!@#$%`. The driver requires the exact account heading and a visible password label. It submits once. Its OCR checks run in memory. An unknown screen or rejected login requires operator investigation.

The browser test uses the real Flyw8t app with a software passkey and a test browser cookie. It cannot establish production MFA, hardware capture, native Windows input, local Stop, endpoint policy, direct WebRTC or TURN acceptance.
