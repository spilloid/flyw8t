# Windows sign-in frame probe

The instructions below describe the default, dimensions-only probe. The optional `desktop-pilot` worker and the ignored Windows agent tests are lab fixtures. That worker reads a 1280×800 signed-out VM presentation, seals a 640×400 grayscale sample for a single browser and can dispatch one separately approved Escape gesture. It never receives a password, key code or click coordinate. See the [acceptance ledger](../../docs/desktop-acceptance.md) for scope and results. Do not distribute the lab binaries.

This development probe checks whether the Windows sign-in desktop provides a DXGI frame to a process already running on that desktop. Build it from the repository root with `cargo build --locked --manifest-path scripts/windows-secure-desktop-probe/Cargo.toml --target x86_64-pc-windows-msvc`.

From an ordinary Windows terminal, run `cargo test --locked --manifest-path scripts/windows-secure-desktop-probe/Cargo.toml --target x86_64-pc-windows-msvc` to check desktop refusal.

Use a disposable Windows pilot and the authorized agent-supervised test process for the physical trial. Run once at the actual Windows sign-in screen, with no user signed in. Expect one line with the dimensions of an acquired frame. An ordinary desktop, Session 0, and a desktop that no longer receives input are refusal cases. The program checks the active desktop before and after frame acquisition and releases the frame without reading its pixels. Make a separate observation at sign-in to establish that the Winlogon desktop was showing the sign-in screen.

The probe only reports dimensions and errors. It has no network or input path. The Windows beta also requires a browser stream, scoped input, revocation and a safe transition to the signed-in desktop. [Microsoft DXGI desktop duplication documentation](https://learn.microsoft.com/en-us/windows/desktop/api/DXGI1_2/nf-dxgi1_2-idxgioutput1-duplicateoutput) · [Windows stable beta gate](../../docs/roadmap.md#windows-stable-beta-gate)

## Reading a result

A successful result requires a nonzero presentation timestamp, accumulated desktop frames and a nonempty texture. A [pointer-only DXGI update](https://learn.microsoft.com/en-us/windows/win32/api/dxgi1_2/ns-dxgi1_2-dxgi_outdupl_frame_info) cannot satisfy those checks. After a two-second timeout or a pointer-only notification, the probe checks the desktop again and makes one [Windows display request](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setthreadexecutionstate). This can turn on the monitor. It leaves the power plan intact. The second wait is also limited to two seconds.

For a handled failure the high byte gives the stage and the remaining 24 bits carry the low bits of the Windows error, if available. The stages in order are 1 desktop, 2 output, 3 D3D device, 4 duplication, 5 acquisition, 6 texture, 7 frame release, 8 desktop recheck and 9 display request. For example, `0x057a0027` records the DXGI frame wait timeout at acquisition. A failure code, process crash or missing reply never establishes a frame.

## One-shot enrolled Windows lab check

Use a disposable enrolled Windows x64 endpoint and the operator's existing
LocalSystem Session 0 lab runner. The supervisor is compiled into the agent's
unit-test executable. Its ignored tests leave the running agent and its
enrollment intact. The tests need both the independently verified device UUID
and the SHA-256 of this exact dimensions-reporting probe build.

```powershell
cargo build --locked --release --manifest-path scripts/windows-secure-desktop-probe/Cargo.toml --target x86_64-pc-windows-msvc
cargo test --locked -p flyw8t-agent --lib --features desktop-pilot --no-run --target x86_64-pc-windows-msvc
```

Use the test executable Cargo prints and the freshly built probe executable.
Verify the device UUID and authenticated check-in in the isolated console.
Use the physical lab console to establish that Windows is at the sign-in
screen with everyone signed out. The test queries the existing agent's WTS
presence check, and the worker independently checks its active Winlogon
desktop before and after acquisition.

From the authorized LocalSystem Session 0 runner, set
`FLYW8T_LAB_WINLOGON_DEVICE_ID` to the verified enrolled UUID and
`FLYW8T_LAB_WINLOGON_WORKER_SHA256` to the independently verified SHA-256.
Execute the following with the verified binary paths.

```powershell
& $AgentTest --ignored --exact winlogon_probe::arm_winlogon_frame_probe --nocapture
if ($LASTEXITCODE -ne 0) { throw 'Could not arm the Winlogon probe.' }
$LabProgram = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'flyw8t-winlogon-lab'
Copy-Item -LiteralPath $ProbeExecutable -Destination (Join-Path $LabProgram 'flyw8t-windows-secure-desktop-probe.exe')
& $AgentTest --ignored --exact winlogon_probe::observe_winlogon_frame --nocapture
if ($LASTEXITCODE -ne 0) { throw 'The Winlogon probe did not verify frame dimensions.' }
```

The arm step creates protected sibling folders under Windows Program Files
and ProgramData, both named `flyw8t-winlogon-lab`. The private grant
is stored in the dedicated ProgramData folder. The grant is bound to the enrolled
device and worker digest, expires after five minutes and is spent before
process creation. The supervisor holds the binary open from hash verification
until the test ends. It checks that its own LocalSystem token is effective.
The supervisor enables its already-held SeTcbPrivilege while duplicating and
binding the private primary token, and restores the previous privilege state
before launching the worker. The lab diagnostics check the access Windows
granted on the duplicate and confirm its original and resulting session IDs.
It starts the fixed worker in a one-process Windows job
that ends the worker if the supervisor exits. Record the single request ID
alongside the supervisor's process-exit line, decoded dimensions and the
independent physical sign-in observation. Record a failure or unknown outcome
if the evidence is incomplete.

After confirming the worker stopped, remove the dedicated lab program and
data folders. Remove the temporary test executable and the two variables from
the lab runner. A new attempt needs a fresh arm action. The hosted viewer,
input, audited remote session and protected signatures have their own release
checks.

The operator-approved [trusted-console beta amendment](https://github.com/spilloid/flyw8t/blob/9b15639/docs/decisions/ADR-0013-unattended-access.md#trusted-console-for-the-windows-stable-beta)
governs the future hosted path.
