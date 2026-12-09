# Background terminal

Flyw8t 0.3.0 opens an interactive **Background terminal** from an opted-in Windows device through the enrolled agent connection. Choose **Terminal** on the device page to check its policy, review the account, then select **Open background terminal**. The same PowerShell process handles input, output, prompt replies, and Ctrl+C. The agent starts it in Windows Session 0 and verifies its account before accepting input. End the session from the terminal toolbar.

## Account choices

- **Background terminal** runs in Windows Session 0 as LocalSystem. The browser shows that account before connecting and the agent verifies the child process token. Enrollment, device policy, and technician permissions govern access. Opening the background terminal requires no prompt on the employee's desktop.
- **Signed-in user terminal** is available on capable, opted-in agents. Select **Request signed-in user terminal** and have the person at the unlocked Windows console approve the PowerShell request within 45 seconds. The terminal uses that Windows logon at its ordinary access level. The employee can select **End session** in the local Flyw8t window. To change accounts, end the current terminal and make a fresh request from the device page.
- **Service-level work** uses **Run script**. The Windows service normally runs these jobs as LocalSystem. Script signing and run checks also apply to schedules. The job outcome shows the account class observed on PowerShell.

## Authorization and audit

The operator approved ordinary command input inside the live technician terminal on 2026-11-26. Catalog validation and script signing govern jobs, including scheduled runs. Terminal input belongs to one technician's live session on one Windows device. Job APIs, schedules, and MCP retain their existing execution rules.

Check the technician's authenticated console session, device scope, account policy, and local endpoint policy before attaching. Bind a short-lived attachment to the initiator and the exact agent connection. A device administrator authorizes the Windows account used for maintenance. Keep terminal activity attributable and make access revocation and local end controls close the stream.

An audit event records the initiator, device, execution account class, session lifecycle and end reason. A transport attachment and an authenticated terminal session are recorded as separate events. Audit records omit terminal contents.

The admission has a 30-second lifetime and works once in the same browser sign-in. It rechecks the original device connection, current local policy, and technician access. The terminal socket verifies the same console origin and browser sign-in and uses a CSRF value carried in its first frame. The agent checks the policy before allowing writes and while the process is running. Audit links the confirmation to the policy check and records attachment, start, detach, resume, and termination evidence.

For a signed-in-user request, the agent checks the current physical console and binds approval to its exact Windows logon. The server verifies the original browser and agent connection again after local approval, then confirms the agent's one-use challenge. The agent verifies the logon again before launching PowerShell. Input is enabled only after the agent reports that the requested account is ready. A canceled or disconnected approval request requires a fresh request.

Windows displays the prompt on the user's ordinary desktop. Its consent guarantee assumes the integrity of that desktop and the software already running in the user's session.

When available, the policy and confirmation results show the account class of the
current Windows agent process. The agent reports a coarse class such as LocalSystem
or Network Service. Audit records the same observation on the matched, authorized
policy response. Older agents can still report policy without the account class.

## Live terminal delivery checklist

- [x] Provide a credential-free MCP link to the connection options for a device the integration can read. The technician opens it in their authenticated browser. [MCP handoff](mcp.md#hand-off-to-the-technician-console)
- [ ] Show the authorized Windows account before starting. Default to PowerShell under the device's approved background account. Treat a switch to the signed-in user as a new session with its own authorization.
- [x] Open the live prompt through the enrolled agent. Verify working-directory and variable persistence, ordered input, streamed output, interactive replies, and Ctrl+C.
- [ ] Keep the same PowerShell process for up to five minutes after the agent detects an unexpected attachment loss. Show the reconnect deadline in the browser. Resume only for the initiating technician after rechecking current permissions, device identity, and local policy.
- [ ] Make one attachment writable at a time. Resume from the last displayed output position within a bounded buffer, flag any omitted output, and report unacknowledged input as unknown. Replay output only.
- [ ] End on explicit close, process exit, revocation, local policy disable, device or agent restart, or grace-period expiry. End a signed-in-user session when that user signs out. Record the outcome separately from the attempted close.
- [x] Expose authorized terminal lifecycle status through MCP once the session exists.
- [ ] Run the Windows acceptance scenario with the employee continuing to work. Verify reconnect after browser loss and after device network loss. Repeat with access revoked and after the five-minute window.

## Reconnect and termination

An unexpected browser or network disconnect detaches the view. The console checks terminal liveness with replies tied to the current agent connection and writable attachment. A 15-second lapse in confirmed liveness detaches the view. The Windows agent owns the process and starts one five-minute deadline for the interruption. Pending work can continue while the PC and agent are running. Failed join attempts leave the deadline in place. A successful reattachment restores the same process and a subsequent interruption gets its own deadline. The agent retains up to 256 KiB of output and acknowledges an input frame after writing it to the pseudoconsole. The browser flags gaps and input whose delivery it could not confirm. Device reboot, agent restart, or process exit requires a new session.

Ctrl+C interrupts the foreground command and leaves the prompt open. The **End session** action closes the process and its job when the agent receives it. When the agent is unreachable, show termination as pending. Once the grace period expires, disable resume and report cleanup as unconfirmed until the agent supplies evidence. Permission revocation rejects reattachment and requests immediate termination when the agent is reachable. Local policy disable ends the process on the endpoint. Record detach, reattach, and confirmed termination in Device Activity with the technician, device, account class, and reason. Keep command text and terminal output out of Activity and Audit.

An approved signed-in-user terminal can reattach within the same grace period while the same unlocked Windows logon and local approval remain active. Local End, Windows lock, sign-out, or a console user change ends the session.
If the participant link closes first, the agent stops accepting input and can wait up to ten seconds for Windows to confirm the end of the original desktop session. A reconnect during this check stays read-only and can receive the final result.

## Acceptance on Windows

On Windows, `flyw8t-agent terminal-check --powershell` checks the local PowerShell host through a Windows pseudoconsole (ConPTY). It uses fixed commands to check variable persistence, interrupt a long-running command, answer a `Read-Host` prompt, and confirm a clean exit. A second probe closes the Windows Job Object while PowerShell is waiting for input and checks that the process stops with the input pipe and pseudoconsole still open. The quiet-install test runs the installed executable as LocalSystem with `--require-session-zero`. This mode requires the diagnostic and both PowerShell processes to run in Windows session 0. [Microsoft's pseudoconsole documentation](https://learn.microsoft.com/en-us/windows/console/creating-a-pseudoconsole-session), [Windows process session API](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-processidtosessionid)

Use an enrolled PC with an employee signed in and a meeting in progress. An authorized technician opens **Background terminal** through the agent and gets a PowerShell prompt. The employee keeps their desktop, keyboard, and mouse. Flyw8t presents prompts and output in the technician's terminal, with no employee approval prompt for the background session.

Install a test package that supports background installation without restarting Windows or closing the meeting app. Answer any console confirmations in the terminal, verify the installed version, and record the result in the ticket. Confirm that the meeting continues, the device history identifies the technician and session, and Ctrl+C and disconnect work. Repeat access checks with the device offline, terminal access disabled by policy, the technician's access revoked, and the agent reconnected.

For signed-in-user acceptance, have the Windows participant decline the first request, then approve a new one. Confirm the shell uses that user's Windows logon and ordinary access level. Verify local End, sign-out, and switching the active desktop user each close the shell and prevent resume. Check Device Activity for the account and outcome.

## Direct SSH

Under **Technician and connection options**, **Open direct SSH** opens the existing Windows OpenSSH client over a LAN or VPN route. Specify the computer and **SSH account**. The account field accepts a user name or `DOMAIN\user`. Leave it blank for OpenSSH's default or enter `user@computer` in the computer field. OpenSSH authenticates each session independently.

`flyw8t-agent terminal-check` checks for a local SSH 2.0 greeting on port 22. The enrolled browser terminal uses the Flyw8t agent connection.

Background Terminal is enabled by default for each protected, enrolled Windows service. A local administrator can run `flyw8t-agent terminal-policy status`, `enable`, or `disable` from an elevated console. On a PC with multiple Flyw8t installations, add `--console https://rmm.example.com` before `terminal-policy` to select the enrollment. The device page queries the setting on the current authenticated agent connection, and a policy change takes effect without a service restart. Signed-in-user sessions still require local approval.

An explicit disable is stored for that enrollment. Older agents used the absence of an enable marker for both the default and a manual disable. When upgrading those agents, an enrollment without a policy marker takes the new default. Apply `terminal-policy disable` with the updated agent wherever local policy requires it.

The check records the technician, device, time and observed policy. If access changes while a check is in flight, the audit records a denied outcome under the original request ID and Flyw8t withholds the policy result.
