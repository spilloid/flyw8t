# Technician console

Open **Devices** and choose a workstation. Its badge shows whether the agent is connected. **Last reported** shows when the server received the latest report. Inventory lists both collection and receipt times. A PC can be online with an older report. **Refresh data** requests a new report through the normal inventory job.

The visible device page checks the authenticated agent connection every five seconds. A failed check shows **Status unavailable** and retries with a longer delay. After a reconnect an untouched overview can reload to check permissions. If you are editing, finish or save your work before choosing **Refresh actions**. A connection check never opens a desktop.

The footer shows the server version. Open **Privacy notice** for a summary of what this installation handles. Configured links to other products are in **Preferences → External links**.

## Work from the device page

- Choose **Request control** or **View only** for the signed-in Windows desktop. If elevated access expires, confirm your passkey to resume the requested action. Each connection lasts up to five minutes. **Reconnect** checks permission again. The Windows user can choose **Stop** at any time.
- **Ask first** is the default. For an approved workstation, an administrator can select **Manage → Remote desktop → Allow unattended access → Save policy**. The endpoint must also opt in locally for that enrollment. An organization requirement for approval takes precedence. Only authorized administrators can skip the local prompt. The connection notice stays visible. Clear the checkbox and save to restore **Ask first**.
- **Join Session** in the overflow menu opens attended support separately.
- **Terminal** checks the endpoint policy. **Run script** opens the script selection and preview flow. RDP has a separate warning in the overflow menu because it can lock the local screen.
- Open a memory or disk chart to inspect its individual readings. A single reading has no trend. Uptime reflects the report time. The current inventory does not supply CPU utilization, a signed-in user or a dedicated Windows build number.
- Use **Inventory** for reported device details, **Jobs** for individual outcomes and **Activity** for the full timeline when permitted. **Manage** contains device settings and the separate revocation and retirement confirmations.
- The profile menu includes preferences for hiding the lookout illustration. The beacon is decorative.

## Windows desktop consent

**Manage → Remote desktop → Allow unattended access** saves the workstation preference. The text beside the checkbox shows whether the enrolled agent has confirmed the policy and local opt-in. A company requirement for approval takes precedence. Administrators with both settings confirmed can connect under **Notify with Stop**. Other eligible requests use **Ask first**. If the policy or Windows logon changes during confirmation, make a fresh selection on the device page.

When Windows connects before its policy report arrives, leave the device overview open. It checks for confirmation for about a minute. Refresh the page if you interacted with it while waiting. The standard Windows agent serves the unlocked desktop. The experimental x64 service built with `sign-in-console` also supports requests while Windows is signed out. It requires a [matching grant signer and endpoint pin](agent-protocol.md#signed-desktop-opens) and **Notify with Stop**. **Ask first** cannot start while nobody is signed in. A locked session remains unavailable.

The experimental sign-in viewer is for lab checks without credentials. The relay can read keystrokes. **Do not enter a Windows password or PIN.** Use **Stop** to end access locally. If the notice shows **Ctrl + Shift + F11**, the shortcut also stops access while Windows has keyboard focus.

When Windows changes sessions or Flywat can no longer confirm access, the viewer clears the picture and disables **Request control** and **View only**. Choose **Refresh Windows session** to check availability. Refreshing does not connect. Once the workstation reports an available desktop, make a new request. **Reconnect** and **Reauthenticate** apply to the same desktop only. Confirm your passkey if prompted.

The viewer shows the primary display. Clipboard sharing is off. Use the browser’s full-screen mode for a larger view. Press **Ctrl + Shift + Enter** to move focus to **Close session**.

[Desktop acceptance ledger](desktop-acceptance.md#native-cold-boot-acceptance-remains-open)

## Keyboard and favorites

Press **Cmd + K** or **Ctrl + K** to find a permitted device by display name, hostname or reported IP address, or to find an available action. Use the arrow keys and **Enter** to choose a result. **Escape** closes the palette. On the device page, **T** and **R** invoke the same Terminal and Run script controls as a click. **?** shows shortcuts.

A star saves an organization and device pair for this account in this browser. The console rechecks access before showing the saved links. Favorites are limited to 50 and do not sync across browsers.

## Evidence boundaries

The layout suite uses synthetic inventory and disposable identities. The 683 px layout at 2× scale approximates the space available at 200% zoom on a 1366 px display. The [desktop acceptance ledger](desktop-acceptance.md) tracks native Windows sessions and physical endpoints separately.
