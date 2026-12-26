# Technician console

Open **Devices** and choose a workstation. Its badge shows whether the agent is connected. **Last reported** shows when the server received the latest report. Inventory lists both collection and receipt times. A PC can be online with an older report. **Refresh data** requests a new report through the normal inventory job.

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

The installed participant serves the unlocked user desktop. The device page can show that an online Windows console is signed out or locked. [Desktop acceptance ledger](desktop-acceptance.md#native-cold-boot-acceptance-remains-open)

## Keyboard and favorites

Press **Cmd + K** or **Ctrl + K** to find a permitted device by display name, hostname or reported IP address, or to find an available action. Use the arrow keys and **Enter** to choose a result. **Escape** closes the palette. On the device page, **T** and **R** invoke the same Terminal and Run script controls as a click. **?** shows shortcuts.

A star saves an organization and device pair for this account in this browser. The console rechecks access before showing the saved links. Favorites are limited to 50 and do not sync across browsers.

## Evidence boundaries

The layout suite uses synthetic inventory and disposable identities. The 683 px layout at 2× scale approximates the space available at 200% zoom on a 1366 px display. The [desktop acceptance ledger](desktop-acceptance.md) tracks native Windows sessions and physical endpoints separately.
