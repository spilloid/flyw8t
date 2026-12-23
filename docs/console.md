# Technician console

Open **Devices** and choose a workstation. Its badge shows whether the agent is connected. **Last reported** shows when the server received the latest report. Inventory lists both collection and receipt times. A PC can be online with an older report. **Refresh data** requests a new report through the normal inventory job.

## Work from the device page

- **Request control** and **View only** use the selected Windows device and its access policy. If confirmation has expired, finish the passkey prompt to resume that action. Cancel to leave the request unstarted. Read the reason below the buttons if access is unavailable.
- **Terminal** checks the endpoint policy. **Run script** opens the script selection and preview flow. RDP has a separate warning in the overflow menu because it can lock the local screen.
- Open a memory or disk chart to inspect its individual readings. A single reading has no trend. Uptime reflects the report time. The current inventory does not supply CPU utilization, a signed-in user or a dedicated Windows build number.
- Use **Inventory** for reported device details, **Jobs** for individual outcomes and **Activity** for the full timeline when permitted. **Manage** contains device settings and the separate revocation and retirement confirmations.
- The profile menu includes preferences for hiding the lookout illustration. The beacon is decorative.

## Keyboard and favorites

Press **Cmd + K** or **Ctrl + K** to find a permitted device by display name, hostname or reported IP address, or to find an available action. Use the arrow keys and **Enter** to choose a result. **Escape** closes the palette. On the device page, **T** and **R** invoke the same Terminal and Run script controls as a click. **?** shows shortcuts.

A star saves an organization and device pair for this account in this browser. The console rechecks access before showing the saved links. Favorites are limited to 50 and do not sync across browsers.

## Evidence boundaries

The layout suite uses synthetic inventory and disposable identities. The connected browser test uses a simulated agent over TLS. The 683 px layout at 2× scale approximates the space available at 200% zoom on a 1366 px display. The [desktop acceptance ledger](desktop-acceptance.md) tracks native Windows sessions and physical endpoints separately.
