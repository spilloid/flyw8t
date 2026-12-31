# Changelog

All notable changes to flyw8t. Dates are UTC.

## Unreleased

- Update connection status on open device pages. Keep edits in place across agent restarts, move external links to Preferences and show the server version and privacy notice in the footer.
- Clear stale desktop selections after a session change or revoked access. Refreshing checks availability without reconnecting. Warn against entering credentials in the experimental sign-in viewer.
- Bring the Lookout to sign-in, the console, installation icons and the production Android artwork. Keep Flywat’s separate Android identity. Respect reduced motion.
- Explore a synthetic fleet and job history on the product site without an account.
- Report desktop policy and attempt outcomes through scoped MCP reads. Improve stale-session rejection, video pacing and Stop handling.
- Keep experimental Windows sign-in support disabled by default. Issue #57 remains open for end-to-end Windows authentication and physical acceptance.

## 0.5.0 — 2026-12-27

- Share a screen with an explicit invitation and permission in compatible browsers, including Safari on iOS 27. Verify the six digits before sharing content. Stop on either device. Phone sharing ends automatically after two hours.
- Distinguish a participant tapping Stop from a capture source ending, a technician ending the session or a lost heartbeat.
- Use short-lived credentials for direct-first WebRTC with coturn or Cloudflare TURN fallback. [Provider setup](docs/turn.md)
- Upgrade from either supported migration lineage without replacing applied records. Take a verified backup before upgrading. [Migration guide](docs/migration-lineages.md)

- Administrators can pin a desktop signing key for one Windows enrollment without changing its local consent policy. The viewer retains its selected logon while reconnecting and rejects late video, held key repeats and delayed admission responses from previous attempts. Windows invalidates the old target after a session change or uncertain identity check. Local Stop also revokes permission at the media worker.

- Review and approve routine PowerShell revisions in the browser with a passkey listed in the console's signed script trust list.
- Allow independent Windows service installations keyed to their console hostnames, with independent enrollment, state, and update paths. Preserve the existing service for its enrolled console.
- Enable Background Terminal by default for enrolled Windows services. Store explicit local disable independently for each console installation.
- Put **Join Session**, **RDP**, **Terminal**, and **Run Script** on the device page. Join Session opens your linked browser support session or offers a device-scoped invitation.
- Let administrators link enrolled Windows devices to their Guacamole RDP connections. Technicians open the mapped connection in the browser after Flyw8t checks their device scope.
- Mark the sign-in page and console as **ALPHA** when the deployment opts in.

- Windows participants reject altered technician labels, size the notice for the full identity and access description, and discard pending input at grant expiry. A backward clock change cannot restore a pruned desktop authorization.

- A stalled enrolled desktop stream now triggers Stop even when the browser timer is suspended. A failed request without a selected logon returns focus to the original action and offers no unbound reconnect.

- Desktop Reconnect and renewal retain the selected Windows logon. A replacement session requires a fresh request. The enrolled signed-in relay supports [independently pinned desktop grants](docs/agent-protocol.md#signed-desktop-opens). Windows sign-in control remains unavailable.

- Device Activity distinguishes an explicit native desktop denial and a displayed prompt timeout when a capable agent confirms the event. Older ambiguous events and lost observation remain unknown.

- MCP clients with scoped read access can inspect device status, latest inventory observations, recent jobs and individual outcome evidence with [three read tools](docs/mcp.md#inspect-a-device-and-recent-work).

- Device MCP discovery now follows the credential's current permissions and local diagnostics opt-in. The [release check](docs/mcp-parity.md) compares production actions, typed schemas and executable PostgreSQL and browser evidence.

- The [technician console](docs/console.md) brings device actions, connection state, the age of the latest report and recent activity together. Search authorized devices by name or address with **Cmd/Ctrl + K**. Star a device for quick access in this browser.

- The Windows device header offers **Request control** and **View only**. A stale passkey confirmation returns to the same device and mode once. Support invitations and RDP stay separate. The Windows x64 service candidate handles the signed-in physical console. It cannot connect at sign-in, while locked or at a UAC prompt.
- Remote desktop defaults to **Ask first**. Administrators can require approval company-wide or explicitly enable **Notify with Stop** for an individual workstation with local opt-in. Technicians always need permission from the person at the workstation. See the [test evidence and remaining pilot gates](docs/desktop-acceptance.md#enrolled-windows-desktop-candidate).

- The [internal VM alpha](scripts/desktop-alpha/README.md) adds continuous H.264, keyboard and pointer control, view-only, disconnect and reconnect on an explicitly armed device page. It requires a private hypervisor console and a live lab enrollment. The normal server and agent have no activation path for this adapter.

- A test-only device page can show a short encrypted preview from an explicitly armed, signed-out Windows lab VM. The [acceptance ledger](docs/desktop-acceptance.md) distinguishes VM results from physical pilot requirements.

- The server now accepts first-frame and end receipts over the enrolled agent connection for a previously approved native desktop attempt. Loss of the connection preserves any confirmed start and records which outcome is unknown. An opt-in agent library channel sends evidence on one connection. The installed service still has no browser access to the sign-in desktop.

## 0.4.0 — 2026-12-15 (hosted workspace handoff prerelease)

This prerelease includes the native session receipts described in 0.3.1 and adds the following hosted workspace features. Keep public onboarding disabled until deployment-specific identity, grant revocation and device testing are complete.


- Add private registry provisioning for hosted AnchorDesk workspaces. Each mapped organization has five active endpoint seats. Hosted OIDC grants authorize attended browser screen view with fresh participant consent and revoke existing sessions and invitations when removed.
- Let the verified founding owner issue single-device enrollment credentials and retire their workspace devices. Attended support still requires an explicit grant.
- Let a workspace-scoped AnchorDesk connector request a ticket handoff. The invited staff member signs in to Flyw8t and creates a screen-view invitation after a fresh grant check. The connector can check session status using the handoff ID.

## 0.3.1 — 2026-12-05 (native desktop audit prerelease)

The server can store receipts for an authorized native desktop session and show the technician and session reference in Device Activity. A first-frame receipt records the start. A confirmed stop records the end. If observation is lost after the first frame, the start remains visible and the end is marked unknown.

This prerelease covers server-side receipt storage and the activity timeline. Integration tests used synthetic provider reports. Production receipt delivery, the Windows pre-login provider and physical Windows acceptance remain open. [Desktop follow-up #75](https://github.com/spilloid/flyw8t/issues/75)

## 0.3.0 — 2026-12-01 (Terminal and Scripts prerelease)

Open an enrolled Windows device and choose **Terminal** for interactive PowerShell, or **Run script** to run an approved revision and inspect its outcome. The **Scripts** library also lets you choose a device. MCP can open the authenticated browser terminal and read its lifecycle status. Browser and MCP keyboard and mouse control, physical pre-login viewing, and native desktop session audit are targeted for 0.3.1. [Desktop follow-up #75](https://github.com/spilloid/flyw8t/issues/75)

- The Windows viewing helper listens for the local Stop shortcut on its own thread so a stalled capture or encoder cannot delay the notification.

- Explain the separate-person requirement before a C2 script run is signed.
- Explain how to interpret a script's exit code and output on its job page instead of displaying an unknown action contract.
- Open **Run script** and **Terminal** directly from the Windows device header. The Scripts library also lists eligible devices for a run, and an empty run page points to the library and approval setup.
- Build an opt-in Windows helper preview that sends the selected window to the authenticated browser viewer after the participant compares security codes. The helper records view consent and supports local Stop.
- Allow the signing rehearsal to produce a Windows viewing helper and its post-signing checksum for attended acceptance.
- Link the Windows helper's VC runtime into the executable so it can start without installing the Visual C++ redistributable. Resolve its other imported DLLs from System32 and check both properties in CI and the signing rehearsal.
- Defer automatic Windows agent replacement during accepted jobs and pending, active, or reconnectable terminal sessions.
- Deliver a configured signed Windows agent release over an authenticated, fleet-policy-checked fetch and record delivery eligibility in Device Activity. The Windows service stages publisher-verified update and fallback files when its release key and exact installed baseline are configured.
- Import an offline-signed manifest for the exact installed Windows agent with `flyw8t-agent update-trust baseline`. After a verified rollback, the service skips the same release version and digest on later automatic checks.
- Finalize an interrupted Windows replacement when the signed candidate or fallback is installed and the registered service authenticates again. Require Windows to accept the controller's stop request before an automatic replacement changes the installed image.
- Bind Windows support helper consent to the named local window and close the helper session when that window, Windows logon, or desktop changes.
- Open PowerShell in the browser through an opted-in Windows agent. The terminal verifies the LocalSystem account, supports Ctrl+C and prompt replies, and can reattach to the same process after a brief disconnect.
- Request an attended PowerShell terminal under the signed-in Windows user's account. The person at the device approves the request and can end it locally. The agent fences input while Windows confirms sign-out and sends the outcome to the browser and Device Activity.
- Record background terminal lifecycle in Device Activity and expose scoped, read-only lifecycle status in MCP.
- Show the current Windows agent account class during background terminal policy checks and retain it in Audit.
- Show agent-reported versions for authenticated reconnects and update preflight in Device Activity.
- Recheck collector revocation, technician access, and current site inventory before recording a PortGlass handoff.
- Opt in a same-site enrolled device as a Network node and choose its pinned PortGlass probe from an asset's management interface. Audit the selected device and destination when handing off to PortGlass.
- Show the selected network node, interface address and matching probe fingerprint with connection steps supported by the released PortGlass controller.
- Verify the complete release binary inventory before GitHub publication and check downloaded assets against it.
- Device Activity shows what the Windows agent reported about the physical console and flags checks that could not confirm its status.
- Device Activity distinguishes enabled and disabled background terminal policy observations.
- Require an exact publisher match when verifying signed Windows release executables.
- Return a device-scoped browser link to the connection options with the `device_terminal_handoff` MCP tool.
- Clarify device connection actions and distinguish recorded screen-share media connections from Windows desktop launches in Device Activity.
- Attribute WebRTC failure in attended support to the current media peer. The invitation browser can still stop a helper-backed session.
- Record browser screen-share connections after the transport and security-code checks finish and the technician receives a frame.
- Check that the Windows support helper is available before creating a control invitation. Keep screen-share invitations available.

- Record the participant's screenshot permission before enabling capture for the named MCP client. Revocation stops capture immediately.
- Check local PowerShell input, output, interruption, and cleanup on Windows with `flyw8t-agent terminal-check --powershell`, including forced cleanup while PowerShell waits for input.
- Verify background terminal access in the browser. The single-use confirmation rechecks the technician's sign-in and the original agent connection, and records the result in Device Activity.
- Enforce the browser confirmation deadline when queuing a background terminal policy recheck and accepting its reply.
- Set the automatic agent update policy per organization, or opt out an individual device. Changes appear in Audit and Device Activity.
- Verify a newer Windows x64 update candidate locally with `flyw8t-agent update-check`. It checks the signed release manifest and the timestamped Authenticode publisher.
- Apply a staged signed Windows agent update with `flyw8t-agent update-apply`. The command preserves the service and enrollment, checks fleet eligibility, and confirms authenticated reconnect after replacement or rollback.
- Queue a signed Windows agent bundle with `flyw8t-agent update-stage`. The service quietly applies it after an authenticated connection when fleet policy allows it.
- Verify a staged rollback executable for the running Windows x64 agent version alongside an update candidate with `update-check` and the local release key pin.
- Check the enrolled device's current automatic update policy after verifying a local candidate with `update-check --fleet-policy`. Audit and Device Activity record the decision.
- Pin and inspect the Windows agent release public key with `flyw8t-agent update-trust`. Update preflight uses this pin by default.
- Prepare and verify Windows x64 agent update manifests offline with `flyw8t-sign update` and a dedicated release key. The manifest version must match the version embedded in the candidate.
- Check a staged update against the exact intended release version, canonical artifact filename and trusted release key with `flyw8t-sign update verify --release-version`.
- Apply the same Windows agent image checks in both offline update verification modes and on the endpoint. Publish new release manifests only after writing and flushing them.
- Download a site-specific Intune bundle containing the Win32 app, matching detection script, and install and uninstall settings.
- Prepare a site-specific enrollment bundle before publication from the digest-pinned, publisher-verified Windows agent in an isolated pilot console.
- Download an Intune detection script from Windows enrollment. It checks the service registration, signed agent version, and organization and site recorded at enrollment.

- Report the organization and site recorded at enrollment through `flyw8t-agent status --json` for managed deployment checks.
- Recover an older agent's original enrollment scope at authenticated check-in when the console retains its enrollment token record.

- Verify an enrolled Windows device's local background-terminal policy from connection options. Device Activity records the technician who requested the check and the result.
- Check an enrolled Windows agent's opt-in with `flyw8t-agent terminal-policy status`. A console policy check denied after an access change records the denial against the original request.
- The device workspace shows memory and disk history from saved inventory. Refresh data queues an inventory job and brings the technician back to the device.
- Device connection actions distinguish a consented screen share, the signed-in physical desktop, and an RDP sign-in. Local Technician setup and direct SSH are under connection options.
- Choose the SSH account independently of the computer in Technician. Approved Windows script results show the PowerShell account class reported by the agent.
- Device detail keeps access, diagnostics and recent results together, with the device identity and last inventory report visible above them. Full identity, inventory, custom fields and management remain on the same page.
- Run approved PowerShell revisions on Windows agents with pinned script trust. The agent validates script approvals and any required run authorization before it starts the job.
- Resolve plain company, site and device fields when submitting an approved script and choose how long the job can wait for an offline agent.
- Schedule an approved C0 or C1 PowerShell revision on a Windows device once, daily, or weekly in UTC, with a configurable delivery window and occurrence history.
- Check whether the endpoint's local SSH service sends an SSH 2.0 greeting with `flyw8t-agent terminal-check`.
- Check the state of an attended support session and the current client's screenshot permission with the MCP tool `support_session_status`.
- Enable MCP device diagnostics to find an enrolled device, queue its built-in inventory check, and inspect the job and evidence with a scoped technician token.
- Administrators and technicians can open **Device activity** on devices in their assigned organizations to see agent connections, console checks, operator actions and job events in one timeline. Open a job from the timeline for its result and evidence.
- Start an attended screen-share invitation from a device. Device activity records the linked share when media connects and ends, with its technician and a link to the support session.

## 0.2.0 — 2026-11-26 (pre-release)

- Deploy a site enrollment package silently with `--quiet` or `/quiet` from an elevated process. Setup reports a deployment exit code and can recover a stopped or missing service while preserving the existing enrollment.
- Find the silent deployment command in the Windows enrollment form for use with Intune or Group Policy.

- From a saved script revision, **Edit a copy of this revision** opens its source, parameters and risk class as a draft. Saving records a new revision if the content differs from the current one.
- Connect an attended screenshot client from Administration with a dedicated scoped token. Directory administrators can confirm this action through a fresh organization sign-in, including provider TOTP. Tokens issued this way expire within 30 days. First-passkey setup links directly to reauthentication.
- The MCP adapter accepts `--server`, `--token-file`, and `--ca-cert` alongside the existing environment settings. Run `flyw8t-mcp --help` for the corresponding names.
- Open an interactive SSH terminal from a Windows device page in Flyw8t Technician. The operator can sign in to an SSH-enabled host without taking over its desktop.
- Download a PowerShell setup file for manual Windows enrollment from the signed agent download. The file prompts for the enrollment token locally.
- Administrators can open **View device activity** on a device to see agent connections, console checks, operator actions and job events in one timeline. Open a job from the timeline for its result and evidence.

## 0.1.8 — 2026-11-26 (pre-release)

- Download a Windows installer for a specific organization and site. Open it on the PC to see the destination, approve Windows elevation, and follow enrollment and service startup. Manual token setup remains available for the signed standalone download.
- Check whether a connected Windows agent sees a physical console from its device page.

## 0.1.7 — 2026-11-20 (pre-release)

- Start a Windows beta installation from **Devices → Enroll a Windows device**.
  The organization page offers the matching Windows agent and checksum file.
  Copy the setup commands, run them locally as an administrator and paste the
  enrollment token at the prompt. Setup checks the file hash, timestamped
  publisher signature and version before enrolling the PC and starting its service.
- Find the technician download on a Windows device page. The trial guide
  walks through a live check-in, a diagnostic with evidence and opening
  the Windows session chooser. The product site shows the actual console with
  synthetic devices.

## 0.1.6 — 2026-11-20 (pre-release)

- Open Flyw8t Technician from an authorized Windows device page. Select an
  existing session, the physical console or Windows sign-in, review the
  suggested computer, and start the connection in the desktop app.
- Add a Windows technician preview with existing-session selection and shadowing,
  explicit Windows sign-in with optional clipboard sharing, and an attended
  browser screen-sharing handoff. A failed connection leaves one actionable
  status and returns control to the technician.
- In browser support, wait for a displayable remote frame before reporting a
  connected viewer. Slow connections show a single reason for the wait.
- Show the selected WebRTC route in the technician viewer's connection details.
  The Compose deployment accepts the server's existing `FLYW8T_ICE_SERVERS`
  setting for direct connectivity and TURN relay fallback.
- Preserve network candidates that arrive while the browsers are still
  negotiating the screen share. Ending the session discards pending candidates.
- Add the `flyw8t-mcp` stdio adapter and a separately revocable participant
  grant for screenshots from the active attended web viewer.
- Add a distinct **Unattended console** choice to the native Windows client.
  The picker verifies the existing host policy and the physical login before
  offering the allowed view or control action.
- The native client needs a network or VPN route from the technician's Windows
  workstation to the target. WAN interruption recovery and unattended access
  to an owner-preauthorized physical console still need field verification.
- Back up the database before upgrading the server. At startup it applies
  migration 0015 for screenshot permissions and receipt metadata.

## 0.1.5 — 2026-11-16 (pre-release)

- Fix OIDC HTTPS discovery/token requests in 0.1.4: its reqwest feature selected an empty
  manual TLS root store, so valid public certificates failed with `UnknownIssuer` and the
  console returned a generic sign-in error. Bundle WebPKI roots while retaining explicit
  Ring, certificate/hostname verification, same-origin endpoints and redirect refusal.
- Add a required release check against public-CA HTTPS and local TLS certificate/hostname
  rejection controls. No 0.1.4 release artifacts or tags are changed.

## 0.1.4 — 2026-11-16 (pre-release)

- Optional OpenID Connect code/PKCE sign-in with discovery, RS256/ES256 JWKS validation,
  browser-bound state and nonce; local break-glass identities stay independent.
- SCIM 2.0 Users and Groups with separate hashed `fw8s_` credentials and administrator
  group-to-role/organization mappings applied on sign-in and synchronization.
- Directory deprovisioning and access loss revoke sessions, tokens and attended support;
  directory changes cannot remove the last enabled administrator.
- Provider MFA creates a full session. Local passkeys still gate sudo; first directory
  passkey registration requires a recent verified provider authentication.

- Authentik SCIM retries return existing immutable IDs directly; ambiguous profiles and
  malformed membership changes are refused without adopting mutable email/name matches.
- Enrollment refusal guidance preserves existing identities and job history; the roadmap
  prioritizes a gated Windows desktop-control preview after SSO.

## 0.1.3 — 2026-11-15 (pre-release)

The administration console catches up with what an administrator has to do, and network operations arrive. **Not production-ready:** the 0.2.0 gates in `docs/roadmap.md` are still open. Single sign-on is not in this release.

### Console
- **Managing people.** Each user has a page (`/admin/users/{id}`, linked from the users table) where an administrator changes their name, role and organizations, disables or enables the account, and gives a temporary password. Until now a user could only be created: offboarding someone, or moving a technician to another customer, meant editing the database. Disabling signs the person out everywhere, revokes their API tokens and unspent enrollment tokens, and ends the support sessions they started; enabling restores sign-in only. A lowered role or a removed organization applies to their next page, ends the support sessions they started and revokes the enrollment tokens they issued under the authority they lost. A sign-in, a token being issued or an administrator's own change that is already under way when the person behind it is disabled, demoted or signed out is refused rather than slipping past: each re-checks the account and the session under the person's row lock. All of it needs sudo mode and is audited. Nobody can change their own role or disable themselves, and two administrators acting on each other at once cannot leave the console with no administrator: the second one finds, under the lock, that it is no longer an administrator's request.
- **Passwords can be changed.** A person changes their own on the account page (current password required, 12 to 1024 characters, five attempts per five minutes); every other browser of theirs is signed out. An administrator can replace a lost password with a temporary one the server makes up and shows once; the person's account page then asks them to choose their own. Sign-in does not yet force that. Migration 0013.
- **The audit log is searchable.** Filters for the actor, the action (or the start of one, such as `user.`), the result, the organization and a range of UTC days; 100 events to a page with an **Older events** link instead of only the newest 200; each event shows the address it came from. **Export as CSV** downloads the filtered events (newest first, at most 10,000 and never more than 32 MiB), with every cell quoted and a leading apostrophe on any cell that starts, after white space, with `=`, `+`, `-`, `@` or their full-width forms, so a spreadsheet reads it as text. That guard follows OWASP's advice and was not tried in a spreadsheet program. Each export is itself audited.
- **The jobs list has pages** (100 jobs each, Newer and Older) and an action filter beside the state filter. It used to stop at the newest 500.
- **Organizations and sites can be renamed** by an administrator, from their pages. Ids, devices, history and the audit trail are unaffected; the old and new names are audited.
- **Links to your other products.** `FLYW8T_FAMILY_LINKS` (for example `AnchorDesk=https://desk.example.com`) adds a **Products** group to the navigation. Links only: no shared sign-in and no context passed.
- The network workspace joins the navigation's Fleet group, and the 0.1.2 frame (sidebar, secondary and danger buttons) now uses the Material colour roles introduced with it.

### Fixed
- The account page told people to change their password when a session looked unfamiliar, and there was no way to do it.
- The network equipment search treated `%` and `_` as wildcards.
- Wrong collector keys were unlimited, each costing a database connection: an address now gets 30 in five minutes on `/probe/devices` and `/probe/heartbeat`; a working collector is not counted.
- Issuing an API token, an enrollment token or a collector key now re-checks, under the issuer's row lock, that the issuer is still enabled, still holds the role and organization the request was authorized with, and is still signed in with the session that asked. Creating a user and starting a support session do the same.
- Ending a person's support sessions (on sign-out everywhere, a second-factor reset, or the changes above) no longer depends on the database answering: the sessions their socket is on here are closed regardless, and the durable record is retried.
- An unauthenticated caller could put an arbitrarily long name into the audit log through the sign-in form; it is now cut at 254 characters.
- The real-NetViz-probe test failed the whole suite where no probe binary is present (as in CI); it now says it was skipped.

### Added
- Network operations in the RMM console: site-bound NetViz collector registration and revocation, a separate hashed collector credential, site-scoped agentless inventory, search and pagination, collected/received timestamps, stale-data labels and bounded observation history. Existing NetViz v1 pushes work without a wire change. Network assets do not create endpoint agents; overlapping site ranges stay separate and old observations cannot overwrite newer ones. Migration 0012.
- PortGlass handoff from a network asset's discovered web ports, requiring fresh evidence and a configured probe fingerprint. The local controller must already trust the probe and asks the technician to Connect; flyw8t audits the request rather than claiming an observed session. Setup and limits: `docs/network-operations.md`.
- Material semantic color roles and console surfaces aligned with AnchorDesk's default palettes, with the family UI/integration direction documented in `docs/product-family.md`. Native server-rendered forms remain functional; this is not an `@material/web` migration.

## 0.1.2 — 2026-11-14 (pre-release)

A console refresh, the first published server image, and everything merged since 0.1.1. **Not production-ready:** the 0.2.0 gates in `docs/roadmap.md` are open (off-host restore, install-time signature checks, the unified threat model, independent review). Script approval and running (ADR-0015 steps 3 and 4) are not in this release.

### Console
- A new frame. On a wide screen the navigation is a column on the left, grouped as Fleet, Work and Control, with who is signed in and the server's version beneath it; on a tablet or phone it is the bar across the top as before. A "Skip to content" link comes first for keyboards. Still no script: one header element, laid out by the stylesheet.
- The overview says what needs a person. **Devices needing attention** lists active devices that have never connected, have not been heard from for 7 days or more, report a fixed disk at 90% or more, or are connected but have had no inventory received for 2 days (by the server's clock, not the device's), most concerns first, with a count tile that links to the full list. **Agent versions** shows what the fleet runs beside the server's own version. Until a device is enrolled, the overview shows the three steps to enroll the first one, in place of empty tables. All of it is scoped to the caller's organizations like every other read.
- The device list shows each device's fullest fixed disk and its memory as a figure with a bar (green below 75%, amber to 90%, red above), and says how old that report is. Removable disks are left out. The Device, Connection and Fullest disk headings sort the list, as does an **Order** box in the filter form for screens too narrow to show headings (`sort=seen`, longest silent first; `sort=disk`, fullest first), and a **Needs attention** box filters it (`attention=1`). The list still shows at most 2,000 devices and now says when it has been cut; the connection and attention filters and both orders are worked out over up to 50,000 devices first, so a match far down the alphabet is not missed. Beyond that the overview says its figures are partial and gives no all-clear. These figures are what the device last reported, never live, and a report that cannot be read shows a dash, not an error.
- The device page opens with that report at a glance (system, each fixed disk, memory, uptime, and its age), lists inventory disks with bars, and puts running a diagnostic and the job history ahead of the editing form. Revoking the credential and retiring the device sit together at the foot of the page, closed until opened.
- A new enrollment token is shown with the three commands to run on the device, the token and this server's address (as a quoted PowerShell literal) already in them, and a link to the release downloads.
- Administration has tabs (Users and API tokens, Custom fields); adding a user is closed until opened; forms keep to a readable width.
- Buttons have a hierarchy: one filled primary action, outlined secondary actions, and red for destructive ones. In the dark theme, filled buttons were white text on pale blue or pale pink (about 2:1); they now use their own darker fills.
- `/api/v1/devices` and `/api/v1/devices/{id}` gain `health` (`collected_at`, `received_at`, memory, uptime and `fullest_disk`), or `null` when the device has sent no readable inventory. Additive.

### Deployment
- Tagged releases publish the server image as `ghcr.io/spilloid/flyw8t-server:<version>`, built from the same `deploy/compose/Dockerfile` CI builds and signs in to on every pull request. The release notes carry its digest. The image is not signed: pin it by digest.
- The deployment guide says which paths an authenticating proxy in front of the console must let through (the agent socket, and the attended-support pages a participant opens), and which to keep inside (`/metrics`).

### Release planning
- Operator-approved roadmap to 1.0.0: Windows and macOS endpoints, a Linux-hosted console, native attended/unattended control including Windows UAC and sign-in screens; feature-complete 0.8 and pilot-proven 0.9 gates. Android endpoints and mobile technician administration gate 1.5; iOS is conditional. Linux endpoints are outside 1.0. Recovery instructions now include keys/configuration and distinguish server-database restore from unsafe agent-journal rollback.

### Added
- A Mac feasibility probe and build-only macOS CI job. The local operator explicitly requests permissions, captures only the probe's window (no images/audio saved), and tests tagged keyboard events addressed only to its own process. Its observation report does not claim unattended, login-screen, system-wide input or release-gate support. Physical Mac execution remains unverified.
- A real Compose smoke check in CI: packaged server startup, password/TOTP sign-in, organization creation, PostgreSQL dump/restore into an empty database, then restored sign-in without bootstrap credentials. The script uses a unique disposable project and cleans up its own volumes. A Docker ignore file keeps local build artifacts, state and key material out of the build context.
- Sign in with a passkey (`/login/passkey`, linked from the sign-in page). No email is typed: the browser offers the passkeys it holds for this console. A passkey that verifies its user counts as both factors, so it signs straight in, past the TOTP code; it does not start sudo mode. The challenge is tied to the browser's sign-in cookie and is spent by the first answer, so an answer relayed from another browser is refused. Keys of disabled accounts, removed keys and counters that go backwards are refused, and every attempt is audited. Security keys registered without a stored passkey cannot be offered and keep working for sudo mode. Migration 0011.
- Where you are signed in: the account page lists your live sessions (browser, address, when signed in, last active), marking any where only the password has been given, and signs out any one of them or every one but this browser. Administrators can sign a user out everywhere from the users table, which also ends the support sessions they started. Every sign-out is audited.
- Sign-in has its own CSRF token: the sign-in page sets a cookie and the form must carry its value, so another site cannot sign a browser in to an account it chose. This adds to the existing `Origin` check.
- Passkeys and security keys (WebAuthn, ES256), and **sudo mode** (ADR-0014 section 3). Each user may register up to 10 from the account page; the first needs the account password, and the current code when two-step verification is on, so a stolen signed-in browser cannot add one. Keys must verify their user (PIN, biometric or device unlock), not only be touched; a signature counter that goes backwards is refused as a possible clone. Sudo mode is a fresh passkey confirmation that lasts 5 minutes for that one session; it is now required to define or archive custom fields, create users, create API tokens, reset someone's second factors, and add or remove passkeys after the first. A password, a TOTP code or a signed-in session never stands in for it. Each ceremony's challenge is spent by the first answer. An administrator's reset also removes the person's passkeys. The two ceremony pages are the console's second use of script (`/static/passkey.js`, same-origin only). Passkeys need the console reached by a host name: browsers refuse them for an IP address, so with an IP-address `FLYW8T_PUBLIC_URL` the pages say why and the server warns at start. Migration 0010.
- Sites as a custom-field level (ADR-0014): a field may allow values per site, between the organization's and the device's, so values now resolve device → site → organization → global → default. Each site has a page (`/sites/{id}`, linked from its organization) listing its devices and its field values, with the same rules for who may set them. A site value meets a "every device must have a value" requirement for the devices in that site. Scripts may read `{{site.key}}`. Migration 0009.
- Script library (ADR-0014 step 2), under **Scripts** for administrators and technicians. A script is PowerShell, Bash or Python, and belongs to one organization or is global; technicians may create and edit global scripts too. Every save is a new revision that is never changed or removed (the database refuses), with its author, a note, a risk class (C0-C3), parameter declarations and a SHA-256 hash of what it would run; saving identical content makes no revision. Each revision shows its diff from the one before, and downloads as a file. The editor is a plain text box (Tab inserts a tab; a file can be loaded into it to review before saving); a save based on an older revision than the latest is refused with the typed text kept. On save the server checks syntax with the language's own parser when installed (PowerShell `Parser.ParseInput`, `bash -n`, Python `compile()`; none of them runs the script), and every view checks parameters (`Name = {{org.key}}`, `"constant"` or `ask`) against the custom fields, flags field placeholders written into the script text, and lists required values missing for fields it reads. `FLYW8T_SCRIPT_CHECKS=off` turns the syntax checks off. New permissions `ViewScripts` and `EditScripts`. Migration 0008. Nothing runs scripts, and nothing is approved, yet.
- Custom fields (ADR-0014 step 1). Administrators define fields: a key scripts will use, a label, a kind (text, number, yes/no, choice or secret), the levels where values may be set (global, organization, device), an optional requirement ("every organization must set its own", or "every device must have a value"), a default, and whether technicians may edit them. Values resolve device → organization → global → default; organization and device pages show each value and where it comes from; every change is kept as history, and clearing a value inherits again. Secret values are encrypted at rest under `FLYW8T_FIELD_KEY` and never shown again. The administration page lists required values that are missing. `/api/v1/devices/{id}` includes the resolved fields (secrets masked). Migration 0007. Nothing runs scripts yet.
- Device management in the console. A device can have a name (the hostname stays what it reports), notes, a site and up to 20 tags; the list searches names, hostnames and tags and filters by tag and by active or retired. A new `ManageDevices` permission (administrators and technicians, within their organizations) covers names, notes, tags and sites; retiring needs `RetireDevices` (administrators). Retiring revokes the credential, closes the connection and hides the device; its history stays. A device never moves between organizations: its history belongs to the one it ran in, so to hand it over, retire it and enroll it again. Migration 0006.
- Changes to many devices at once: tick devices, or take every device the current filter shows, then add or remove a tag, retire, or run a diagnostic on all of them. Running and retiring show every device first and must be confirmed with the exact count; at most 500 devices per change; any device outside the user's organizations refuses the whole change. A run creates one job per device as a **batch** (`/jobs?batch=…`) with live totals; retired devices are skipped. A batch is created all at once or not at all. Retiring a device lets its undelivered jobs expire; a job already running ends with an unknown outcome.
- Running behind Cloudflare Tunnel or a reverse proxy: `FLYW8T_TRUSTED_PROXIES` and `FLYW8T_CLIENT_IP_HEADER` make rate limits and the audit log use each client's real address, believed only from the configured proxies. The Compose file gains an optional `tunnel` profile (cloudflared 2026.9.3, pinned) on a fixed internal network.
- Groundwork for running several server instances on one database (ADR-0009 step 2): job creation and cancel announce work on the `flyw8t_dispatch` channel, and each instance dispatches at once to devices connected to it. A cancel records `last_cancel_sent_at` only when it was actually sent. Attended support and rate limits are still per instance, so run one instance for now.
- Windows release binaries are Authenticode-signed (Azure Artifact Signing) and verified before publishing; a dry-run **Signing check** workflow; `scripts/verify-signature.ps1` for anyone checking a download. Needs the one-time `scripts/setup-signing.ps1` before the next tag.
- Remote control, server side (ADR-0012 step 1): sessions can request `control_input` (new `RunControlSessions` permission). The browser's Allow moves to `awaiting_helper`; downloading the helper (`/s/helper/download`, bound browser only) mints a single-use, 2-minute launch token carried only in the file name. The helper attaches with that token (`/api/support/helper/ws`) and must be allowed in its own window before anything is relayed. In a control session the helper, not the browser, is the technician's media peer, and `connected` needs both of them. Migration 0005. No helper binary yet.
- The remote-control helper, first step (ADR-0012 step 2a): `flyw8t-helper.exe` reads its one-time token and its server from its own file name (`flyw8t-helper-<token>.<server>.exe`; the download now carries the server), shows from which server, who is asking and for which organization in a native dialog with No as the default (text from the server is cleaned of control and invisible characters, and the server line comes first), and answers Allow or Decline. The dialog closes itself if the session ends first; a helper the server cannot introduce ends the session. The server introduces each helper with a `hello` message. No screen or input yet.

### Fixed
- The device page no longer says a MeshCentral provider is planned; native remote control is the accepted direction, and this build now states plainly that control is unavailable.
- The agent discarded corrupt journal entries into quarantine and then forgot their jobs, so a repeated offer could execute work again. Unreadable, mismatched, duplicate and legacy-quarantined history now prevents startup without discarding evidence; repeated restarts cannot bypass the check. The deployment guide explains recovery with a new identity when complete execution history cannot be recovered.
- Failed journal updates changed the in-memory state before persistence, so a repeated start/result/ack could appear successful without writing, or stop reporting an unsaved acknowledgement. Updates now persist a candidate before publishing it. Regressions inject real filesystem failures, including Windows replacement failure after the temporary file has been written and flushed.
- The agent's device key was readable by every user on the machine from `enroll` until `service install` ran (indefinitely, if it never did): `enroll` wrote it into a folder with `%ProgramData%`'s permissions. `enroll` now creates the state folders owned by Administrators and open only to SYSTEM and Administrators, in the same call that creates them, before writing the key, and must run elevated. Re-enroll any device enrolled before this.
- The agent service ran, as SYSTEM, the very file `service install` was run from. Run from a download folder, any account that could write there could replace it and so run code as SYSTEM; on the development machine, four other accounts could. `service install` now copies the agent to Program Files and registers that copy.
- A DLL planted next to the agent (in a download folder, say) was loaded when an administrator ran it: `VCRUNTIME140.dll` and six other imports are not on Windows' KnownDLLs list. The VC runtime is now linked in and the other imports load from System32 only; a planting test that stopped the old build from starting no longer affects the new one.
- Existing folders are checked and refused, never repaired: `enroll` and `service install` refuse a state or program folder (or anything in it) owned by another account, giving other accounts permissions, or holding a junction, link or hard-linked file; the program folder must also hold nothing but the agent. Install also refuses when the service already exists, uses Windows' own known folders instead of `%ProgramFiles%`/`%ProgramData%`, and no longer runs `icacls` (which was looked up next to the agent first, and whose `/C` hid failures). The service accepts only the default state folder.
- The agent service logged nothing: it wrote to standard output, which a service does not have. It now logs to `logs\agent.log` in the state folder (10 MiB, with one rotated file kept), reports a log it cannot open to the Application event log, and is restarted by Windows after it stops itself with an error, not only after a crash.
- A request could be judged by its session as it was when the headers arrived: a client holding a stolen sudo-mode cookie could stall the body and finish it after the session was signed out or sudo mode had ended, and the change was still made. The whole body is now read (within 30 seconds, else 408; within the route's size limit, else 413) before the session is checked, with at most 256 such reads at once and 16 from one address (503 beyond that). Found by the cross-family review (dev-process row 35).
- A device's notes could close the notes box on its page and become markup (Leptos writes a `<textarea>`'s contents without escaping them). Scripts were blocked by the content security policy, but other markup was not. Textarea text is now escaped.
- Remote control review fixes (dev-process row 18): an End the database cannot record still closes every socket of the session at once; no helper credential can be minted or spent once a helper has attached; the browser leaving during the helper step ends the session; the helper download link survives a reload; the final "ended" notice is not lost to a connection reset.
- When an administrator's reset and a technician socket's own sign-in recheck raced to end the same support session, the losing socket could close without the "ended" notice (seen once in Linux CI). It now waits briefly for that notice.

## 0.1.1 — 2026-10-30 (pre-release)

### Added
- The console installs to a phone's home screen as a standalone app (ADR-0011, accepted): web app manifest, regular and maskable icons, an Apple touch icon and a theme colour. `manifest-src 'self'` added to the content security policy. No script and no offline data.

### Fixed
- Review round 4 (dev-process row 16): support sockets end when their technician's account is disabled; the global wrong-code budget refunds only the window a place was taken from; origins are compared in canonical form, so a public URL with `:443` or `:80` works.
- The attended-support security code no longer falls back to "not available" when the browser reports the DTLS certificate a moment after the connection (seen intermittently on Linux CI).
- A device that reconnected while its previous connection was still being set up could lose its new connection to the old one, leaving it on a stale connection. Connections are now ordered by authentication, and the newest always wins (found by Linux CI; this was the protocol-suite flake open since 0.1 development).

## 0.1.0 — 2026-10-30 (pre-release)

First vertical slice. **Not production-ready:** no OIDC or WebAuthn, no signed binaries; two cross-family review rounds on attended support and MFA are fixed, but the second round's fixes are not yet reviewed. See `docs/threat-model.md` § Open items.

### Added
- Decisions (2026-10-30): flyw8t stands alone and will later be a first-class AnchorDesk RMM provider; attended remote control (Phase C) approved (ADR-0010 accepted); mobile administration accepted as a goal (ADR-0011, approach proposed).
- Attended support hardening after cross-family review: only the session's creator can attach (administrators observe and end); sessions belong to an organization; pages stop capture themselves when the server connection is lost, on End, on leaving the page, or when the picker is answered after the end; signaling sealed before an ending commits, with a final notice a full queue cannot drop; `connected` needs both sides; per-socket message limit; race-free per-technician cap; Argon2id-hashed codes and a global wrong-code budget; opening a link spends nothing; one live session per browser; failed attempts, attaches and endings audited by who caused them. Migration 0004.
- Two-step verification (TOTP, RFC 6238), required by default (`FLYW8T_REQUIRE_MFA`): partial sessions until the code is given, session rotation, replay refusal, ten single-use recovery codes, attempt limits, account page, administrator reset. Every existing session is signed out by migration 0003.
- Rust workspace: `flyw8t-protocol`, `flyw8t-domain`, `flyw8t-web`, `flyw8t-server`, `flyw8t-agent`.
- Windows agent: Ed25519 device identity, signed-challenge authentication over WSS, durable job journal (at-most-once execution across duplicates, reconnects and crashes), bounded executor, read-only action catalog (`system.info`, `process.top`, `net.ipconfig`, `net.ping`), periodic inventory, Windows service install with restricted state directory, one process per state directory.
- Server: organizations and sites, enrollment tokens, two-dimension job lifecycle (execution + verification) with `outcome_unknown`, bounded redelivery, deadline sweeper, append-only `job_events` and `audit_events`, roles and organization scoping, bearer-token JSON API with idempotency keys, native TLS, `/healthz` `/readyz` `/metrics`.
- Web console (server-rendered Leptos): overview, devices, device detail with live/cached labelling, jobs with full lifecycle, organizations and enrollment, audit, administration.
- Attended support (browser screen view): pairing code and single-use link, explicit consent, WebRTC between browsers, signaling only after consent, committed security code over the DTLS certificates in use, instant end from either side.
- Tests: unit, exhaustive state-machine, model-based property test, PostgreSQL end-to-end and adversarial protocol tests, native TLS, STD-008 UI capture, two-browser WebRTC run.
- Docs: architecture, threat model, agent protocol, job lifecycle, reliability, monitoring model, AnchorDesk integration, deployment, roadmap, attended support, ADR-0001 to ADR-0010, TLA+ spec (not yet model-checked).

### Fixed
- Linux CI: a support socket cut off for flooding now closes cleanly, so the client always receives the reason (it could be lost to a connection reset).
- Second-round review fixes: the security code is bound to the single transport carrying the shown video; support sockets end when the browser session that opened them is signed out, revoked or rotated; reset and endings decide their transition under the row lock; the global code budget is reserved before work; late asynchronous WebRTC steps cannot act after an ending; socket writes are bounded; turning MFA off rotates the session; the configured public origin is accepted behind a proxy that rewrites `Host`.
- Every console form post from a real browser was refused as cross-origin: `Referrer-Policy: no-referrer` makes browsers send `Origin: null`, which the cross-origin check refuses. The policy is now `same-origin`, and the Chrome test signs in through the real form.
- Two-step verification hardening after cross-family review: factor checks lock the user and the presented session in the same transaction; setting up or turning off the second factor rotates this session and signs out every other; an administrator's reset also ends the user's live support sessions.
