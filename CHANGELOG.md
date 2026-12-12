Warning: truncated output (original token count: 11840)
Total output lines: 280

# Changelog

All notable changes to flyw8t. Dates are UTC.

## Unreleased

- Add private registry provisioning for hosted AnchorDesk workspaces. Each mapped organization has five active endpoint seats. Hosted OIDC grants authorize attended browser screen view with fresh participant consent and revoke existing sessions and invitations when removed.
- Let the verified founding owner issue single-device enrollment credentials and retire their workspace devices. Attended support still requires an explicit grant.
- Let a workspace-scoped AnchorDesk connector request a ticket handoff. The invited staff member signs in to Flyw8t and creates a screen-view invitation after a fresh grant check. The connector can check session status using the handoff ID.
- Publish a server candidate image after each reviewed push to `main` under a commit-SHA tag, with a digest receipt artifact. Tagged release publication remains separate.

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
- Finalize an interrupted Windows replacement when the signed candidate or fallback is inst…9840 tokens truncated…der; attended remote control (Phase C) approved (ADR-0010 accepted); mobile administration accepted as a goal (ADR-0011, approach proposed).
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
