# Attended support

**Status:** Phase A (architecture and threat model): this document. Phase B (browser screen view with consent): **implemented and tested**; see the status table at the end. Phase C (native helper with input) is **approved (operator, 2026-10-30) and not yet built** ([ADR-0010](decisions/ADR-0010-attended-support.md)).

## The experience

1. A technician opens flyw8t → **Support** → *New session*, picks one of their organizations, and chooses what to request. Phase B offers only *view screen*.
2. flyw8t shows a **9-digit code** and an **invitation link**, both single-use and valid for 10 minutes.
3. The person being helped opens the link and presses *Continue* (opening it alone spends nothing), or goes to `/s` and types the code. **No account, no install.**
4. They see **who** is asking (the technician's name and email, as flyw8t knows them), **what** is being asked for, in plain words, and a matching code to read aloud.
5. They choose *Allow* or *Decline*. Allowing opens **the browser's own screen picker**; they choose a tab, window or screen, or cancel.
6. The technician sees the shared content. Both sides see the connection state, the granted capabilities, and an *End session* button that works at any moment.
7. Ending (by either side, by expiry, or by revocation) closes the media, invalidates every credential for the session, and records why.

An optional screenshot request asks the participant to allow the named AI client to receive still images. Turning screenshots off leaves ordinary screen sharing available. Each screenshot goes from the owning technician's video element to the MCP adapter in an encrypted one-shot response through the control plane. [MCP setup and data handling](mcp.md)

From an active enrolled device, **Start a screen share** preselects the device and its organization for a view-only invitation. The participant chooses the source in their browser. The linked device identifies the technician's selected record. The browser peers finish the transport and security-code checks before reporting media. The technician also waits for the first frame. Once both current peers report media after consent, **Device activity** records **Linked screen share connected**. It records **Linked screen share ended** when that connected session ends. Each entry identifies the technician and links to the support session. Windows Technician's direct RDP and SSH paths use separate client connections and need their own authenticated session reporting.

## Two kinds of attended help, never confused

| | **Browser screen view** (Phase B) | **Temporary native helper** (Phase C, proposed) |
|---|---|---|
| Install | None | A small signed Rust executable the user downloads and runs; nothing persistent |
| What the technician gets | **Pixels only**: what the user picked in the browser's picker | Screen capture plus, on separate consent, keyboard and mouse |
| OS permission | The browser's screen-share prompt | OS prompts as required (macOS Screen Recording + Accessibility; Wayland portal) |
| Can it control the machine? | **No.** Browsers expose no input injection, and flyw8t does not pretend otherwise. | Only after a distinct "allow control" consent; revocable instantly |
| UI wording | "View screen (no control)" everywhere | "Control keyboard and mouse" as its own request |

The console never calls a browser screen view "remote desktop" or "remote control".

### Windows window-sharing preview

For a lab server and two computers on the same LAN, build `flyw8t-helper` with `--features native-window-media` and configure the server's `FLYW8T_HELPER_PATH` to use that build. Start a helper invitation through Support. The Windows participant first approves the invitation in the browser. Bring the intended ordinary window to the foreground before the native helper shows its named-window prompt. Compare the helper's security code with the technician's code, choose **Yes** only if the codes match, and return to the approved window. The technician's authenticated browser displays the selected window up to 1280 × 720. Large windows show a centered area.

Press **Ctrl+Alt+Shift+S** or use **End session** on either page to stop. Changing the active window, logging out, locking Windows, resizing the window or losing the support session stops sharing. The helper records local viewing consent in the session audit. This preview uses a direct WebRTC connection and grants viewing only. It is available as a separate lab build while keyboard, mouse, MCP access and signed helper distribution are still under development.

### Native desktop receipts in Device Activity

The server can persist a provider-approved native desktop attempt for an enrolled Windows device and its authenticated technician. A receipt is bound to the agent connection, desktop incarnation, approved viewer and attempt. Device Activity shows the technician, the Windows desktop type and a common session reference after the device confirms the first frame or confirms that the session ended. The server records an unknown outcome if the provider reports receipt loss. If the start receipt arrived, the known start remains in the timeline and the end is marked unknown.

The activity audit event retains the session reference, desktop type, actor identities and lifecycle evidence. The attempt record retains the full binding for replay checks, including the browser-session ID, desktop incarnation and peer SHA-256 fingerprint.

The [enrolled gateway](agent-protocol.md#native-desktop-receipts) accepts reports from an approved session. The installed Windows pre-login provider and physical streaming trial remain open in [#75](https://github.com/spilloid/flyw8t/issues/75). The existing browser screen share and Windows window-sharing preview keep their own consent and lifecycle events.

## Components and reuse

```text
 Technician browser                 flyw8t server                    Remote user's browser
 (signed-in console)        (existing auth, audit, rate limits)       (no account)
 ┌──────────────────┐   WSS   ┌────────────────────────────┐   WSS   ┌──────────────────┐
 │ /support/{id}    │◄──────►│ support signaling           │◄──────►│ /s/{invite}       │
 │ viewer (video)   │ signals│  · session state machine    │ signals│ consent + picker  │
 └────────┬─────────┘        │  · relays opaque SDP/ICE    │        └────────┬──────────┘
          │                  │    only after consent       │                 │
          │                  └────────────────────────────┘                  │
          │        WebRTC media (DTLS-SRTP, end-to-end encrypted)            │
          └──── direct (LAN / NAT traversal via STUN) ── or via TURN ────────┘
                         (TURN relays ciphertext only)
```

| Need | Reused from the existing repository | New |
|---|---|---|
| Technician identity | session auth, roles, CSRF (`auth.rs`, `web.rs`) | permission `RunSupportSessions` (technician, admin) |
| Audit | `audit::Audit`, append-only `audit_events` | `support.*` actions; append-only `support_events` |
| Abuse limits | `ratelimit::RateLimiter` | per-IP code-guess and session-create limits |
| Pages | Leptos SSR shell, CSS, flash messages | `/support`, `/support/{id}`, `/s`, `/s/{invite}` |
| Live sockets | the agent registry pattern (`registry.rs`) | a per-session two-party signaling hub |
| State machine discipline | `domain::job` (legal-transition table, exhaustive tests) | `domain::support` |
| Typed wire messages | `flyw8t-protocol` conventions | `SupportSignal` envelope |

**Not reused, on purpose:** the agent. Attended sessions do not need flyw8t's agent installed and never create or enroll one. Unattended access remains a separate, explicit enrollment workflow.

## Session state machine

```text
created ─► waiting ─► authorizing ─► connecting ─► connected ─► disconnecting ─► closed
   │          │            │              │             │
   │          │            ├─► rejected   ├─► connection_failed
   │          ├─► expired  │              │
   └──────────┴────────────┴──────────────┴─────────────┴─► revoked (technician or admin ends it before close)
```

| State | Meaning | Leaves by | Timeout |
|---|---|---|---|
| `created` | Recorded; invitation not yet issued (same transaction) | invitation issued | — |
| `waiting` | Code and link valid; nobody has opened them | remote opens → `authorizing`; expiry → `expired`; technician ends → `revoked` | 10 min from creation |
| `authorizing` | The remote participant is bound (the code is now spent) and sees the consent screen | Allow → `connecting`; Decline → `rejected`; expiry → `expired`; either ends → `revoked`/`closed` | 5 min |
| `awaiting_helper` | Control sessions only: the browser allowed control; downloading the helper mints a 2-minute launch token; the helper must attach and be allowed in its own window | helper Allow → `connecting`; Decline (browser or helper) → `rejected`; technician ends → `revoked`; helper closes → `rejected`; the browser leaves → `rejected`; timeout → `expired` | 5 min |
| `connecting` | Consent given; WebRTC negotiating | both report media flowing → `connected`; failure or timeout → `connection_failed` | 60 s |
| `connected` | Media flowing | either ends → `disconnecting`; transport lost → `connection_failed` | session cap 4 h |
| `disconnecting` | Teardown in progress | → `closed` | 10 s |
| **terminal:** `closed`, `expired`, `rejected`, `connection_failed`, `revoked` | Credentials invalid; sockets closed; the session cannot be reopened (a new session is needed) | — | — |

Rules:
- Only the server changes state, and only along the table (a domain function with exhaustive tests, like jobs).
- **No SDP or ICE message is relayed before the participant's explicit consent.** The relay opens only after the consent commits, so a technician cannot start media before consent. It is sealed *before* an ending commits and never reopens; signaling still queued when a session ends is discarded, and each socket gets only a final "ended" notice that a full queue cannot displace.
- **Only the technician who created the session receives its signaling**, because that is the person the participant is shown and consents to. An administrator can see any session and end it, but cannot attach to it.
- `connected` needs the current technician and its media peer to report media flowing. Those same sockets can report WebRTC failure. In a helper-backed session the invitation browser can still request **End**.
- Capabilities are fixed when the session is created and shown on the consent screen. Asking for more (for example control) means **a new consent**; it can never activate from an existing grant.
- Every terminal transition closes both sockets and invalidates the invitation and participant credentials in the same transaction.
- A technician's signaling socket lives only as long as the browser session that opened it: it re-checks that session right after any sign-out, revocation or rotation (setting up or turning off MFA, an administrator's reset) and every 15 seconds, and ends the session when it is gone.
- **Pages fail closed.** If a page loses its connection to the server, or the person ends the session, or the page is closed, the page itself stops capture and closes the media connection at once, without waiting for the server. A screen chosen in the picker after the session has ended is stopped immediately.
- Sessions belong to an organization. A technician can create them only in organizations they are assigned to and sees only their own, in those organizations; anything else is 404. Resetting a technician's sign-in ends their live sessions.

## Credentials

| Credential | Form | Lifetime | Stored as |
|---|---|---|---|
| Pairing code | 9 random digits | single use; 10 min | Argon2id (fixed salt, so it can be looked up); a database reader cannot enumerate the 10⁹ codes quickly |
| Invitation link | `/s/<32 random bytes, base64url>`; opening it shows *Continue*, and only that `POST` spends it | single use; 10 min | SHA-256 |
| Participant credential | random cookie set when the code or link is spent: `HttpOnly; SameSite=Lax; Path=/`, named `__Host-flyw8t_support` and `Secure` over HTTPS. Lax because people arrive from a link in an email or chat; every state change goes over the Origin-checked WebSocket | until the session ends | SHA-256, cleared at end |

A code or link **is not authorization.** It only gets someone to the consent screen. Spending it binds the session to that one browser, so a second person with the same code is refused, and a browser already in a live session cannot be bound to a second one. Authorization is the person's explicit Allow, and then the browser's own picker.

Code guessing: 9 digits give a 10⁹ space. Code entry is limited to 10 attempts per IP per 10 minutes, and to **300 wrong codes per 10 minutes from everyone together**; past that, code entry pauses (links keep working) and the page says to ask for the link. With a handful of sessions live, a distributed guesser's chance per window is therefore about 300 × live sessions / 10⁹. A wrong code gives the same response as an expired one, and every failed attempt is audited.

## End-to-end encryption and the server's position

WebRTC media is DTLS-SRTP between the two browsers; neither the flyw8t server nor a TURN relay sees plaintext. **However, signaling carries each side's DTLS fingerprint inside the SDP, so whoever relays signaling could substitute their own and sit in the middle.**

### Security code

1. Each page fixes its DTLS certificate (ECDSA P-256) before any signaling.
2. Right after consent, the technician's page sends a **commitment**: `SHA-256("flyw8t-sas-commit-v1|session|technician-certificate-fingerprint")`. The participant's page makes no offer until it has one, and the technician's page accepts one offer only (no renegotiation).
3. When media connects, each page reads the certificate **the DTLS connection actually used** (`RTCDtlsTransport.getRemoteCertificates()`, not the SDP). The participant's page checks it against the commitment; a mismatch ends the session with "this connection is not the one your technician set up".
4. Both pages show `SHA-256("flyw8t-sas-v1|session|technician-fingerprint|participant-fingerprint")` as six digits, which the people compare out loud.

The code covers one transport, so the connection may have only one: one bundled transport (`max-bundle`), exactly one video media section in the offer and the answer (anything else is refused and ends the session), and exactly one received video track. The code is computed over the transport that carries the track on screen.

The commitment is what makes six digits enough. Someone in the middle must choose the certificate it shows the participant before seeing the participant's, and the one it shows the technician before seeing the technician's. Each attempt to make the two codes match therefore succeeds with probability 10⁻⁶, and cannot be ground offline.

**What this does not protect against.** The pages, and so the script that computes the code, come from the flyw8t server. A compromised flyw8t server can serve a script that shows any code it likes, and no in-page check can prevent that. The code protects against a party that can alter signaling but cannot change the page script. Today nobody separate does both, because the same server serves both. The protection becomes meaningful once signaling or TURN is run by someone else while the pages come from your own server. Protection from a compromised server needs client code trusted independently of it (a signed native helper; see Phase C).

**Browser support.** Legacy view-only sessions can report connected after the transport and first-frame checks when `getRemoteCertificates` is unavailable. Unified invitations require negotiated certificate verification and stop if it cannot complete.

## Relay, NAT traversal and deployment

| Mode | How | Needs |
|---|---|---|
| LAN-direct | host ICE candidates | nothing |
| NAT traversal | STUN server(s) in `FLYW8T_ICE_SERVERS` | a STUN server (any public one, or self-hosted coturn) |
| Relay fallback | `FLYW8T_TURN_PROVIDER` with temporary credentials | self-hosted coturn or Cloudflare Realtime TURN |
| Public community relay | a flyw8t instance run by someone else, used only for signaling + TURN | **never required**; same binary and config as self-hosted |

Start with the [TURN setup and validation guide](turn.md) for provider settings,
network and cost controls, temporary credentials, troubleshooting and rollback.
The default configuration has no STUN or TURN service. With a provider enabled,
keep the static ICE lists empty or STUN-only. Attended sessions use separate
credentials from agent identities.

In the technician's live viewer, open **Connection details** to see the route
chosen by the browser. **Direct** and **TURN relay** describe the selected ICE
candidate pair. **Unavailable** means the browser has not supplied enough
information to identify it. The panel shows no peer addresses or relay credentials.
The [Compose deployment guide](deployment.md#attended-screen-sharing-across-networks)
covers static ICE configuration for deployments without a provider. This route applies to the WebRTC screen share.
Windows sign-in and Windows shadow in the native preview still use Windows networking.

## Threats specific to attended support

| Threat | Control |
|---|---|
| Malicious technician starts viewing without consent | Server refuses to relay signaling before Allow; the browser's own picker is a second, unforgeable consent. |
| Malicious technician escalates (view → control) | Capabilities fixed at creation; escalation requires a new session and a new consent; Phase B has no control capability at all. |
| Technician impersonation (a scammer with a flyw8t install) | The consent page states the requester's name, email and organization **as asserted by this flyw8t server**, and the server's own hostname, so a user can see which server is asking. A self-hosted server can lie about its own users; the page says "verified by <hostname>", not "verified". |
| Code interception / shoulder-surfing | Single use; binding to the first browser; 10-minute expiry; consent still required. |
| Code brute force | Per-IP limit, global wrong-code budget, uniform responses, Argon2id-hashed codes, failed attempts audited. |
| Signaling man-in-the-middle | Committed security code over the certificates DTLS actually uses (see above); not a defense against a compromised flyw8t server. |
| Someone other than the named technician receives the screen | Only the session's creator can attach; administrators can observe and end, not attach; every attach and replacement is audited. |
| Capture keeps running after the session should have ended | Pages fail closed on lost connection, End, page exit, or a picker answered late. |
| Malicious remote participant attacks the technician | Signaling messages are size-capped (64 KiB), rate-limited (20 per second, burst 60, then the socket closes), typed, and relayed only to the paired peer; the viewer renders a `<video>` element only; no file or clipboard channel exists. |
| Resource exhaustion | Per-technician cap on concurrent sessions (serialized, so concurrent requests cannot overshoot); per-IP creation and guess limits; per-socket message limit; every state has a timeout. Not yet: a global cap on concurrent support sockets. |
| Session outlives intent | 4-hour hard cap; ending from either side is immediate; the server closes both sockets on any terminal state. |
| A helper renamed to point at another server | The helper's consent window names the host it connected to, read from its own file name; the server's own claims are not shown as the host. Plaintext addresses other than this machine are refused. |
| Unattended persistence via an attended session | Impossible in Phase B (nothing is installed). Phase C's helper deletes its credentials on exit, installs no service, and cannot enroll. |

## Phase C: temporary native helper (approved 2026-10-30, not built)

- A signed (Authenticode / Developer ID) Rust binary, downloaded from the consent page and run by the user; it shows a persistent, always-visible indicator with a *Stop* button.
- It pairs to the same session using the participant credential (passed via a one-time launch token, not a URL the browser could leak), and offers capture (Windows Desktop Duplication / macOS ScreenCaptureKit / PipeWire portal) and, **after a separate consent**, input (Windows `SendInput`, macOS Accessibility, portal remote-desktop).
- It **never bypasses OS consent**: no UAC secure-desktop access (that requires a service, which it will not install), no TCC manipulation, no Wayland workarounds.
- File transfer, shell and elevation are separate capabilities with their own consents and policies, and are out of scope until the core helper is proven.
- It exits and deletes everything at session end; nothing persists.

The operator decided (2026-10-30) that attended remote control is a distinct product need, and that flyw8t builds it ([ADR-0010](decisions/ADR-0010-attended-support.md)). MeshCentral remains the plan for unattended access.

## Implementation status (2026-10-29)

| Item | Status | Evidence |
|---|---|---|
| Session state machine (`domain::support`) | Implemented | exhaustive transition tests; consent is the only way into `connecting` |
| Code + link invitations, single use, hashed, 10-minute expiry | Implemented | `consented_session_relays_signaling_and_ends_cleanly`, `invitations_expire_and_guessing_is_limited` |
| Consent page: requester identity, capability text, what they cannot do | Implemented | `support_browser` screenshots; `consented_session_…` asserts the wording |
| No signaling relayed before consent; technician cannot consent for the participant | Implemented | `consented_session_…`; a mutant that relays early is caught |
| WebRTC screen view between two browsers | Implemented | `two_browsers_pair_consent_and_share_a_tab`: headless Chrome, real media, video frames received |
| Committed security code over the certificates in use | Implemented | `support.test.mjs` (mismatch ends the session; no offer before the commitment; one offer only; both roles derive the same code); the Chrome run asserts both pages verified and show the same code |
| Pages fail closed (lost connection, End, page exit, late picker) | Implemented | `support.test.mjs`, each check mutation-tested |
| End from either side; leaving mid-session ends it; credentials cleared | Implemented | `decline_and_technician_revocation`, `consented_session_…` |
| Only the creator attaches; organization scope; administrator observes and ends | Implemented | `only_the_creator_attaches_and_sessions_are_scoped_to_organizations` |
| Cross-site WebSocket handshakes refused (Origin, scheme included) | Implemented | `access_control_and_cross_site_sockets`, `sockets_check_the_scheme_and_floods_are_cut_off` |
| Per-technician session cap (race-free), per-IP and global code-guess limits, per-socket message limit | Implemented | `the_live_session_cap_holds_under_concurrent_creation`, `invitations_expire_and_guessing_is_limited`, `sockets_check_…` |
| Opening a link spends nothing; one browser, one session | Implemented | `opening_a_link_spends_nothing_and_one_browser_holds_one_session` |
| STUN/TURN through `FLYW8T_ICE_SERVERS` | Configurable; forced TURN tested on loopback with UDP and TCP client-to-relay connections | Two Chrome peers selected relay candidates, a synthetic screen reached the viewer, and the peers' security codes matched. TURN/TLS, physical WAN and carrier-grade NAT tests are still open. |
| Cross-family security review of the support code | **Done** (Codex gpt-5.6-sol, 2026-10-29): 13 findings, 12 fixed, 1 partly fixed (no global cap on concurrent sockets yet) | [dev-process.md](dev-process.md) rows 10 and 12 |
| Re-review of the fixes | **Done** (Codex gpt-6.1-sol): 11 findings, 10 fixed; open: two link posts racing in one browser can bind two sessions | row 15 |
| A review of the re-review fixes | **Not done** | |
| A person actually using it on two machines | **Not done** | tests use one machine and Chrome's fake screen source |
| Native helper with keyboard and mouse (Phase C) | **Pairing and consent built** (ADR-0012 step 2a); no media or input yet | `tests/helper.rs` |

### Trying it locally with two browsers

1. Start the server (see [deployment.md](deployment.md)) and sign in as an administrator or technician.
2. **Support**, choose an organization (create one first under **Organizations** if there is none), then **Create invitation.** Copy the link (or note the 9-digit code).
3. In a *different* browser, or a private window (it must not share the technician's cookies), open the link and press **Continue**, or go to `/s` and type the code.
4. Read the request, click **Allow, and choose what to share**, and pick a tab or window in the browser's picker.
5. The technician's page shows the shared content and a 6-digit security code; the participant's page shows the same code (Chrome or Edge; other browsers say the code is not available).
6. Either side clicks **End**. Both pages say it ended, and the link or code no longer works.

For two machines on different networks, serve over HTTPS and [configure TURN](turn.md) for restrictive networks. An optional STUN entry in `FLYW8T_ICE_SERVERS` can help find a direct route. Browser screen capture requires a secure context (`https://` or `localhost`).

The automated `support_browser` integration test checks the selected route
with Chrome, a disposable database, and the real flyw8t consent flow.
With `FLYW8T_TEST_TURN_SERVERS` unset it expects **Direct**. Provide an
`RTCIceServer` JSON array with a reachable TURN server and temporary client
credentials to force relay-only ICE on both peers and expect **TURN relay**.
When the entire relay fixture is bound to loopback, also set
`FLYW8T_TEST_LOOPBACK_TURN=1` to enable that interface in test Chrome.
Run `cargo test -p flyw8t-server --test support_browser -- --ignored` with
`FLYW8T_TEST_DATABASE_URL` set to a test PostgreSQL instance.
For deterministic media, set `FLYW8T_TEST_SYNTHETIC_CAPTURE=1`. After the
participant clicks Allow, Chrome shares an animated canvas. Omit the setting
to exercise the platform's normal test capture source and picker behavior.

## Connect from a device

Choose **Join Session** on the device page. One active browser support session you started for that device opens directly. If more than one session is active, choose the intended one from the device’s session list. When you need a new session, the form uses the device’s organization and asks only for the invitation details. Device-linked invitations share the screen the participant chooses.

For **RDP**, the deployment operator sets `FLYW8T_GUACAMOLE_URL` to the HTTPS base address of an existing Guacamole gateway. A Flyw8t administrator opens **Configure browser RDP** on the Windows device and saves the matching Guacamole client URL. Use a Guacamole connection whose Windows target and access grants match that enrolled device. Guacamole authenticates the technician and applies its RDP permissions. Flyw8t records the requested handoff in Device Activity. It cannot confirm that the Windows sign-in succeeded.

**Terminal** and **Run Script** remain in Flyw8t. The device page’s **Direct Windows tools** section carries the existing Technician launch options.

<a id="attended-phone-viewing-on-alpha"></a>

## Attended phone viewing

See the [phone setup and acceptance guide](phone-sharing.md) for Safari, Android and self-hosted deployments.

Sign in and open **Support → Help someone**. Select the organization if prompted
and choose **Create invitation** while on a voice call. Stay on that
viewer page. The participant can scan the QR, tap the private link, or type the
nine-digit join code at /join or in the Android app. **New invitation** retires an unused
invitation. If someone has already joined, end that session first.

Use the public **Android setup** page at `/mobile` ahead of time. The QR at
`/mobile/setup.png` contains only that page's URL. If Android blocks the APK,
leave protections enabled and stop setup.

The invitation opens /join on every device. The page checks for a browser
screen picker and certificate verification before offering web review.
If unavailable, only an explicit Android app handoff opens the verified
/mobile/join path. The single-use token stays in the fragment until review.
Page loads and install downloads never redeem it. Return to the invitation
after installation or open the Android app directly and enter the code.

Check the server and technician, close sensitive screens and review the
notification warning. After **Share screen**, choose **Entire screen** in
Android for cross-app help. The app itself and protected content can appear
blank. Read the six-digit security codes aloud before showing anything private.
Stop immediately on a mismatch. The voice call remains separate. The viewer
offers zoom and **Connection details** without displaying network addresses.

In a supported browser, only
**Review request** spends the invitation. Its single-use HttpOnly credential
is restricted to a same-origin browser socket. The app uses its existing
bearer credential. A browser credential cannot become a native one.
Compatible iPhones can join directly in Safari without an installation.

The immutable mobile invitation event marks a view-only session in the existing
state machine. It cannot grant MCP screenshots or control. Legacy requests remain separate from unified invitations. Both use the existing rate budgets. The app redeems
explicitly, receives a single-use credential in the HTTPS response and spends
it in the authorization header of the signaling upgrade. No reconnect or
renegotiation can restore a stopped share. A two-hour absolute limit begins
at approval, independent of the invitation TTL and desktop session cap.
Server heartbeats carry the remaining time. Each endpoint can shorten its
local deadline and must close on a silent or lost connection.

### Deployment and checks

Configure an HTTPS public origin. Set `FLYW8T_MOBILE_SUPPORT=true` on production. Alpha deployments enable phone invitations by default. Mount
the verified APK read-only at `/opt/flywat/mobile/android.apk`. Supply its
lowercase SHA-256 in `FLYW8T_ANDROID_SHA256` and the colon-delimited SHA-256
certificate fingerprint in `FLYW8T_ANDROID_SIGNER`. On every release verify
the APK signature, package and scoped intent filter before publishing those
pins. A missing or mismatched file suppresses the download and domain
association. Restart the server when changing the release. Mobile ICE
uses `FLYW8T_MOBILE_ICE_SERVERS` when set, otherwise the existing ICE array.
STUN alone does not guarantee connectivity through restrictive NAT.
Follow [TURN validation on alpha](turn.md#validate-on-alpha) to test direct
connections and automatic relay fallback across networks.

The PostgreSQL tests use a disposable database. Supply the compiled adapter
via `FLYW8T_TEST_MCP_BINARY` to exercise discovery, session status and denied
screenshot calls. Run the support suite and the browser test below. Set
`FLYW8T_TEST_PHONE_WALL_CLOCK=1` to run the two-hour signaling deadline check
in real time instead of moving the fixture's consent timestamp.

```sh
cargo test --locked -p flyw8t-server --test support -- --ignored
cargo test --locked -p flyw8t-server --test support_browser -- --exact mobile_invitation_and_signed_out_setup --ignored
node --test crates/flyw8t-web/tests/support.test.mjs
```

A signaling test does not establish that screen frames arrived. Separately
test on a consenting phone, compare the security codes, verify a fresh
number in Calculator, rotate, and check both Stop paths, OS revocation,
network loss, and expiry. Do not log links, codes, addresses, screen content
or credentials.
