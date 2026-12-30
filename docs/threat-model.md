# Threat model

flyw8t is privileged remote-execution infrastructure: whoever controls it controls every enrolled endpoint. This model covers **0.1.0** as built. Each threat lists the control that exists, the evidence (a test, or "none: by inspection"), and the residual risk. **flyw8t 0.1.0 is not production-ready**; the open items at the end are why.

## Assets

1. The ability to make endpoints do things: today only read-only diagnostics, eventually anything.
2. Device credentials (Ed25519 private keys on endpoints; public keys on the server).
3. Technician credentials: passwords, session cookies, API tokens.
4. Tenant separation between MSP customers (organizations).
5. Endpoint data in transit and at rest: inventory, command output.
6. The integrity of the record: job outcomes and the audit trail.

## Actors

| Actor | Can |
|---|---|
| Anonymous network attacker | Reach the server's HTTPS port; observe or tamper with traffic it can route. |
| Compromised endpoint | Hold a valid device key; send anything the protocol allows, and anything it doesn't. |
| Compromised technician account | Act with that user's role and organization scope. |
| Malicious or compromised integration | Hold a bearer token. |
| Compromised server or database | Everything (see below). |

## Threats and controls

### T1: Arbitrary command execution
- **Control:** built-in jobs name one of four compiled-in, read-only actions. Parameters are typed and validated on the server and again on the agent. Catalog child processes use absolute paths and argument vectors. The ping target accepts only IP or hostname characters and cannot begin with `-`. Script jobs use approvals verified by the agent under its pinned trust policy.
- **Evidence:** `ping_target_rejects_option_injection_and_shell_metacharacters`, `unknown_actions_do_not_deserialize`, `invalid_params_never_reach_a_process`, the API test that `shell.exec` is rejected.
- **Background terminal:** a live technician session introduces general PowerShell execution under the selected Windows account. Treat access to the session as access to that account on the enrolled device. Local endpoint policy, browser authorization, and session lifecycle controls apply. Separate console enrollments share the Windows host's LocalSystem trust boundary. See [Background terminal](background-terminal.md#authorization-and-audit).

### T2: Cross-tenant access
- **Control:** every query is scoped by the caller's organizations; out-of-scope records return 404. Job creation re-checks scope before permission. The database enforces job organization = device organization. Devices get their organization from the enrollment token, never from anything they send.
- **Evidence:** `tenant_isolation_and_token_scopes` (list, view and run against another organization's device all fail as not-found).
- **Residual:** scoping is applied per query by convention, not by row-level security. A new query that forgets the scope parameters leaks. Postgres RLS as defense in depth is on the roadmap; until then every new read path needs review against this item.

### T3: Enrollment-token theft
- **Control:** tokens are 256-bit random, shown once, stored as SHA-256, expire (5 min to 24 h, default 1 h), have a use limit (default 1), can be revoked, and are rate-limited (10 enrollments per minute per IP). Enrollment is audited, failures included, with a uniform error.
- **Evidence:** `enrollment_and_device_revocation` (reuse, expiry and garbage refused).
- **Residual:** a stolen, unused token within its validity enrolls a rogue device into that organization. That device can only *receive* read-only diagnostics, and it is visible in the device list and audit log. The roadmap adds an optional "approve new devices" step.

### T4: Device impersonation and replay
- **Control:** per-connection 32-byte nonce, Ed25519 signature over a domain-separated message binding nonce and device id; one active key per device; TLS required for non-loopback servers (a code rule, not a setting).
- **Evidence:** `replayed_authentication_is_refused` (captured signature on a new connection; correct signature from the wrong key), `auth_message_binds_nonce_and_device`, `plaintext_only_to_loopback`.
- **Residual:** the server is not authenticated beyond TLS. An attacker with a certificate the agent trusts (a public CA mis-issuance, or a private CA the agent was told to trust) can impersonate the server. Pinning the server's key at enrollment is on the roadmap.

### T5: Compromised endpoint attacking the server
- **Control:** credentials are re-checked after a connection registers, closing the window where a revocation could slip between authentication and registration; reports about jobs the device does not own are ignored and audited; messages are capped at 1 MiB; malformed or out-of-sequence messages close the connection; device-supplied strings are length-truncated and rendered with HTML escaping; a newer connection supersedes an older one; handshakes are rate-limited per IP.
- **Evidence:** `device_cannot_report_another_devices_job`, `hostile_frames_close_the_connection`, `newer_connection_supersedes_older`, `pages_escape_untrusted_text`.
- **Residual:** a compromised device can lie about *its own* results and inventory. Verification checks evidence shape, not truth. Nothing inside a device can prove it is not compromised.

### T6: Compromised technician account
- **Control:** two-step verification (TOTP) required by default, with replay refusal, five wrong codes per partial session and ten per user per five minutes, single-use hashed recovery codes, and the session secret rotated when the second factor completes; Argon2id passwords (minimum 12 characters); login rate limits per IP and per email with a constant-time path for unknown users; sessions expire after 12 h and are revocable at sign-out; CSRF tokens on every form; every mutation audited with actor and credential.
- **Evidence:** CSRF forgery test; audit assertions in `vertical_slice`; `tests/mfa.rs` (partial sessions shut out, replay refused, recovery codes single-use, attempts exhausted, admin reset), each mutation-checked.
- **Control (sudo mode):** changes that widen what can run or who can sign in (custom field definitions, users, API tokens, second-factor resets, further passkeys) need a WebAuthn assertion with user verification made in the last 5 minutes on the same session, bound to the console's origin and a single-use challenge. A phished password and TOTP code are not enough for them.
- **Control (passkey sign-in):** a passkey that verifies its user signs in as both factors. The challenge is held against the browser's sign-in cookie and spent by the first answer, and the assertion is bound to the console's origin, so a phishing site can neither relay the challenge to another browser nor get a usable answer for its own origin. It never grants sudo mode. Evidence: `a_passkey_signs_in_past_the_code_but_not_into_sudo_mode`, `a_sign_in_challenge_belongs_to_one_browser_and_is_answered_once`, `only_a_current_key_of_an_enabled_account_signs_in`.
- **Control (sessions):** each person's account page lists their live sessions, partial ones (password accepted, second factor owed) marked "Password only", with the address, browser, sign-in time and last activity; any one, or every one but this browser, can be signed out. An administrator can sign a user out everywhere, which also ends the attended-support sessions they started. Signing out needs no sudo mode, so it is never slowed down. Evidence: `tests/sessions.rs`.
- **Control (whole request first):** the server reads a request's whole body, within 30 seconds and within the route's size limit, before checking its session (at most 256 bodies at once, 16 from one address, so this cannot be used to make it hold much memory), so a request started while a session was valid (or in sudo mode) and finished after it was signed out (or sudo mode ended) is judged by the later state. Evidence: `a_request_is_judged_by_the_session_as_it_is_when_the_request_is_complete`. Residual: a sign-out that lands during the server's own handling of a request (milliseconds, not under the client's control) does not stop that request.
- **Control (people):** an administrator in sudo mode can change a user's name, role and organizations, disable or enable the account, and replace a lost password with a temporary one the server makes up and shows once. Disabling signs the person out everywhere, revokes their API tokens and unspent enrollment tokens and ends the support sessions they started; lowering a role or removing an organization applies to their next request, ends those support sessions and revokes the enrollment tokens issued under the lost authority. These changes hold the person's row: a password sign-in re-checks the account and the password under that lock before it creates a session, and issuing an API token, enrollment token or collector key, creating a user and starting a support session re-check the issuer and the issuing session under it, so none can complete across the change. Nobody can change their own role or disable themselves, and each change locks the administrator's own row with the user's and requires, under that lock, an enabled administrator on the same live session in sudo mode; so two administrators acting on each other at once cannot leave the console with none, and a request already under way when its caller is disabled or signed out does nothing. A person changes their own password with the current one (five attempts per five minutes), which signs out their other browsers. Evidence: `tests/users.rs`.
- **Residual (people):** a temporary password is known to the administrator who issued it until the person replaces it; the account page asks them to, but sign-in does not force it. A disabled person's already-queued jobs still run. Network collectors they registered keep reporting. The jobs list pages by offset, so a job created while someone pages can appear twice or be passed over; the audit log pages by event id and does not have this. The CSV formula guard was not tried in a spreadsheet program. An administrator's second-factor reset and sign-out-everywhere of another user do not re-check their caller under lock; they only take access away. An administrator's passkey confirms these changes, so an administrator account with no passkey cannot make them.
- **Residual:** TOTP is phishable in real time (a proxy that relays the code within 30 seconds); passkeys close this for sudo-mode changes and for anyone who signs in with one, but **password + TOTP is still accepted for sign-in**, so a relayed sign-in reaches everything but sudo-mode changes. Requiring passkeys for sign-in (per user or server-wide) is not built. TOTP secrets are stored unencrypted in PostgreSQL, so a database reader can mint codes (they can also read everything else; an application-held key would narrow this). `FLYW8T_REQUIRE_MFA=false` lets users opt out. OIDC is optional; the configured provider owns its MFA policy. Directory accounts cannot use local-password/passkey sign-in, and registered passkeys only confirm sudo. Directory identities never attach to local email addresses.

### T7: Fleet-wide abuse
- **Control:** there is no fleet-wide or multi-device operation; one job targets one device. Actions are read-only.
- **Residual:** when fleet operations arrive they need per-operation scope limits, rate limits, a confirmation that states the count, and C2 approval for anything state-changing.

### T8: Malicious job payloads
- Covered by T1. Catalog payloads are typed. The agent verifies the trusted revision and required approvals before running a script job.

### T9: Compromised software updates
- **Control:** agents are installed by an administrator. Automatic service replacement is limited to a locally staged bundle verified against the pinned release key and expected Authenticode publisher.
- **Update preflight:** the offline signer can produce a manifest signed by a separate Ed25519 release key. A Windows administrator can pin its public key in the protected default agent state directory. The Windows x64 agent's local `update-check` validates against that pin by default and checks the expected Authenticode publisher and timestamp. An explicitly supplied key applies to one diagnostic invocation. The signed-artifact runtime test is part of the Windows signing rehearsal.
- **Fleet preflight:** the enrolled agent can check current fleet preferences for a verified local candidate with its pinned key. The server authenticates the device's nonce-bound request and records the outcome.
- **Staged replacement:** the administrator can replace the registered service image with `update-apply`. It validates both staged publishers and signed digests, requires a fresh fleet allow decision, and confirms the new service process's authenticated reconnect. The exact signed installed build remains staged for fallback before the service stops.
- **Queued replacement:** an elevated administrator can stage both signed images under protected ACLs. A service with an independently pinned key and exact installed baseline can also stage the enrolled server's approved release after both signed images pass native publisher checks. The authenticated service launches the verified local controller, which honours current fleet policy and requires SCM to accept its stop before replacing the image. After authenticated fallback, the endpoint suppresses automatic reinstallation of the exact rejected release.
- **Residual:** native acceptance of managed delivery and reconnect, replacement, and fallback with two production-signed builds remains open.

### T10: Compromised server or database
- **Current controls:** a compromised server can request catalog actions and read inventory. The endpoint holds its private key, and Argon2id protects passwords at rest. [ADR-0015](decisions/ADR-0015-script-trust-and-running.md) defines agent-verified script approvals and fresh authorization for C2 and C3 runs. Section 9 describes which signed jobs a compromised server can still request.
- **Background terminal:** local policy and the authorized Windows account constrain where an interactive terminal may run and with what privileges. A compromised console can affect every installed device that permits its maintenance account. Signed-in-user requests still require local approval, and local policy can disable terminal access for each enrollment.

### T11: Secrets in logs, URLs and responses (STD-006b)
- **Control:** tokens are shown once and stored hashed; API token responses are never re-displayed; reveal pages send `Cache-Control: no-store`; audit records hold credential *prefixes*; agent logs never include tokens or keys; the enrollment token is passed by flag or environment, never in a URL.
- **Residual:** the enrollment token appears on the agent's command line (`--token`), which a local administrator can see in the process list during enrollment. `FLYW8T_ENROLL_TOKEN` is supported as an alternative.
- **Windows installer:** the downloaded executable contains the token for its configured organization and site. The console sends it once with `Cache-Control: no-store`, and the server retains only the token hash. Anyone with a copy can use its remaining enrollments until it expires or is revoked. The personalized download is unsigned. The installed service contains only the original release executable bytes.

### T12: Tampering with the record
- **Control:** `job_events` and `audit_events` reject UPDATE, DELETE and TRUNCATE with database triggers.
- **Evidence:** `vertical_slice` asserts UPDATE and DELETE fail.
- **Residual:** a database superuser can drop the trigger. The triggers protect against application bugs and application-level compromise, not against DBA-level compromise. Off-host log shipping is a deployment concern ([deployment.md](deployment.md)).

### T13: Browser-side attacks on the console
- **Device search and favorites** use the authenticated device scope on every server lookup. Browser storage holds organization and device IDs under an account key. These IDs can persist after sign-out. The console resolves names from the server before rendering favorites and drops links that no longer match the accessible organization. A stored ID grants no access.
- **Control:** The console defaults to `default-src 'none'` and restricts styles, images and form submissions to its origin. Ordinary console pages allow same-origin fonts and requests and pin the external navigation script by SHA-256 in both CSP and its integrity attribute. Interactive tools retain their route-specific policies. The one-time enrollment confirmation permits only its static clipboard helper by SHA-256. A user can copy the token from its read-only field. Responses set `X-Frame-Options: DENY`, `nosniff` and `Referrer-Policy: same-origin` so browsers can identify the origin on form posts. Flash messages use fixed codes.
- **Login CSRF:** state-changing requests whose `Origin` names another site are refused before routing, and sign-in also needs a double-submit token: the sign-in page sets a `SameSite=Strict`, HttpOnly cookie (`__Host-` over HTTPS) and puts the same random value in the form, and a sign-in is accepted only when they match. Evidence: `cross_origin_posts_are_refused`, `a_sign_in_must_carry_the_token_its_page_set`.
- **Residual:** over plain HTTP (loopback only) the token cookie has no `__Host-` prefix, so a page on another port of the same host could set it.

### T14: Denial of service
- **Control:** bounded queues and message sizes; per-IP handshake, enrollment and login limits; an absolute 30 s handshake deadline that ping frames cannot extend; at most 100 messages per second per authenticated agent connection; at most 50 events per job for reports that change nothing; device-supplied text truncated when stored; a 256 KiB body limit on HTTP.
- **Residual:** the limiter is in memory and per instance; there is no global connection cap; a botnet can still exhaust connections. Put a reverse proxy with connection limits in front of any internet-exposed deployment.

## Agent endpoint threats

| Threat | Control | Residual |
|---|---|---|
| Local user reads the device key | `enroll` creates the state folders owned by Administrators and open only to SYSTEM + Administrators in the same call that creates them, before writing the key; an existing folder must already be exactly that (no junctions, links or other accounts' permissions) or `enroll` and `install` refuse | A local administrator can read it (by design). A custom `--state-dir` (foreground use only; the service refuses it) is not protected. |
| Local user replaces the program the service runs, or plants a DLL beside the installer | The service runs a copy under Program Files (from the known-folder API), in a folder created owned by Administrators and writable only by SYSTEM + Administrators; the copy is read from a handle opened when the installer started; the agent links its VC runtime in and loads other DLLs from System32 only | Nothing yet proves the copied file is the image Windows started (an attacker who can swap the installer's folder between start and open could get their file installed). Closed when release binaries are signed and `install` verifies its own signature (open item 3). Checked on Windows 11 (dev-process row 36). |
| Journal corrupted to force a re-run | Atomic writes; unreadable, mismatched, duplicate and legacy-quarantined records prevent startup and are preserved. Failed writes do not publish candidate state in memory. | A local administrator can erase history by deleting or rolling back the journal; do not do that to restore availability. If complete history cannot be recovered, retire the old device and enroll a new identity ([recovery](deployment.md#damaged-agent-journal)). Actual power-loss durability is still an open gate. |
| Timeout bypass by a hung child process | Child killed on timeout and cancel (kill-on-drop) | Grandchildren are not tracked; a Windows Job Object per child is on the roadmap. Current actions spawn no children. |

## Open items before production

The operator-approved [release gates](roadmap.md) are the current production contract. In particular, G02-TRUST requires a unified model before privileged features ship: for diagnostics, signed scripts, remote viewing/input, policy changes, enrollment and updates, record what a compromised server, stolen technician session and stolen signing key can do. Remote input can initiate commands outside the signed-script path; an update can replace every endpoint control. Neither inherits the script-signing guarantee. Require endpoint-enforced authorization/policy, revocation and replay tests appropriate to each capability, and independently review each trust boundary. This is an open gate, not a claim that those controls already exist.

1. OIDC sign-in and SCIM provisioning are built in 0.1.4; live Authentik/provider-MFA and hardware-passkey deployment evidence remain open. See [directory integration](directory-sso.md) and ADR-0017.
2. Cross-family adversarial review: **done for the core** (Codex gpt-6.1-sol, 2026-10-29: ten findings, nine fixed, the tenth (Windows rename durability) fixed on Unix only; see [dev-process.md](dev-process.md)). **Done for attended support** (Codex gpt-5.6-sol, 2026-10-29: 13 findings, 12 fixed, 1 partly fixed); two-step verification reviewed (row 13) and both re-reviewed (row 15, 10 of 11 fixed); **the row 15 fixes are not yet reviewed.**
3. Windows release signing is implemented and verified (dev-process row 47). Install-time publisher verification and signed update manifests remain required before any agent auto-update.
4. Pin the server identity at enrollment.
5. Postgres row-level security as defense in depth for T2.
6. ~~A session list and forced logout~~ (built 2026-11-06).
7. External penetration test.
8. ~~`enroll` should create and lock the state folder before it writes the device key~~ (done 2026-11-07, dev-process row 36).

## Enrolled Windows desktop relay

A pinned agent verifies a [dedicated signature](agent-protocol.md#signed-desktop-opens) before opening the local participant. The device key authenticates the agent separately. A mismatched signing key, relabeled operator, substituted target, changed policy, wider capability or altered deadline fails admission. An enrollment-scoped local opt-in and a visible notice with Stop are still required for unattended access. A new desktop invalidates the old authority. A reconnect to a replacement logon needs a fresh selection.

The server authenticates the technician, signs grants, hosts the viewer and terminates both TLS connections. A compromised console can exercise its authority on opted-in devices and observe media and input. The ticket digest binds the relay request and does not prove an independent media peer. The grant signature does not sign policy distribution or individual input messages. A stolen key alone lacks an authenticated device route and cannot supply local consent. A local administrator controls trust files. Missing pins on both sides retain the legacy signed-in trust boundary. Key provisioning, removal, rotation, secure storage, independent review and physical trials remain release gates.

The experimental Windows x64 `sign-in-console` build adds a privileged participant to the trust boundary. It is disabled in the default build. Only a signed, opted-in administrator session under Notify with Stop can request this surface. Ask first requires a signed-in participant. Keep the relay and viewer within the trusted administrative environment. An operator typing a Windows password through the viewer exposes that input to the relay. MFA and the signed grant do not provide end-to-end confidentiality. The agent cannot distinguish every prompt using the same Windows desktop. A locked user, session transition or ambiguous observation must end access. Do not reuse a sign-in grant for a user desktop. The test fixture uses no Windows credentials.

Never infer a supported sign-in target from Winlogon, a lock flag, console presence or an empty user name alone. Secure prompts can share a desktop with logon. Separate authority, trusted notice and local Stop, application of Windows security policy, input cleanup and proof of the intended handoff are required before enabling such a provider. No passwords, frame contents or keystrokes belong in the evidence ledger.

## Attended support

Attended (consent-based, browser screen view) sessions have their own threat analysis in [attended-support.md](attended-support.md#threats-specific-to-attended-support): consent before any signaling, single-use invitations, signaling-tampering detection through a committed security code (not a defense against a compromised flyw8t server), and no capability beyond viewing what the participant chooses.

## Optional directory identity (0.1.4)

The issuer is an operator trust decision: it can impersonate its directory users and assert
JIT group membership. SCIM credentials can modify mapped group membership and must be
protected as administrative secrets. Neither plane links local identities by email.
A stolen full directory session with provider authentication and session creation both
within five minutes can enroll an attacker's own user-verifying key if that account has
no established keys, and then enter sudo. A compromised trusted IdP can manufacture that
fresh proof for keyless mapped accounts. Existing keys still gate further key changes and
sudo for accounts that have keys. Purpose-bound provider reauthentication is future
hardening; the bounded bootstrap policy is an explicit beta trust decision. Directory mapping/active changes share ordered user locks,
last-admin preservation and credential/support revocation. SCIM-managed memberships override
later OIDC claims. An IdP-side disable is observed on synchronization, not by polling; local
break-glass sign-in remains independent of direct provider authentication/provisioning. OIDC callback code/state
are a bounded exception to the no-secrets-in-URLs rule and must be excluded from proxy/CDN
query logging. The completion document sends no-referrer/no-store. Provider HTTP requests
are origin-restricted, bounded and follow no redirects; RS256/ES256 validation uses the
pinned maintained openidconnect library. Tests do not replace a live-provider deployment
or hardware-passkey trial.

If an unfamiliar passkey was enrolled, it persists until it is removed or an administrator
resets the account factors; investigate the provider and end affected sessions. Directory
passkeys cannot independently sign in, but can confirm sudo after a full provider sign-in.

Authentik 2026.5.3 interprets a create 409 as permission to find and adopt a resource by
mutable email/displayName. Both SCIM POST routes therefore emit no 409 responses. An exact
immutable identity replay with a matching profile returns 200 and that exact existing ID
without changing authority; all other create conflicts are explicit refusals with a status other than 409.
Users require the same normalized userName, display name and directory active state.
Groups require the requested case-insensitive displayName filter to resolve uniquely to
that same externalId; omitted members preserve existing membership, while explicit members
must match. Resolve profile drift by verified immutable externalId and PUT/PATCH before
retrying creation. Direct-ID responses close a rename/reuse race between POST and lookup.
Manual Authentik discovery/recovery is prohibited unless every externalId binding is
verified; the installed client's manual discovery does not itself guarantee that match.

A mapped SSO administrator who obtains sudo has ordinary application-administrator powers,
including password/MFA recovery and account administration against local users. A compromised
provider can reach those powers through the accepted keyless-admin bootstrap path. Local
identity-plane independence does not protect local accounts from an application administrator.

After directory identities or sudo keys exist, require server 0.1.4 or newer: server 0.1.3
lacks the directory password/passkey exclusions. Do not perform an image-only server downgrade.
Complete removal of older server processes before provisioning directory users. A reviewed
rollback must preserve histories while removing/revoking directory authority, or coordinate a
database backup restore with agent journals, job reconciliation and IdP/ingress changes; a
casual pre-SSO database restore can discard fleet/job evidence. Agent 0.1.3 can remain a
diagnostics client; this restriction applies to servers, not routine agent upgrades.
