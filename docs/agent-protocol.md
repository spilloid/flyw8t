# Agent protocol (version 1)

The running agent maintains an outbound WebSocket connection to `wss://<server>/api/agent/ws` (plain `ws://` only to loopback). Every message is one JSON text frame tagged by `"type"`. The types live in `crates/flyw8t-protocol`; unknown message types and unknown actions fail to deserialize and end the connection.

## Windows physical console

A technician with support permission can open a connected Windows device in the console and select **Check physical console**. The server checks the device's organization, credential and the technician's active browser session, records the request in Audit, and sends it over that device's existing authenticated WebSocket.

Windows agents advertise the optional `physical_console_check` boolean in `authenticate`. An omitted field means the agent cannot handle the request. Older servers ignore the field. The server sends `check_physical_console` only after this connection has advertised it. The agent answers `physical_console_status` with the same server-generated `request_id` and one of `active_console`, `no_interactive_user`, `no_console` or `unavailable`. A result or delivery failure is audited under that request ID. The server discards late replies or replies from another connection. Requests expire after five seconds and never follow a device across a reconnect.

Device Activity shows the reported status from the current authenticated connection. An interrupted or unanswered check leaves the physical console status unconfirmed. A signed-in physical console can be locked. This observation contains no account name or Windows session ID. Starting a stream and authorizing input require the remote desktop session policy and separate grants.

Live checks use the server instance holding the agent connection. An installation with multiple console replicas needs routing to that instance. If the HTTP request or server stops before recording an outcome, Audit retains the initial request as incomplete.

Windows reports the session attached to the physical console and identifies its local versus RDP protocol separately. [Physical console session ID](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-wtsgetactiveconsolesessionid) and [Windows session information classes](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/ne-wtsapi32-wts_info_class).

### Installed Windows desktop status

With `desktop.console_state.v1` on the enrolled connection, the server requests `report_console` in `desktop_policy`. The service then includes `console` in `desktop_status` and reports changes as `signed_out`, `locked`, `unlocked` or `unavailable`. An older server does not request the field, so the agent omits it. Legacy agents continue to send opaque targets alone. No account name, Windows ID or desktop content is included. A missing participant token alone cannot distinguish sign-out from a failed query. Windows [session flags](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/ns-wtsapi32-wtsinfoex_level1_w) and console attachment must agree across observations.

Only an unlocked console can supply targets under `desktop.signed_in.v1`. The registry clears contradictory status. The browser echoes the expected consent mode, and the server recomputes it from role, policy and enrollment opt-in at admission, passkey return, socket open and renewal. A mismatch ends the request. The installed agent changes target IDs on a new opt-in generation and independently checks the current desktop and consent before permitting media or input.

### Signed desktop opens

The optional signer applies to the existing enrolled desktop relay. On the server, `FLYW8T_DESKTOP_GRANT_KEY` names a dedicated Ed25519 PKCS#8 v2 DER file including the public key. Load it from service-only storage. Unix group and other access cause startup failure. Never reuse a TLS, script, device or update key. The signer runs inside the trusted server.

Provision the public key independently in `desktop-grant-v1.json` beside the Windows service’s protected `agent.json`. It must pass the same private-file checks. Use a JSON object with exactly `organization_id`, `device_id` (the enrolled UUIDs) and `public_key` (standard padded base64 of 32 raw public bytes). Keep the private key on the server. This record pins an authority. It grants no opt-in or consent. Changing it requires a new authenticated agent connection. Local file deletion removes the pin on the next connection. Coordinate any key rotation with the server, since enabling signing requires matching pins across the server's desktop clients.

The agent advertises `desktop.grant.v1` and the same name followed by a dot and the unpadded base64url SHA-256 of the raw public key. An unavailable pin advertises only the requirement. Admission, the page and renewals require a matching signer. Only the existing signed-in mode with neither side configured retains the legacy TLS-only contract. A pinned agent also checks the signature independently before starting the participant, including against an older server. The service polls for local changes every 500 ms and revokes on observed loss or replacement.

The optional `desktop_open.signature` is standard padded base64 of an Ed25519 signature over [grant_message](../crates/flyw8t-protocol/src/desktop.rs). The message is a domain-separated JSON tuple with the complete typed grant and the displayed technician label. The binding includes the browser session and a digest of the spent ticket. The opaque target is newly generated per connection and Windows logon generation. On successful admission the browser receives this target alongside the one-use ticket. **Reconnect** and renewal must resubmit it. A replacement target needs a fresh viewer selection. No grant carries across a change of desktop.

### Ending a live desktop

The original ticket is spent once. A failed initial admission leaves no target for Reconnect. The browser must issue a fresh explicit request. Once streaming, the relay stops renewing if ten seconds elapse without another completed frame write. A delayed write cannot restore a lapsed lease. The browser independently bounds the time since a decoded picture. Neither check proves a person saw the display. The endpoint can remain connected for management after the viewer ends.

The agent rejects clock rollback within a live attempt and keeps a time floor when discarding expired replay records on a connection. The signed deadline travels to the Windows participant. The participant and media thread bound work by both UTC and elapsed time. Discard expired queued input and still attempt held-input cleanup. The complete technician label and capability must fit the local notice. Missing release evidence stays unknown.

For a single-device rollout set `FLYW8T_DESKTOP_GRANT_DEVICE` to the enrolled device UUID and supply `FLYW8T_DESKTOP_GRANT_KEYPAIR` through a service secret. This value is padded standard base64 of the 32-byte Ed25519 seed followed by the 32-byte public key. Keep the secret out of shell arguments, logs and source control. The server checks that the two halves match. If the secret is absent or malformed, the selected device cannot start desktop sessions. Management and unrelated devices retain their existing behavior. Combining this mode with a global key file is an error.

Before restarting the service, provision the protected record below using the independently confirmed organization and device IDs. Use a new file and refuse to overwrite any existing pin. Verify the public fingerprint using `desktop-policy status` and reconnect the service. This does not change the local opt-in. During rotation, disable desktop access first and reconcile both keys before reconnecting. Loss of the signer must never be remedied by deleting a pin.

The optional signer applies to the existing enrolled desktop relay. On the server, `FLYW8T_DESKTOP_GRANT_KEY` names a dedicated Ed25519 PKCS#8 v2 DER file including the public key. Load it from service-only storage. Unix group and other access cause startup failure. Never reuse a TLS, script, device or update key. The signer runs inside the trusted server.

Provision the public key independently in `desktop-grant-v1.json` beside the Windows service’s protected `agent.json`. It must pass the same private-file checks. Use a JSON object with exactly `organization_id`, `device_id` (the enrolled UUIDs) and `public_key` (standard padded base64 of 32 raw public bytes). Keep the private key on the server. This record pins an authority. It grants no opt-in or consent. Changing it requires a new authenticated agent connection. Local file deletion removes the pin on the next connection. Coordinate any key rotation with the server, since enabling signing requires matching pins across the server's desktop clients.

The agent advertises `desktop.grant.v1` and the same name followed by a dot and the unpadded base64url SHA-256 of the raw public key. An unavailable pin advertises only the requirement. Admission, the page and renewals require a matching signer. Only the existing signed-in mode with neither side configured retains the legacy TLS-only contract. A pinned agent also checks the signature independently before starting the participant, including against an older server. The service polls for local changes every 500 ms and revokes on observed loss or replacement.

The optional `desktop_open.signature` is standard padded base64 of an Ed25519 signature over [grant_message](../crates/flyw8t-protocol/src/desktop.rs). The message is a domain-separated JSON tuple with the complete typed grant and the displayed technician label. The binding includes the browser session and a digest of the spent ticket. The opaque target is newly generated per connection and Windows logon generation. On successful admission the browser receives this target alongside the one-use ticket. **Reconnect** and renewal must resubmit it. A replacement target needs a fresh viewer selection. No grant carries across a change of desktop.

### Native desktop receipts

A provider calls `desktop_receipts::reserve_live` after approving a session and before sending its grant. The agent must have advertised `desktop.receipts.v1` on that connection. A capability announcement alone gives the device no way to create an attempt. The provider keeps the returned receiver until the final outcome. The live registry allows one observer per device and up to 32 per server.

The agent sends `desktop_receipt` with the original `binding` and a typed `report` on the same outbound WebSocket. See the [wire types](../crates/flyw8t-protocol/src/desktop.rs). The gateway checks the device and connection, then compares the attempt, technician session, desktop, incarnation, capability and peer fingerprint against the reservation. It discards mismatches and unsolicited reports. The agent supplies no tenancy or browser credentials.

- Send `"first_frame_sent"` only after sending a frame to the approved peer. The server rechecks the original browser session, enrollment and start deadline under database locks.
- After stopping media and releasing input, send an end reason such as `{"ended":"desktop_changed"}`. A new desktop requires a fresh attempt. Duplicate starts and premature ends have no effect.
- The server records loss of observation if the connection closes or is replaced, the provider drops its receiver, or no start arrives before the deadline. A confirmed start remains in Device Activity. Receipt loss cannot prove that the endpoint stopped. Never replay receipts on a new connection.

The observer runs in memory. A server crash or unavailable database can leave an incomplete attempt. The provider must enforce its own authorization and stop policy. The installed Windows service does not advertise this capability. A local provider can use `Agent::run_session_with_receipts` to get a reporter for one connection. Report a first frame only after verifying the peer, enforcing local policy and successfully writing the sample. The reporter checks the observed peer again. Its returned handle retains the same binding and consumes it when the provider confirms cleanup. A closed or full queue is a delivery error.

The opt-in browser test uses a real enrolled agent connection and a separate, consented helper session. The test supplies the approved attempt, compares the browser certificate with the sender's live DTLS peer and connects the helper's first sample to the reporter. It checks two browser frame callbacks and the built-in reference color, revokes the synthetic window, waits for the sender to shut down and verifies the session reference twice in Device Activity. The test uses synthetic H.264 and a synthetic desktop identity. Physical capture and unattended authorization require separate trials.

## Limits

| Limit | Value | Enforced by |
|---|---|---|
| Message / frame size | 1 MiB | both sides' WebSocket configuration |
| Captured output per stream | 256 KiB (rest counted, discarded) | agent |
| Concurrent jobs per agent | 2 (further offers declined `busy`, not buffered) | agent |
| Agent outbound buffer | 256 reports (overflow dropped; the journal re-sends) | agent |
| Server outbound buffer per connection | 64 messages (overflow: the offer is not sent and stays queued) | server |
| Handshake deadline | 30 s, absolute (non-text frames do not extend it) | both |
| Idle connection | 3 × heartbeat with no message → closed | both |
| Handshakes per source IP | 60 / min; enrollments 10 / min | server |
| Inbound messages per authenticated connection | 100 / s (then `Refused{RateLimited}` and close) | server |
| Long-lived agent processes per state directory | 1 (exclusive OS lock; a starting agent waits up to 15 s for a previous one to exit) | agent |

## Handshake

```text
agent                                   server
  │ ── TLS + WebSocket upgrade ─────────► │
  │ ◄──────── Challenge{protocol_version, nonce} (32 random bytes, base64)
  │
  ├─ enrolled device:
  │ ── Authenticate{protocol_version, device_id, signature, agent_version} ─►
  │ ◄──────── Welcome{device_id, heartbeat_secs}   or   Refused{code, message}
  │
  └─ new device:
    ── Enroll{protocol_version, token, public_key, signature, facts} ─►
    ◄──────── Enrolled{device_id, organization}    or   Refused{EnrollmentFailed}
    (connection closes; the agent reconnects and authenticates)
```

**Authentication signature.** Ed25519 over `"flyw8t/agent-auth/v1\0" ‖ nonce ‖ device_id (16 bytes)`. The nonce is fresh per connection, so a captured signature is useless on any other connection (`replayed_authentication_is_refused`). The server tries every credential on record for that device. A match on an active credential succeeds. A match on a revoked one returns `Refused{Revoked}`, which stops the agent permanently. No match returns `Refused{AuthFailed}`. "Revoked" is never disclosed to someone who cannot sign with that key.

`Welcome` can carry `enrollment_scope` when the device's original enrollment token is still recorded in the same organization. This gives upgraded agents with older configurations the original organization and site without changing their device ID or key. The token's historical scope is available even after it expires, runs out of uses, or is revoked. Current site assignments can change independently. Agents keep any scope already recorded locally.

**Enrollment signature.** Ed25519 by the *new* key over `"flyw8t/agent-enroll/v1\0" ‖ nonce ‖ public_key ‖ SHA-256(token)`. It proves possession of the private key being registered and binds it to one token without signing the secret itself. The server:

1. hashes the token and locks its row;
2. requires: exists, not revoked, not expired, `uses < max_uses`;
3. requires the public key is not already registered;
4. increments `uses`, creates the device **in the token's organization and site** (the device's `facts` are display hints only), stores the public key, and audits it, all in one transaction.

Every failure returns the same message, so there is no oracle for which tokens exist. The reason is in the audit log.

**Agent update preflight.** An enrolled device can send `AgentUpdatePolicyRequest{protocol_version, device_id, signature, candidate}` as a handshake message. The signature uses the device key over `"flyw8t/agent-update-policy/v1\0" ‖ nonce ‖ device_id (16 bytes) ‖ candidate signing bytes`. The server rechecks the credential and reads effective organization and device preferences in a single database statement. It commits an audit event before replying with `AgentUpdatePolicyResult{policy}` and closing. Possible policy values are `enabled`, `organization_paused` and `device_opted_out`. The candidate is a device-reported release version, size and digest. The standard long-lived connection can stay open. Older servers reject the new request, and existing agent handshakes continue using the same messages as before.

## Messages after `Welcome`

### Server → agent

| Message | Meaning | Agent must |
|---|---|---|
| `JobOffer{job_id, action, timeout_secs}` | Run this, at most once. May arrive more than once. | Look up `job_id` in the journal **first**. If known, re-send its stored report and do nothing else. Else validate, check capacity, **journal, then** reply `Accepted`. |
| `JobCancel{job_id}` | Stop it if not finished. May name a job the agent has never seen. | Running: stop it (it reports itself). Known and finished: re-send its report. Unknown: write a cancel tombstone and report `Cancelled{started:false}`, so a later offer is never run. |
| `ReportAck{job_id}` | The final report is durably stored. | Mark the journal entry acknowledged; stop re-sending it. |
| `Refused{code}` | Connection is being closed. | `Revoked`: stop permanently. Anything else: reconnect with backoff. |

### Agent → server

| Message | When |
|---|---|
| `Heartbeat{agent_version, uptime_secs, running_jobs}` | Every `heartbeat_secs` (default 30). |
| `Inventory{…}` | On connect and every 6 h. Stored as a timestamped snapshot; display fields only. |
| `Job{job_id, phase}` | `Accepted` · `NotAccepted{busy\|unsupported_action\|invalid_params\|storage_error}` · `Started{at}` · `Finished{outcome, started_at, finished_at, stdout, stderr, structured}` |

A `NotAccepted` answers one offer only. `busy` and `storage_error` are retryable: the server leaves the job `dispatched` and offers it again later (it never re-queues, since another offer may be in flight). `unsupported_action` and `invalid_params` fail the job. No decline ever resolves `outcome_unknown`.

`Finished.outcome` is one of `Exited{code}`, `Collected`, `Failed{error}`, `TimedOut`, `Cancelled{started}`, `NotStarted{reason}`, `Interrupted{reason}`. The server maps it to an execution state with `domain::job::state_for_outcome`.

### Delivery guarantees

- **Agent → server reports:** at-least-once. On every (re)connect the agent sends the latest state of every journal entry the server has not acknowledged. On every heartbeat it re-sends unacknowledged *final* reports. The server stores reports idempotently and acknowledges every final report, including duplicates and ones that change nothing.
- **Server → agent offers:** at-least-once while the job is `dispatched`. Re-offered on a new connection, or after `redelivery_after` (60 s) on the same one. Execution is still **at most once**, because of the journal.
- **Server → agent cancels:** re-sent on a new connection, or after `redelivery_after`, until the job is final.

## The journal (at-most-once)

One file per job in `<state_dir>/journal/`, replaced atomically (write temp file, fsync, rename):

1. `Accepted` is written **before** the agent acknowledges or starts.
2. `Started` is written **before** execution begins. If that write fails, the job is not run (`NotStarted`).
3. On restart: `Accepted` without `Started` becomes `NotStarted` (provably not run); `Started` without `Finished` becomes `Interrupted` (unknown). Neither is re-run.
4. Only acknowledged entries are pruned (30 days, at most 5,000 kept).
5. An unreadable entry is renamed `.corrupt` and logged. This is the one way the journal can forget a job id. Atomic replacement makes it unexpected, and it is listed in the threat model.

## Versioning

`protocol_version` is a major version. A server refuses an agent that speaks a different one (`Refused{ProtocolVersion}`), and an agent treats a mismatched server as a retryable error (it cannot update itself yet). Additive changes that old peers can ignore do not need a bump only if both sides would deserialize them. Today neither side ignores unknown variants, so in practice **every message change is a version bump** until a compatibility policy is written (roadmap).

## Private VM preview experiment

The `desktop-pilot` feature and the Windows test runner add a separate experiment for [#57](desktop-acceptance.md). The ordinary service cannot arm the sender. The server starts without a pilot signing key, exposes no arming API over HTTP and must receive a one-use key, device ID and desktop incarnation from the integration test. The test agent independently requires local arming, a protected disposable enrollment and the pinned worker.

The browser posts a fresh P-256 public key to the enrolled device page's preview endpoint. The server requires an admin browser session, CSRF protection, support permissions and recent passkey elevation or verified OIDC MFA. The signed grant names the device, attempt, user, browser session, desktop, incarnation, capability, peer digest and expiry. The VM checks all of these against its local scope or the dedicated signer's assertion. A separate local Escape approval and matching control grant permit one action, only after the first frame. No arbitrary input event or password is part of the protocol.

The first authenticated socket request carries the grant. Subsequent pulls carry the same binding and the next sequence. Each worker encrypts a 640×400 grayscale presentation plus sequence byte for the browser using a new sender key. The trusted server forwards the ciphertext over a streaming HTTP response and checks both the caller and the enrolled connection around every pull. An action response of 202 means queued. A later authenticated endpoint message confirms dispatch separately. A browser test checks the visual outcome independently.

The preview ends after eight presentations or a deadline. A dropped response or failed authorization ends further pulls. The server requests cancellation on the original socket and allows four seconds for the endpoint to report cleanup. A frame already being acquired can finish and be discarded. Missing evidence must remain unknown. This lab workflow uses a trusted relay and an operator-selected VM. It has no production consent, interactive Stop or session transfer path.

## Private VM desktop alpha

The [VM alpha](../scripts/desktop-alpha/README.md) adds no agent wire messages. The broker pins one device ID and its current enrolled socket. The browser opens a same-origin WebSocket under the device page using an administrator session, CSRF token and explicit control flag. The broker checks support permissions, MFA, organization, current credentials and agent connection on open, rechecks access every second, and limits a session to five minutes. View-only input is discarded. The trusted lab adapter exchanges H.264 and input with the virtual console. This places the server and hypervisor inside the trust boundary.

Each attach requires a new lease. A successful start and confirmed end share an attempt ID. If cleanup cannot be confirmed, the lease stays unavailable and the audit records an unknown outcome. Revocation is polled and may take effect after an in-flight message. The VM virtual console spans Windows desktop transitions. The separate Windows agent preview still requires its own signed grant and does not implement this input protocol.
