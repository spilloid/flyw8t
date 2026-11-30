# Agent protocol (version 1)

The running agent maintains an outbound WebSocket connection to `wss://<server>/api/agent/ws` (plain `ws://` only to loopback). Every message is one JSON text frame tagged by `"type"`. The types live in `crates/flyw8t-protocol`; unknown message types and unknown actions fail to deserialize and end the connection.

## Windows physical console

A technician with support permission can open a connected Windows device in the console and select **Check physical console**. The server checks the device's organization, credential and the technician's active browser session, records the request in Audit, and sends it over that device's existing authenticated WebSocket.

Windows agents advertise the optional `physical_console_check` boolean in `authenticate`. An omitted field means the agent cannot handle the request. Older servers ignore the field. The server sends `check_physical_console` only after this connection has advertised it. The agent answers `physical_console_status` with the same server-generated `request_id` and one of `active_console`, `no_interactive_user`, `no_console` or `unavailable`. A result or delivery failure is audited under that request ID. The server discards late replies or replies from another connection. Requests expire after five seconds and never follow a device across a reconnect.

Device Activity shows the reported status from the current authenticated connection. An interrupted or unanswered check leaves the physical console status unconfirmed. A signed-in physical console can be locked. This observation contains no account name or Windows session ID. Starting a stream and authorizing input require the remote desktop session policy and separate grants.

Live checks use the server instance holding the agent connection. An installation with multiple console replicas needs routing to that instance. If the HTTP request or server stops before recording an outcome, Audit retains the initial request as incomplete.

Windows reports the session attached to the physical console and identifies its local versus RDP protocol separately. [Physical console session ID](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-wtsgetactiveconsolesessionid) and [Windows session information classes](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/ne-wtsapi32-wts_info_class).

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
