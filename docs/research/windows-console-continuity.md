# Windows console continuity for [#57](https://github.com/spilloid/flyw8t/issues/57)

Reviewed 2026-12-26 against the feature line through `badb837` (including `83cc36e`), and the [Flywat port](https://github.com/spilloid/flyw8t/commit/e75e116c7c1ee3618f654e035d9d70ef523d7db6) on `0dd5485`. This is an engineering proposal. [Physical acceptance](../desktop-acceptance.md#release-gates) remains open.

## What the reference establishes

RustDesk [source revision 8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c](https://github.com/rustdesk/rustdesk/tree/8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c) is pinned throughout. The [setup guide](https://rustdesk.com/blog/rustdesk-unattended-access-setup/) describes service startup and permanent-password approval for unattended Windows access. That is a vendor claim. The following is static source review, with no RustDesk runtime trial. Its [AGPLv3 license][license] differs from Flyw8t's [MIT distribution](../../LICENSE). We used architectural observations only. Any proposed reuse needs a licensing and distribution review first.

| Concern | RustDesk at the pin | Flyw8t and decision |
| --- | --- | --- |
| Endpoint service | [Windows service][service] monitors sessions and an endpoint server process, checks IPC peers and can relaunch after exit. | Keep the enrolled [service and outbound connection][connection] running during logoff. Its current [desktop coordinator][agent] starts a participant on demand. Participant failure must leave inventory, jobs and heartbeats available. |
| Ownership | A [connection][conn] can subscribe to several [server services][subs]. The Windows supervisor and video service have their own lives. | The server [relay][relay] owns one short attempt per socket and the endpoint owns native resources. Keep those bounded. Introduce a longer-lived viewer context only for correlation, cancellation and explicit target choice. It conveys no authority. |
| Presence | [Rendezvous registration][rv] is separate from active session selection and monitor subscriptions. | The [registry][registry] distinguishes current connection, optional console report and eligible targets. Absence, unknown, signed out, locked and unlocked without a working participant need separate outcomes. Keep the device online through loss of the display. |
| Media and recovery | [Monitor service][video] exits its inner loop on refresh, codec or desktop changes. A [subscriber-driven loop][loop] bounds backoff. [Client transport selection][client] can race routes. | The [user participant][media] captures the primary display with GDI, sends H.264 over the authenticated gateway, and [WebCodecs][viewer] draws it. The server terminates TLS and handles pixels and input. Media is distinct from attended WebRTC. A relayed frame proves neither decode nor delivery to an application. |
| Windows transitions | [Session selection][sessions] has installed, sharing, peer and version conditions. Service reselection and capture restart do not establish user continuity. | [Logon identity and change generation][ui] stay local. A target UUID is ephemeral. Treat lock, sign-out, switch, loss of observation and a changed login under a reused WTS number as boundaries. The service currently announces only ordinary unlocked targets. |
| Authority | [Approval logic][approve] and [recent-session checks][recent] allow policy-dependent click, password and limited recent-session paths. | Retain enrollment challenge, scoped user/session checks, RBAC, passkey step-up, single-use [ticket][admit], endpoint policy, local opt-in and [signed scope][policy]. No remote password cache. The peer digest identifies the spent relay ticket. It does not authenticate a direct DTLS peer. The console is trusted to sign and serve the viewer. |
| Local decision and Stop | [Connection manager IPC][cm] communicates identity, authorization and permissions. [Close handling][close] includes local-manager events. These paths do not prove an always-visible Stop on each Windows desktop. | Ask first requires fresh affirmative local approval. Notify with Stop requires endpoint-approved persistent opt-in and a visible working notice before start. Require the exact operator label. Neither a missing participant nor loss of notice can downgrade to silent access. |
| Disconnect and reconnect | [Close processing][disconnect] handles optional lock and reconnect detection. [Subscriptions][subs] are removed on disconnect. | Close clears browser control and pixels, cancels the worker and requests release. Reconnect requires a new ticket and attempt for the prior target. A failed initial admission has no such target. A changed target needs fresh selection. Preserve user applications. |
| Failure | RustDesk can restart work while a subscriber remains. | Flyw8t rechecks the actor and target about every 750 ms. The endpoint has a four-second keepalive guard. Start is bounded to 60 seconds and the grant to five minutes from issue. Once streaming, ten seconds without another relayed picture ends the stream independently of the browser. Retry media only after revalidating authority and evidence. Never replay input or consent. |
| Audit | [Connection audit][audit] conditionally queues records with connection, session and nonce identifiers when configured. | Retain [transactional endpoint receipts][receipts] and [audit state][auditfw]. Correlate parent viewer, attempts and media generations. Distinguish endpoint-sent, viewer-decoded, independent effect and confirmed cleanup. Preserve unknown after lost observation. Exclude credentials, frames, input, tickets and raw Windows identity. |

## Five lifetimes and the order to build them

1. **Technician**. The browser session and passkey freshness already differ from the five-minute grant. Keep checking session revocation, permission and tenant on every renewed attempt. Add a revocable viewer ID scoped to that session, organization and enrollment. A browser refresh, agent replacement or hidden tab must never mint a new grant by itself.
2. **Endpoint authorization and consent**. Keep per-attempt consent and immutable capability. Before enabling a new provider, require protected signer provisioning, independent pinning and rotation, no unsigned fallback for that provider, clock and replay rejection, and tested emergency revocation. The existing unconfigured signed-in path is legacy. Prove a missing key blocks only desktop access. Verify both API and endpoint refusals. A compromised signing console remains inside the beta trust boundary.
3. **Console observation**. Preserve a separate generation for each trusted logon, desktop transition and uncertain interval. Windows [service isolation][isolation] and the [logged-on token requirement][token] limit today's participant. [Winlogon][winlogon] can mean logon, security UI or UAC. A desktop name or unlocked flag alone cannot select a new principal. On change, fence the old generation immediately, release held input, discard pending frames and close its grant. Never replay buffered events into a replacement user.
4. **Participant**. Prove availability separately for each supported surface. First test trusted notification, physically usable Stop, continuity of management and a real frame on an isolated enrolled machine. [DXGI access][dxgi] is restricted, [display switches][loss] can invalidate capture, and [input integrity checks][input] still apply. None proves a working sign-in participant. Respect secure attention, boot and factor policy. Keep unsupported surfaces closed. Require an independently attested intended logon before a handoff, then obtain fresh authorization and notice. Ambiguous or unexpected identity ends the flow. Keep UAC and headless acceptance separate.
5. **Media and viewer**. Separate encoder/decoder generation from grant lifetime. On loss suspend input, clear stale pixels, bound recovery and demand a fresh decodable keyframe. Allow in-place recovery only for the same continuously verified principal, target, consent and live grant. Otherwise end the attempt. Prove browser decode, recipient effects, revocation, Stop and no stale input independently. Exercise Edge directly and through forced TURN on distinct physical networks. Today's gateway relay satisfies neither route test.

[ADR-0012](../decisions/ADR-0012-remote-control-helper.md) remains the attended helper contract. Preserve its separate human consent and signaling restrictions. [ADR-0013](../decisions/ADR-0013-unattended-access.md) is sound on separate supervision and enrollment policy. A shared media engine and secure-desktop support remain design goals. The [earlier survey](remote-control-prior-art.md) prediction that TURN could be omitted does not meet #57. The approved pilot excludes silent modes, RDP, VM bridges and temporary windows. The [MCP contract](../mcp-parity.md) still has desktop gaps. The same admission, audit and refusal semantics must govern any future typed operation. Human authentication and consent stay human.

[connection]: ../../crates/flyw8t-agent/src/connection.rs
[agent]: ../../crates/flyw8t-agent/src/desktop_live.rs
[ui]: ../../crates/flyw8t-agent/src/desktop_policy/local_ui.rs
[media]: ../../crates/flyw8t-agent/src/desktop_media.rs
[viewer]: ../../crates/flyw8t-web/src/desktop-alpha.js
[policy]: ../../crates/flyw8t-agent/src/desktop_policy.rs
[relay]: ../../crates/flyw8t-server/src/desktop_live.rs
[admit]: ../../crates/flyw8t-server/src/desktop_admission.rs
[registry]: ../../crates/flyw8t-server/src/registry.rs
[receipts]: ../../crates/flyw8t-server/src/desktop_receipts.rs
[auditfw]: ../../crates/flyw8t-server/src/desktop_audit.rs
[isolation]: https://learn.microsoft.com/en-us/windows/win32/services/interactive-services
[token]: https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsqueryusertoken
[winlogon]: https://learn.microsoft.com/en-us/windows/win32/winstation/desktops
[dxgi]: https://learn.microsoft.com/en-us/windows/win32/api/dxgi1_2/nf-dxgi1_2-idxgioutput1-duplicateoutput
[loss]: https://learn.microsoft.com/en-us/windows/win32/api/dxgi1_2/nf-dxgi1_2-idxgioutputduplication-acquirenextframe
[input]: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput
[license]: https://github.com/rustdesk/rustdesk/blob/8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c/LICENCE
[service]: https://github.com/rustdesk/rustdesk/blob/8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c/src/platform/windows.rs#L659-L814
[conn]: https://github.com/rustdesk/rustdesk/blob/8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c/src/server/connection.rs#L800-L851
[subs]: https://github.com/rustdesk/rustdesk/blob/8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c/src/server.rs#L470-L501
[rv]: https://github.com/rustdesk/rustdesk/blob/8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c/src/rendezvous_mediator.rs#L1311-L1388
[video]: https://github.com/rustdesk/rustdesk/blob/8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c/src/server/video_service.rs#L767-L816
[loop]: https://github.com/rustdesk/rustdesk/blob/8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c/src/server/service.rs#L294-L326
[client]: https://github.com/rustdesk/rustdesk/blob/8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c/src/client.rs#L223-L310
[sessions]: https://github.com/rustdesk/rustdesk/blob/8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c/src/server/connection.rs#L2473-L2496
[approve]: https://github.com/rustdesk/rustdesk/blob/8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c/src/server/connection.rs#L3238-L3278
[recent]: https://github.com/rustdesk/rustdesk/blob/8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c/src/server/connection.rs#L2861-L2887
[cm]: https://github.com/rustdesk/rustdesk/blob/8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c/src/server/connection.rs#L2551-L2578
[close]: https://github.com/rustdesk/rustdesk/blob/8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c/src/server/connection.rs#L825-L851
[disconnect]: https://github.com/rustdesk/rustdesk/blob/8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c/src/server/connection.rs#L5631-L5666
[audit]: https://github.com/rustdesk/rustdesk/blob/8fb3cfc846f36ec0c4d9b42a0208fd3a007eb36c/src/server/connection.rs#L1689-L1714
