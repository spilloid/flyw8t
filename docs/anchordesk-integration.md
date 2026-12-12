# AnchorDesk integration

flyw8t is fully functional on its own. AnchorDesk integrates through flyw8t's public API as one more RMM provider, exactly as it treats Tactical RMM, NinjaOne and Datto RMM. Neither product imports the other's code or database.

## What AnchorDesk already has (verified 2026-10-29 against AnchorDesk 2.10.0)

- `DeviceProvider` (`backend/src/providers/DeviceProvider.ts`): `fetchDevices(since?)`, `getDevice(externalId)`, `normalize(raw) → ExternalDevice`. Devices keep a per-provider `DeviceExternalRef`.
- `ScriptRunner` (`backend/src/runners/ScriptRunner.ts`): `run(invocation) → ScriptResult{invocationId, status: queued|running|success|error, output, exitCode}`, optional `getResult(invocationId)`, chosen by device source in `runners/index.ts`.
- `ScriptJob` (Prisma) persists `invocationId` *before* returning a non-terminal result, "so later scheduler/API polls can safely refresh without re-executing". That is the same at-most-once concern flyw8t's API is built around.

## The contract flyw8t offers

Base: `https://<flyw8t>/api/v1`. Auth: `Authorization: Bearer fw8_…` (create in flyw8t → Administration → API tokens; scopes `read` + `jobs:run`). The token acts as the flyw8t user who created it and never exceeds that user's organizations.

| Need | Call | Notes |
|---|---|---|
| Device sync | `GET /devices?q=&organization=` | `DeviceRow[]`: `id`, `hostname`, `organization{id,name}`, `site`, `os`, `agent_version`, `connection{state, since \| last_seen}`, `retired` |
| One device | `GET /devices/{id}` | adds `inventory{received_at, source, report}`, `credential`, `recent_jobs`, `remote_access` |
| Catalog | `GET /catalog` | the actions, their parameters, timeouts and success contracts |
| Run | `POST /devices/{id}/jobs` + `Idempotency-Key` header, body `{"action":"net.ping","params":{"target":"10.0.0.1"},"timeout_secs":30}` | `202 {job_id, url}`. Same key + same request returns the same job; same key + different request returns `409`. **The key is required.** |
| Poll | `GET /jobs/{id}` | full detail + `outcome{label, tone, explanation}` + `events[]` |
| Cancel | `POST /jobs/{id}/cancel` | `202`; the job's final state says whether it ran |
| Device history | `GET /devices/{id}/jobs` | |

## Mapping onto AnchorDesk

`FlyweightProvider implements DeviceProvider` (name `flyweight`):

| ExternalDevice | from flyw8t |
|---|---|
| `externalId` | `id` |
| `hostname`, `displayName` | `hostname` |
| `os` | `os` |
| `companyName` | `organization.name` |
| `status` | `connection.state == "connected" ? "online" : "offline"` (`never_connected` → `unknown`) |
| `lastSeenAt` | `connection.since` or `connection.last_seen` |
| `metadata` | `{ site, agentVersion, flyweightOrganizationId }` |

`FlyweightRunner implements ScriptRunner`:

- `run()` sends `POST /devices/{externalDeviceId}/jobs` with `Idempotency-Key = "anchordesk-scriptjob-<ScriptJob.id>"`, so an AnchorDesk retry after a timeout returns the **same** flyw8t job instead of running a second one. It returns `{invocationId: job_id, status: "queued"}`. AnchorDesk already persists `invocationId` before returning.
- `getResult()` maps flyw8t's two dimensions onto AnchorDesk's single status **without inventing success**:

| flyw8t `state` / `verification` | AnchorDesk `status` | output |
|---|---|---|
| `queued`, `dispatched`, `acknowledged` | `queued` | — |
| `running` | `running` | — |
| `completed` / `verified` | `success` | stdout (or structured result as JSON), `exitCode` |
| `completed` / `failed` | `error` | stdout + "Verification failed: <verification_note>" |
| `failed`, `timed_out`, `cancelled`, `expired` | `error` | error / state note + any partial output |
| `outcome_unknown` | **`error`, with the output starting "OUTCOME UNKNOWN:"** + the state note | AnchorDesk has no "unknown" status; the gap is recorded below rather than papered over |

`script` in an AnchorDesk invocation is a flyw8t catalog action name (`net.ping`); `args` map to the action's parameters in catalog order.

## Gaps to close, on AnchorDesk's side

1. **AnchorDesk has no `unknown` script status.** Mapping it to `error` is honest-ish but loses the distinction flyw8t exists to make. Proposal: add `unknown` to `ScriptJobStatus` (AnchorDesk migration + UI badge).
2. AnchorDesk polls; flyw8t has no webhook yet. Poll `GET /jobs/{id}` with backoff (2 s, then up to 30 s) until a final state or `outcome_unknown`.
3. Ticket linkage: flyw8t does not store ticket references yet. The planned field is `jobs.external_ref` (free text, e.g. `anchordesk:ticket:1234`), set via an optional `external_ref` in the create body and shown on the job page.

Nothing in this document has been run against a live AnchorDesk instance; the provider and runner do not exist yet (integration workflows are now in roadmap 0.7).

## Hosted freelancer workspaces

Run the hosted beta on a dedicated Flyw8t instance with its own database and OIDC client. The hosted workspace registry verifies workspaces and membership and counts the owner within its twenty named staff seats. People working AnchorDesk tickets use their own sign-in. The workspace owner can assign screen-view access to an eligible staff member through the registry. Configure the hosted OIDC client for the identity provider's verification and MFA policy. If it uses pairwise subjects, use the subject issued to the Flyw8t client.

Hosted staff sessions require the signed OIDC `amr` claim to include `mfa`, as reported by the dedicated Authentik authentication flow after a second factor. Existing sessions without that assurance require a new sign-in. Set `FLYW8T_OIDC_DISCOVERY_URL` on the hosted service if the provider serves app-specific metadata for a shared issuer. The metadata URL must be HTTPS on the issuer's origin. The configured issuer still has to match the metadata and signed ID token exactly. Authorization, token and JWKS endpoints must also share that origin.

Set `FLYW8T_HOSTED_PROVISIONING_TOKEN` in the dedicated service and its registry worker. Use `fw8h_` followed by 32 cryptographically random bytes encoded as unpadded base64url. Expose `/api/hosted/v1/` only to the registry worker through internal ingress or equivalent network controls. Send the credential in `Authorization: Bearer <token>`. Keep the credential outside tenant applications. Endpoints return `404` when the credential is unconfigured.

| Registry operation | Request | Response |
|---|---|---|
| Provision a workspace | `PUT /api/hosted/v1/workspaces/{workspace_uuid}` with `{"name":"Workspace name"}` | `200` with `{"organization_id":"…","endpoint_limit":5}`. Retries return the original organization. Separate workspaces with the same name receive separate organizations. The original name is kept on retries. |
| Bind the founding owner | `PUT /api/hosted/v1/workspaces/{workspace_uuid}/owner` with `{"issuer":"https://idp.example/","subject":"stable-subject","revision":1}` | `204` for the first binding and exact retries. Conflicting ownership requests receive `409`. |
| Apply or remove a screen-view grant | `PUT /api/hosted/v1/workspaces/{workspace_uuid}/screen-view-grant` with `{"issuer":"https://idp.example/","subject":"stable-subject","enabled":true,"revision":1}` | `204` after the desired grant is applied. Replaying the same revision and state is safe. `409` means the revision is stale or reused for a different state. Order revisions per workspace and identity. |

The workspace routes accept the registry UUID. The returned organization UUID is used for Flyw8t enrollment and support. The founding owner signs in and opens **Workspace devices** to issue a one-device Windows installer or manual token and to retire devices in their own workspace. Platform administrators can also issue tokens. Five active device records take seats across all its enrollment tokens and sites. A disconnected device keeps its seat. Reconnection with the existing credential keeps the same device. Retirement revokes its credential and releases its seat. An enrollment denied for capacity leaves the token's remaining uses intact. Attended guests use the normal single-use invitation and consume zero device or staff seats.

`GET /readyz/hosted` returns `200` when the database answers and local hosted/OIDC settings are configured. An instance without hosted provisioning returns `404`. Use a real provider sign-in to verify discovery, token validation and subject mapping.

Granted staff sign in with that OIDC identity and start a browser screen view from **Support**. An owner also needs an explicit screen-view grant. The participant must allow sharing and select a browser tab, window or screen. This role can use its own attended sessions in its assigned workspaces and manage its own sign-in. Fleet, diagnostics, native control, linked device sessions, scripts, terminal, integration credentials and API screenshots require other rights. Removing the grant revokes existing sign-ins and ends open hosted support sessions for that identity, including unspent invitations. A person who owns a workspace or still has a grant in another workspace can sign in again to use those permissions. The guest and technician browsers both stop when they receive the end notice.

### Ticket handoff

The registry worker installs a dedicated handoff credential for each AnchorDesk installation. Authenticate to `PUT /api/hosted/v1/workspaces/{workspace_uuid}/ticket-handoff-credential` with the registry credential and send `{"token":"fw8ad_…","revision":1}`. Generate the token from 32 cryptographically random bytes encoded as unpadded base64url. The same revision and token replay safely. A higher revision rotates it. A credential cannot belong to two workspaces.

AnchorDesk sends `Authorization: Bearer fw8ad_…` over the private connector route. Only these methods and paths are needed by the tenant runtime.

| Operation | Request | Response |
|---|---|---|
| Offer ticket handoff | `POST /api/hosted/v1/workspaces/{workspace_uuid}/ticket-handoffs` with `{"issuer":"https://idp.example/","subject":"stable-subject","ticket_ref":"anchordesk:184"}` | `201` with `{"handoff_id":"…","resume_url":"https://flyw8t-beta.example/support/handoff/…"}`. The offer lasts ten minutes and requires the identity's current screen-view grant. |
| Read status | `GET /api/hosted/v1/workspaces/{workspace_uuid}/ticket-handoffs/{handoff_uuid}` | `200` with `{"handoff_id":"…","session_id":null,"state":"pending"}` before the viewer opens a session. Once created, `session_id` identifies the session and `state` follows the attended-support lifecycle. |

Open the resume URL for the staff member who requested it. Flyw8t checks their own OIDC sign-in, identity and grant again before the staff member submits a protected form that creates one screen-view invitation. The participant still consents separately. AnchorDesk can store the handoff and session IDs and show the last observed state. The connector receives no participant invitation or enrollment credential. Keep invitation URLs out of durable ticket notes. An expired or revoked handoff needs a new request. `connected` records a live session. A session ID alone represents creation.

The registry worker owns workspace cancellation and the mapping between AnchorDesk staff and their verified OIDC subjects. Before admitting public workspace registrations, verify two provisioned installations through the real identity provider, real browsers and full ticket lifecycle on the dedicated beta deployment.
