# Acceptance tests

Check the Lookout on sign-in, passkey and folded console navigation. Compare the
fixed mark bounds across beacon phases. Reduced motion must show a steady mark.
Run `node scripts/check-product-site.mjs` for the sample fleet, filters, keyboard
controls and gallery. Verify the default Windows build separately from the
opt-in [lab procedure](../scripts/desktop-qa/README.md#signed-out-windows-vm).

Run the [enrolled browser test](../scripts/desktop-qa/README.md#routine-linux-run) with a simulated endpoint. After an admission conflict, a Windows session change or revocation, expect a blank canvas, disabled launch controls and **Refresh Windows session**. Refresh must create neither a socket nor a database attempt. Check that an ordinary local Stop still permits a new request for the same target.

For [desktop consent evidence](desktop-acceptance.md), verify each browser outcome against its own database receipt. Inject mismatched bindings, ambiguous old-agent events and attempted decisions on unattended or started sessions. A prompt expiry, participant denial, endpoint-confirmed end and lost observation must remain distinct. The MCP check rejects native IDs at both attended support calls.

The reference [MCP read workflow](mcp.md#inspect-a-device-and-recent-work) exercises `device_list`, `device_detail`, `device_jobs` and `job_detail` through the executable. Compare with the database and enrolled fixture before and after disconnect. Verify a second job type, an unacknowledged dispatch, access refusal and zero extra jobs from reads.

For the [MCP release gate](mcp-parity.md), build the adapter with the Linux runner in that guide and set the private disposable database URL. When running the wider ignored suite separately, also set `FLYW8T_TEST_MCP_BINARY` to the absolute path of the built adapter and `FLYW8T_TEST_SYNTHETIC_CAPTURE=1`. Verify the six discovery profiles, denial after scope changes, cross-organization refusal, receipt replay, observed verification, silence and browser revocation.

The founding milestone, as executable checks. **Automated** means a test in this repository runs it against a real PostgreSQL and a real agent executing real Windows commands. Run:

```sh
# PostgreSQL reachable by a role that may CREATE DATABASE
export FLYW8T_TEST_DATABASE_URL=postgres://flyw8t:devpass@127.0.0.1:55432/postgres
cargo test --workspace -- --include-ignored
```

Founding results were recorded on 2026-10-29 on Windows 11 x64 with PostgreSQL 18.6; later rows include dated amendments. The current release contract and gates are in [roadmap.md](roadmap.md).

| ID | Milestone step | How | Status |
|---|---|---|---|
| AT-01 | Start PostgreSQL and the server with Docker Compose | `deploy/compose/`, `scripts/compose-smoke.mjs` | **Automated, verified 2026-11-12:** startup, password/TOTP, record creation and empty-database restore passed at `a48f7e6` ([run 43171178365](https://github.com/spilloid/flyw8t/actions/runs/43171178365)). Physical Windows enrollment and off-host/key recovery remain separate release gates. |
| AT-02 | Serve the Rust web UI | `vertical_slice`, `ui_capture` | Automated |
| AT-03 | Authenticate as an administrator | `vertical_slice` (bootstrap admin, sign-in) | Automated |
| AT-04 | Create an organization | `vertical_slice` | Automated |
| AT-05 | Generate a short-lived enrollment credential | `vertical_slice`, `enrollment_and_device_revocation` | Automated |
| AT-06 | Enroll one Windows x64 endpoint | `vertical_slice` (agent library, same machine) | Automated, **in-process**. The installed service was run by hand on Windows 11 (2026-11-07, dev-process row 36): it starts, restarts after a kill and reconnects, the program and state folders are locked, and the log is written. Reboot not yet checked. |
| AT-07 | Authenticated agent connection | `vertical_slice`, `replayed_authentication_is_refused` | Automated |
| AT-08 | Endpoint shown in device inventory | `vertical_slice` | Automated |
| AT-09 | Hardware and OS information | `vertical_slice` (periodic inventory + `system.info` job) | Automated |
| AT-10 | Submit an allowlisted read-only diagnostic | `vertical_slice` (`net.ipconfig`, `system.info`) | Automated |
| AT-11 | Collect output and lifecycle events | `vertical_slice` asserts the event sequence and real ipconfig output | Automated |
| AT-12 | Persist results | `vertical_slice`, `server_restart_preserves_queued_work` | Automated |
| AT-13 | Disconnect and reconnect | `reconnect_and_duplicate_delivery_never_reexecutes`, `disconnected_device_is_not_shown_as_live` | Automated |
| AT-14 | Duplicate delivery cannot silently re-execute | `reconnect_and_duplicate_delivery_never_reexecutes`; model test | Automated |
| AT-15 | Show the actual outcome and audit history | `vertical_slice` (job page "Succeeded", audit page, append-only enforced) | Automated |

Beyond the milestone:

| ID | Behavior | Test |
|---|---|---|
| AT-16 | Agent crash mid-job → `outcome_unknown`, never re-run | `agent_crash_mid_job_is_outcome_unknown_and_not_rerun` |
| AT-17 | Server restart preserves queued work | `server_restart_preserves_queued_work` |
| AT-18 | Cancel before dispatch never runs; cancel while running stops it | `cancellation_before_and_during_execution` |
| AT-19 | Undeliverable job expires and says it did not run | `undeliverable_job_expires_without_claiming_execution` |
| AT-20 | Tenant isolation; token scopes only narrow; CSRF; idempotency keys | `tenant_isolation_and_token_scopes` |
| AT-21 | Enrollment token single-use, expiry, revocation; revoked device cannot connect | `enrollment_and_device_revocation` |
| AT-22 | A disconnected device is never shown as live | `disconnected_device_is_not_shown_as_live` |
| AT-23 | Silent device → `outcome_unknown` → late result resolves it | `silent_device_becomes_unknown_then_late_result_resolves` |
| AT-24 | A device cannot report another device's job | `device_cannot_report_another_devices_job` |
| AT-25 | Unacknowledged delivery past deadline is unknown, not expired | `unacknowledged_delivery_is_unknown_not_expired` |
| AT-26 | Hostile frames close the connection; server keeps serving | `hostile_frames_close_the_connection` |
| AT-27 | Replayed authentication refused | `replayed_authentication_is_refused` |
| AT-28 | Every console page (16) renders without overflow or browser errors at 3 widths × 2 themes | `ui_capture` (needs Chrome) |
| AT-29 | At-most-once and eventual resolution under random faults | `crates/flyw8t-agent/tests/model.rs` |
| AT-30 | Native TLS end to end; an agent without the CA cannot connect | `agent_enrolls_and_runs_jobs_over_native_tls` |
| AT-31 | Repeated device reports are bounded; message bursts are cut off | `repeated_reports_are_counted_not_logged_and_bursts_are_cut_off` |
| AT-32 | Cross-origin form posts (login CSRF) refused | `cross_origin_posts_are_refused`, `a_sign_in_must_carry_the_token_its_page_set` |
| AT-33 | One agent process per state directory | `one_process_per_state_directory` |
| AT-34 | Attended support: consent before signaling, single-use invitation, clean end | `consented_session_relays_signaling_and_ends_cleanly` |
| AT-35 | Attended support: access control, cross-site sockets, expiry, guess limits, decline, revoke | `access_control_and_cross_site_sockets`, `invitations_expire_and_guessing_is_limited`, `decline_and_technician_revocation` |
| AT-36 | Attended support in real browsers: WebRTC media flows, matching security codes, honest ended state | `two_browsers_pair_consent_and_share_a_tab` (needs Chrome) |
| AT-37 | Two-step verification: password alone reaches only set-up or the code page; session rotated; replay refused; recovery codes single-use; attempts limited; admin reset | `tests/mfa.rs` (four tests) |
| AT-38 | Attended support hardening: creator-only attach, organization scope, link opening spends nothing, one session per browser, scheme-checked Origin, message flood cut off, race-free cap, reset ends live sessions | `only_the_creator_attaches_…`, `opening_a_link_spends_nothing_…`, `sockets_check_the_scheme_…`, `the_live_session_cap_…`, `resetting_a_technicians_sign_in_…` |
| AT-39 | `support.js` fails closed and checks the committed certificate | `support_js` (Node.js; `crates/flyw8t-web/tests/support.test.mjs`) |
| AT-40 | A real browser can sign in and post forms (Origin check vs referrer policy) | `two_browsers_pair_consent_and_share_a_tab` (signs in through the form) |
| AT-41 | The console is installable as a mobile app: the manifest and every icon are served with their declared type and size; Chrome reports no installability errors | `the_console_is_installable_as_a_mobile_app`, `console_renders_cleanly_everywhere` |
| AT-42 | Remote control (server): browser consent leads only to the helper step; launch tokens are single-use, expire, and are bound to the session; nothing relays before the helper's Allow; the browser page never relays; connected needs technician and helper; view sessions never issue tokens; control is permissioned | `control_needs_the_helper_and_its_own_consent`, `view_sessions_never_issue_a_helper_and_control_is_permissioned`, `helper_tokens_expire_and_unstarted_helpers_time_out`, `support_js` |
| AT-43 | Behind a trusted proxy the client's real address drives rate limits and audit; without one, a forwarding header is ignored | `the_client_address_comes_through_a_trusted_proxy_only`, `client_ip` unit tests |
| AT-44 | Two server instances on one database: a job and a cancel created on one reach a device connected to the other at once, not at the next sweep | `work_created_on_one_instance_reaches_a_device_on_another` |
| AT-45 | The helper pairs from its downloaded file name alone; its consent names the technician, organization and the server host it actually connected to; Decline ends the session; an Allow after the session ended sends nothing; a wrong or reused token is refused; renamed or plaintext-to-remote names are refused | `tests/helper.rs` (4 tests), `flyw8t-helper` unit tests |
| AT-46 | Devices can be named, tagged, annotated and given a site; a site of another organization and malformed tags are refused; changes to many devices are all-or-nothing and scoped; running on many devices needs the exact count and creates one batch, skipping retired devices; retiring revokes and hides; devices never move between organizations; technicians cannot retire | `tests/devices.rs` (4 tests), `devices::tests`, `access` unit tests |
| AT-47 | Custom fields: values resolve device → organization → global → default, clearing inherits again, and every change is kept; only admins define fields and set global values, technicians only where a field allows and only in their organizations; values are checked by kind; secret values are stored encrypted (AES-256-GCM under `FLYW8T_FIELD_KEY`) and never shown again on any page, in history, in the audit log or through the API; required values missing per organization or per device are reported until set | `tests/fields.rs` (5 tests), `fields::tests` |
| AT-48 | Script library: every save is a new, permanent revision (the database refuses changes and removals) with a SHA-256 of what it would run, a diff from the one before and a download; identical content makes no revision; a save based on an older revision, or too large, is refused with the typed text kept and escaped; technicians create and edit global scripts and their organizations' scripts and never see, read, download or save another organization's; read-only users have no access; syntax is checked by the real parsers without running anything, and "not checked" is said when it was not; parameters, unknown or unreachable fields, placeholders in the script text and missing required values are reported | `tests/scripts.rs` (4 tests), `scripts::tests`, `script_check::tests` |
| AT-49 | Sites as a field level: a site's value overrides its organization's and is overridden by a device's own, for the devices in that site only; it meets a device requirement for them; the database holds a site value to its one site; technicians set and view site values only in their organizations (others' sites and their histories are not found); the change is audited under the site's organization | `tests/fields.rs` (`sites_sit_between_the_organization_and_the_device`), `scripts::tests` |
| AT-50 | Passkeys and sudo mode: a first passkey needs the password (and code); keys must verify the user; each challenge answers one ceremony once, for this user's key; a counter going backwards is refused; sudo mode lasts 5 minutes on one session and guards field definitions, users, API tokens, second-factor resets and further passkeys; an IP-address console says why passkeys are unavailable; a real browser adds a passkey and confirms with it; a passkey signs in past the code but never into sudo mode, its challenge is tied to one browser and spent once, and keys of disabled accounts, removed keys and backward counters are refused | `tests/passkeys.rs` (12 tests), `a_browser_adds_a_passkey_and_confirms_sudo_mode_with_it` (needs Chrome; also signs out and back in with the passkey), `webauthn` unit tests |
| AT-51 | Sign-in needs the token its page set (login CSRF), checked before the password or any rate limit; people list their own live sessions (partial ones marked) and sign out any one, or all but this browser, never another person's; administrators sign a user out everywhere without sudo mode; every sign-out is audited | `tests/sessions.rs` (3 tests) |

| AT-52 | Site-bound collectors and agentless assets: scope, roles, CSRF, range and body budgets, key revocation and guessing limits, stable identity/history, fresh PortGlass handoff, and an unmodified NetViz probe on loopback | `tests/network.rs` (8 tests; real-probe case requires `FLYW8T_NETVIZ_PROBE`) |
| AT-53 | Administrators edit, disable/enable and reset passwords; users change their own password; account changes revoke authority and in-flight requests recheck their caller and session under lock; concurrent changes preserve an enabled administrator | `tests/users.rs` (12 tests) |
| AT-54 | Audit filters, cursor paging and bounded CSV export; paged/filterable jobs; organization/site renames retain identity and audit the change | `tests/console.rs` (5 tests), CSV unit tests |
| AT-55 | Configured links appear in Preferences. The footer shows the server version and a readable privacy notice. Device status follows disconnect and reconnect without losing a pending edit. | `tests/family.rs`, `tests/ui_capture.rs`, `tests/console.rs`, enrolled desktop browser test |

| AT-56 | OIDC code/PKCE, state/nonce/browser/expiry isolation, RSA/ECDSA signatures and invalid token refusal, bounded origin-restricted transport, immutable identity and real cross-site Strict-cookie completion | `tests/oidc.rs` (8 tests), OIDC unit tests |
| AT-57 | SCIM credential isolation, directory-only identity, exact Authentik metadata/removal fixtures, atomic membership/revocation and last-admin guards, direct immutable-ID create retries with no mutable-name adoption | `tests/scim.rs` (14 tests), SCIM parser tests |
| AT-58 | Valid first-key answers need recent provider proof; later key changes recheck session/sudo after lock waits; manual disables persist; cleanup faults close every affected support socket | `tests/directory_races.rs` (4 tests) |

| AT-59 | Authorized Windows device links open the local client with the selected computer and mode. Connection requires another click. | Web fleet and server device tests, native URI and picker tests, `scripts/test-technician-handoff.ps1` |
| AT-60 | The viewer waits for a displayable frame, retains early ICE candidates and reports the selected connection route. | `support.test.mjs` and `tests/support_browser.rs` |
| AT-61 | An MCP screenshot requires its own participant grant and an authorized requester. Revocation takes effect before image release. | `tests/support/screenshot.rs`, MCP framing and API tests, two-browser screenshot checks |
| AT-63 | A directory administrator with a recent verified organization sign-in can mint a screenshot-only credential. Missing, stale and future authentication times require reauthentication. Adding a read scope requires passkey confirmation. | `only_recent_provider_authentication_bootstraps_a_directory_sudo_key` in `tests/oidc.rs` |

| AT-62 | Enroll a Windows PC from Devices. The setup commands verify the release, prompt separately for the token and start the service. The console shows its live connection. | Fleet view tests, `a_new_enrollment_token_comes_with_the_commands_to_run`, signed Windows trial rehearsal |
| AT-64 | A technician can open a separate interactive SSH terminal for a host. The browser link prefills the target and waits for the operator. | Fleet rendering, native chooser and argument tests, signed browser handoff |
| AT-65 | Open a previous script revision as a draft while a newer revision exists. The draft contains the chosen source, offers the next revision number, and leaves history intact until saved. | `every_save_is_a_permanent_revision_with_its_hash_diff_and_file` |
| AT-66 | A technician reaches an eligible Windows device from the Scripts library. The completed job page shows the script result contract and renders script output as text. The Windows execution test verifies the approved revision, bound input, exit and execution account. | `tests/ui_capture.rs`, `tests/script_runs.rs` |
| AT-67 | A physical-console check accepts one matching reply from the current enrolled Windows connection. Device Activity shows the observation or records an unconfirmed outcome when that connection disappears during the request. | Physical-console request and reauthorization tests in `tests/protocol.rs` |

## Manual checks still owed

- **AT-06 as a service:** on a Windows machine, as Administrator, run `flyw8t-agent enroll …` then `flyw8t-agent service install`. Confirm the service starts, survives a reboot, restarts after `taskkill /f`, and that `%ProgramData%\flyw8t\agent` is not readable by a standard user.
- **AT-01:** `docker compose up` from `deploy/compose/` on a Docker host, then the [deployment](deployment.md) walkthrough end to end, including a backup and a restore into a fresh volume.
