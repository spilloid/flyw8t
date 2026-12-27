# TURN for attended screen sharing

Use this guide after [installing Flyw8t](deployment.md) to connect a technician and a participant on different networks. A working invitation proves that signaling is reachable. Cellular networks, restrictive firewalls and carrier NAT can still prevent the two devices from sending video directly.

With a provider configured, WebRTC gathers direct and relay candidates during the same connection attempt. ICE normally prefers a working direct route and can select TURN when needed. Both routes use DTLS-SRTP. A relay can observe network endpoints, timing and traffic volume. It forwards encrypted media. The [consent and security checks](attended-support.md#attended-phone-viewing-on-alpha) still apply.

## Before enabling a relay

1. Confirm permission for the environment, network exposure, provider and budget. An alpha test does not authorize a production change, paid plan, trial, billing enrollment or overage. If use might incur unapproved charges, keep TURN disabled. Include test traffic, other workloads on the account, compute, public addresses and bandwidth in the estimate.
2. Use a trusted HTTPS origin such as `FLYW8T_PUBLIC_URL=https://support.example.org`. Preserve the browser Origin and WebSocket upgrades through the reverse proxy. Allow signed-out participants to reach the invitation, setup, redemption and participant signaling paths. Keep the technician console and its socket behind authentication and organization authorization. Test with an independent signed-out device.
3. Choose **one** provider below. Use separate keys for each environment. Inject settings into the **server process** through a secret manager or an access-restricted, untracked runtime environment file. Protect backups and restrict who can inspect container environments. Keep secrets out of the image, mobile app, source tree, commands, tickets and logs.
4. Start with `FLYW8T_ICE_SERVERS=[]`. Unified invitations inherit this list unless `FLYW8T_MOBILE_ICE_SERVERS` is set. With a provider enabled both static lists accept only STUN entries without credentials or extra fields, for example `[{"urls":"stun:relay.example.org:3478"}]`. Remove old static TURN entries. Keep unused provider variables **unset**, including empty values. Invalid combinations prevent startup.
5. Leave `FLYW8T_TURN_FORCE_RELAY` unset or `false` for automatic selection. With `FLYW8T_TURN_PROVIDER` unset or `none`, only the static ICE lists apply. With empty lists there is no configured STUN or TURN service.

The snippets show raw environment values with placeholders. In [Compose](../deploy/compose/compose.yaml), a project `.env` supplies substitution values. To pass additional variables to the container, add explicit mappings or a private `env_file` under the `server` service in a local override. Existing `environment` entries take precedence. Recreate the server through the approved deployment process after changing variables. Check `/readyz` for HTTP 200 and `ready`, verify the intended build and sign in. Readiness alone does not test TURN.

### Participant access through a sign-in proxy

For unified invitations on either channel, supplement the [standard proxy rules](deployment.md#behind-a-proxy-that-signs-people-in) with the exact [participant routes](../crates/flyw8t-server/src/lib.rs) below. Allow these requests through the proxy's interactive sign-in screen. Preserve Flyw8t's origin, invitation, rate and credential checks. Avoid blanket exceptions for `/api/support/` or `/support/`.

| Path | Method and purpose |
|---|---|
| `/join`, `/mobile/join` | GET invitation landing, POST browser review |
| `/mobile`, `/mobile/setup.png`, `/mobile/android.apk`, `/.well-known/assetlinks.json` | GET Android setup, download and association |
| `/api/support/mobile/redeem` | POST native redemption |
| `/api/support/mobile/ws` | GET WebSocket upgrade with the browser cookie or native authorization header |

Preserve the authorization header, cookies and no-store responses. Trust only known reverse proxy addresses for client IP handling. Keep request bodies and access tokens out of proxy logs.

### Optional Compose configuration

The [environment template](../deploy/turn-cloudflare.env.example) starts disabled.
Keep an owner-only copy outside the checkout. Set the provider and secret values
there only after approval. Configure the base Compose project's database and
HTTPS settings first. From `deploy/compose`, validate the combination without
printing the rendered secrets.

```sh
export FLYW8T_TURN_ENV_FILE=/etc/flyw8t/turn.env
docker compose -f compose.yaml -f turn-cloudflare.yaml config --quiet
```

The [override](../deploy/compose/turn-cloudflare.yaml) only adds that private
environment file to the server. It can also hold the coturn variables below
in place of the Cloudflare variables. Include both files in your approved
Compose rollout. Recreate only the server after draining active calls.
Remove the override and recreate the server to return to the base configuration.

## Option A — Cloudflare Realtime TURN

[Realtime pricing](https://developers.cloudflare.com/realtime/pricing/) currently lists a shared monthly allowance of 1,000 GB across TURN and SFU, then USD 0.05 per GB of egress. Check current terms, account eligibility and remaining allowance before use. Monitor aggregate usage and set alerts with headroom. Alerts and Flyw8t rate limits cannot cap a bill.

For a strict zero-cost deployment, require an account-level guarantee
that blocks overages **before** creating a paid dependency. Cloudflare’s
[spending limits](https://developers.cloudflare.com/billing/manage/spend-management/)
describe coverage for other products. Do not assume they cover Realtime.
[TURN throughput limits](https://developers.cloudflare.com/realtime/turn/#limits)
apply to individual allocations. A client can reuse temporary credentials
and the allowance is shared across workloads. If a hard ceiling cannot be
verified, leave Cloudflare TURN disabled and qualify a separately authorized
self-hosted relay. A disabled provider can still use a configured STUN service.

In an approved account open **Realtime → TURN Server**, create a dedicated TURN key and store the ID and one-time secret immediately. See [Cloudflare's credential guide](https://developers.cloudflare.com/realtime/turn/generate-credentials/).

```dotenv
FLYW8T_TURN_PROVIDER=cloudflare
FLYW8T_TURN_KEY_ID=<32-hex-character-TURN-key-uid>
FLYW8T_TURN_API_TOKEN=<full-Realtime-TURN-key-secret>
```

Use the corresponding TURN key secret, including its `k1` prefix. Legacy 64-character hex secrets are also accepted. Keep account API tokens, global keys and tunnel tokens out of these fields. Omit the coturn URL and secret settings.

- Allow the Flyw8t server outbound HTTPS to `rtc.live.cloudflare.com` on TCP 443. It requests temporary credentials from `/v1/turn/keys/{id}/credentials/generate-ice-servers` with a three-second timeout. Redirects, oversized responses and unexpected relay destinations are rejected or filtered. Flyw8t omits port 53.
- Allow both devices outbound access to the [Cloudflare TURN listeners](https://developers.cloudflare.com/realtime/turn/) listed below. A web tunnel for the support site handles signaling separately. Cloudflare operates the relay, so no local TURN listener or inbound relay port range is needed.

| Destination | Transport | Ports |
|---|---|---|
| `stun.cloudflare.com` | STUN over UDP | 3478 |
| `turn.cloudflare.com` | TURN over UDP | 3478, 443 |
| `turn.cloudflare.com` | TURN over TCP | 3478, 80 |
| `turn.cloudflare.com` | TURN over TLS over TCP | 5349, 443 |

## Option B — self-hosted coturn

Use a maintained coturn package on an isolated host with a reachable public address. Point a dedicated DNS name at the TURN listener. Publish only working address families. Use direct DNS or a suitable layer-4 service. A conventional HTTPS proxy cannot forward TURN. Synchronize both server clocks.

Generate at least 32 random bytes and store the hex encoding as the shared secret. Supply exactly the same string to coturn and Flyw8t. The Flyw8t field accepts 32–4,096 printable, non-space ASCII characters. Protect the coturn configuration and TLS private key with service-only permissions.

Adapt this fragment to the installed version using the [coturn configuration reference](https://github.com/coturn/coturn/blob/master/examples/etc/turnserver.conf). These example limits suit a small test. Apply the network restrictions below **before** opening any listener.

```ini
realm=relay.example.org
use-auth-secret
static-auth-secret=<shared-random-hex-secret>
listening-port=3478
tls-listening-port=5349
cert=/etc/coturn/tls/fullchain.pem
pkey=/etc/coturn/tls/privkey.pem
min-port=49160
max-port=49259
no-multicast-peers
no-tcp-relay
user-quota=8
total-quota=48
max-bps=1000000
bps-capacity=8000000
```

- Keep REST shared-secret authentication enabled. Leave `no-auth`, `allow-loopback-peers` and the separate `lt-cred-mech` option unset. Keep management interfaces and metrics private. Check that an unauthenticated TURN allocation fails. A successful STUN binding alone is normal.
- Restrict relay destinations with coturn `denied-peer-ip` rules and an outbound firewall. Block loopback, link-local, private, metadata, management and other internal destinations across IPv4 and IPv6. Avoid broad allow exceptions. Permit the public UDP peer traffic needed by the relay, including traffic between valid relay allocations. Size allocation quotas and byte-per-second limits for measured demand. Per-user quotas apply to temporary usernames.
- Permit inbound UDP and TCP 3478 and TCP 5349 from clients. Use a trusted certificate matching the relay hostname and automate renewal. If offering TLS on TCP 443, dedicate a listener or map that public port to the TLS listener and update the advertised URL. A web-only firewall can still block it.
- Permit inbound UDP 49160–49259 to allocated relay ports and outbound UDP to peers, including return traffic. The peer leg still uses UDP when a device reaches TURN over TCP or TLS. `no-tcp-relay` disables TCP peer allocations while retaining TCP client access.
- Behind one-to-one NAT, bind `listening-ip` and `relay-ip` to the local interface address, set `external-ip=<public-IPv4>/<private-IPv4>` and forward the listeners and **entire** UDP allocation range. Preserve each allocated port number. Check host, cloud and perimeter firewalls. Test NAT loopback for internal clients and relay-to-relay traffic. With carrier NAT and no inbound mapping, use an approved public host or managed relay.

Set the following on Flyw8t once the relay is running.

```dotenv
FLYW8T_TURN_PROVIDER=coturn
FLYW8T_TURN_SECRET=<same-shared-random-hex-secret>
FLYW8T_TURN_URLS=["turn:relay.example.org:3478?transport=udp","turn:relay.example.org:3478?transport=tcp","turns:relay.example.org:5349?transport=tcp"]
```

Each URL list is a JSON array of 1–10 `turn:` or `turns:` strings without user information. Use `transport=tcp` for TLS. Both sides use the same URLs by default. If the technician and participant must reach different listeners, set the following **coturn-only** override for participants. Both listeners must accept the same shared secret and advertise reachable relay addresses. The override replaces the participant list.

```dotenv
FLYW8T_TURN_PARTICIPANT_URLS=["turn:public-relay.example.org:3478?transport=udp","turns:public-relay.example.org:5349?transport=tcp"]
```

## Who receives credentials

The [grant implementation](../crates/flyw8t-server/src/support/turn.rs) issues temporary credentials to the owning technician while a valid invitation is waiting, and to the owner or bound participant during the five-minute authorization window. A participant must redeem the invitation first. Observers, public link previews, expired invitations and live or ended session reloads cannot mint grants. Keep credential-bearing pages and responses out of caches. No public credential endpoint is needed.

Grant attempts are limited per server process to three per session side per hour and 60 globally per minute. Credentials can be issued before screen approval so clients can prepare the connection. They convey no permission to capture or view a screen. With a ten-minute invitation window the requested lifetimes are as follows.

| Flow | Technician | Participant |
|---|---:|---:|
| Unified invitation | 8,160 s | 7,560 s |
| Legacy attended session | 15,420 s | 14,820 s |

These include authorization and clock allowances. **Stop closes the local share immediately.** A copied relay credential could still consume bandwidth until expiry. Limit issuance, monitor aggregate allocations and egress, and protect provider credentials separately. The unified sharing limit remains two hours from approval.

## Validate on alpha

1. Use an isolated `FLYW8T_ENVIRONMENT=alpha` deployment with an approved test provider. In automatic mode, try a fresh invitation on the same Wi-Fi, then another across independent networks. Open **Connection details** during verified playback. **Direct** means the selected pair is direct. **TURN relay** proves at least one selected candidate is relayed. **Unavailable** is inconclusive. A gathered candidate alone proves no media route.
2. For a bounded relay check set `FLYW8T_TURN_FORCE_RELAY=true` on that alpha server only and recreate it. Startup requires alpha and a provider. The setting affects every attended browser on that server. Browsers require relay candidates and cannot silently switch to direct. Native clients still receive an ordinary list. The technician browser alone can enforce a relayed route. Require **TURN relay** and moving video.
3. Immediately remove the flag, recreate the server, verify readiness and repeat in automatic mode on the intended networks. Use new invitations after every stop. A forced pass alone does not prove automatic fallback.
4. For each real-device check, keep a voice call open, confirm the technician, obtain explicit approval and use the OS screen picker. Compare both six-digit codes aloud. Stop on mismatch. Show only a harmless changing value, check rotation, then verify that either side can stop in separate sessions. Also check OS revocation, network loss, expiry at two hours and inability to reuse a spent invitation. Never automate real consent.

### Repeatable browser regression

Use a disposable Linux worker with Node, Rust, Chrome or Chromium and an isolated PostgreSQL server. Supply `FLYW8T_TEST_DATABASE_URL` privately for a test role allowed to create databases. On x86-64 Linux run the following from the repository root.

```sh
export CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu
node --test crates/flyw8t-web/tests/support.test.mjs
cargo test --locked -p flyw8t-server --lib support::turn
cargo test --locked -p flyw8t-server --test support -- turn:: --ignored
```

Inject only disposable provider settings into the browser test environment. Run the [Chrome fixture](../crates/flyw8t-server/tests/support_browser.rs) once for each row using the command below. It creates its own alpha server. With the route variable absent it ignores provider settings.

| `FLYW8T_TEST_PHONE_ROUTE` | `FLYW8T_TURN_FORCE_RELAY` | Expected result |
|---|---|---|
| `direct` | `false` | Automatic policy, selected direct pair |
| `fallback` | `false` | Fixture withholds direct candidates, automatic policy selects TURN |
| `forced` | `true` | Both browsers use relay policy and select TURN |

```sh
cargo test --locked -p flyw8t-server --test support_browser -- --exact mobile_invitation_and_signed_out_setup --ignored
```

The fixture uses generated frames, real WebRTC and matching negotiated security codes. Record browser regression separately from real-device acceptance. Clear test credentials and flags when finished.

## Diagnose a failed call

Stay on the voice call. Read the [viewer](../crates/flyw8t-web/src/support.js) status. For unified invitations the browser also sets a local failure category on `#support` in `data-failure`. Record only the category, policy, coarse route, heartbeat age and test outcome. Never export the page, network trace, SDP, ICE events, addresses, grants, invitation, codes or screen contents.

| Observation | Next check |
|---|---|
| `TURN not configured` or `relay-unavailable` | Check runtime variables, issuance limits and session eligibility. For `attended TURN credentials unavailable` check the Realtime key pair and server HTTPS egress. Automatic mode can still use direct or configured STUN. |
| `TURN request failed` or `No TURN candidate seen` | Check DNS, listener reachability, TLS identity, clock skew, shared secret and available allocations. A failed request can coexist with success on another listener. |
| `ice-failed` or `ice-disconnected` | Check selected route, UDP allocation range, NAT mapping, relay peer policy and network changes. Gathering a relay candidate does not establish end-to-end connectivity. |
| `heartbeat-timeout` or `signaling-lost` | Check WSS upgrades, proxy idle limits, connectivity and background suspension. Unified clients expect server heartbeats every four seconds and stop after 15 seconds of silence. A failure near 15 seconds alone cannot identify the cause. |
| `dtls-failed` or `transport-lost` | Check the secure transport and endpoint compatibility. A generic disconnect cannot identify a certificate mismatch. |
| `certificate-local`, `certificate-unavailable`, `certificate-invalid`, `commitment-mismatch` or `verification-failed` | Stop. Verify the trusted origin, device and browser certificate support. Investigate a mismatch before trying again. Never bypass verification. |
| `negotiation-failed`, `signal-rejected` or `playback-stopped` | Check compatible client versions, signaling and foreground playback. Retry only with fresh consent. |
| `ended-before-live` or `server-failure` | Ask what the other endpoint displayed. A remote end before playback can leave the local cause unknown. |

## Monitor usage

The [usage checker](../scripts/check_turn_usage.py) requires only Python 3.10+
and prints aggregate JSON. Schedule it from your existing monitoring system.
Route exit code 1 to an operator for a threshold breach. Exit code 2 means
the measurement failed or the input was incomplete. Investigate it as an
alert too. A successful check cannot authorize expenditure.

### Cloudflare

Inject `CLOUDFLARE_ACCOUNT_ID` and a dedicated `CLOUDFLARE_ANALYTICS_TOKEN`
with **Account Analytics** read permission only into the monitoring process.
Never give the monitor the TURN key, a write token or the global API key.
An illustrative 500 GB alert reserves headroom under the current free
allowance. Choose a lower threshold if other workloads share the account.

```sh
python3 -I scripts/check_turn_usage.py cloudflare --alert-gb 500
```

This reads one account-wide sum of estimated TURN egress across the last
31 UTC dates, including today. The rolling window can include days from
a previous billing period. It **excludes SFU and adapter traffic**. Check
the provider's billing view for total Realtime usage. [GraphQL TURN
analytics](https://developers.cloudflare.com/realtime/turn/analytics/) can
be [sampled](https://developers.cloudflare.com/realtime/turn/replacing-existing/)
and [delayed](https://developers.cloudflare.com/realtime/turn/faq/). A
missing series produces an error even on an unused account. If permissions,
retention or query limits prevent the full check, investigate the missing
coverage before activation. Do not treat these estimates as a spending cap.

### Optional usage cutoff for Cloudflare

Set `FLYW8T_TURN_PERMIT_FILE` to an absolute path on a read-only mount shared with an independent usage monitor. Configure this only for Cloudflare. Without that setting, provider configuration alone enables issuance, with no usage cutoff.

The monitor writes a regular file by atomic replacement. Its entire contents are a Unix expiry time in decimal seconds followed by one newline. Refresh every minute, with expiry at most 180 seconds in the future. Remove the file when usage reaches the configured threshold or a measurement fails. Keep writing and reading permissions separate. On Kubernetes, use a memory-backed emptyDir, writable only by the monitor. The monitor needs access to account analytics. Keep the TURN key exclusively in the server.

The server checks before requesting credentials and again before returning them. A missing, malformed or stale permit leaves direct connectivity available and stops new relay grants. The server requests [early revocation](https://developers.cloudflare.com/realtime/turn/generate-credentials/#revoke-credentials) of tracked grants. Revocation is best effort. Tracking is bounded, held in memory and lost after a restart. Provider outages, outstanding allocations and telemetry latency can delay the cutoff.

For example, warn at 750 GB and stop issuance at 900 GB (900,000,000,000 bytes) across 32 UTC dates. Include SFU and adapter egress or independently confirm they are unused. The standalone check above covers TURN only and cannot grant permits. Compare both sides of each threshold with synthetic samples. Test a failed query, stale and missing files and direct playback with the cutoff active. Never test by consuming the allowance.

### coturn

Keep the metrics listener private. Feed the monitor one aggregated line from
your provider collector in the format below. The example checks an eight-slot
relay at six allocations or the first packet drop.

```sh
printf '%s\n' 'allocations=2 finished_rx_bytes=300 finished_tx_bytes=207 dropped=0' |
  python3 -I scripts/check_turn_usage.py coturn --alert-allocations 6
```

Use actual relay counters for monitoring. Finished bytes exclude active
allocations. Byte and packet-drop totals reset when the process restarts.
Compare samples from the same process and investigate any counter reset.
If the relay saturates, check active support sessions and unexpected grants
before raising quotas. Never export per-peer addresses or credential labels.

## Disable or rotate

- **Exit forced mode** by removing `FLYW8T_TURN_FORCE_RELAY` and recreating the alpha server. Confirm automatic selection on a fresh session.
- **Roll back** by draining sessions, restoring the last compatible server configuration and build, removing provider variables and the force flag, and restoring approved STUN-only or empty static lists. Recreate the service, verify readiness, sign-in and a direct test. Restrictive networks may again fail. Keep the call open and stop sharing if they do.
- **Retire credentials** through the provider after draining sessions. For routine rotation, provision a replacement, switch the server and relay consistently, verify a fresh relay session and retire the previous secret. For suspected exposure, contain traffic immediately, revoke or rotate affected keys and review aggregate usage. Allow for outstanding credentials and allocations. Verify that usage subsides before closing the incident.
