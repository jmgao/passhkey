# Passhkey wake broker and relay on Cloudflare

A Rust/WASM Worker sends **data-only Android FCM messages** through a wake registry
and relays encrypted Passhkey traffic through hibernatable WebSockets. It is not
an SSH proxy or mailbox: it doesn't connect to user-supplied destinations, decrypt
application traffic, or store messages for offline delivery. The broker and
relay share a deployment, not an authorization database: a room can operate
without a push, and a push cannot select a room. See the [client security
model](../docs/SECURITY-MODEL.md#remote-wake-and-resume) for the trust boundary.

## Deploy

Use Node.js 22.19+ (tested with Node 24), npm and a Cloudflare account with
Workers and SQLite Durable Objects enabled. Run the commands from `worker/`.
The Worker is a member of the parent Cargo workspace. Install Rust via
rustup (workspace MSRV 1.91; use current stable for the build tools), then:

```sh
rustup target add wasm32-unknown-unknown
cargo install --locked worker-build --version 0.9.0
```

Ensure `worker-build` is on PATH. Wrangler's custom build runs it automatically,
using the workspace lockfile. It builds only the Worker for WASM and generates
the JavaScript bindings and WebAssembly module in `build/`. No native broker
runs on Cloudflare. The first build may download supporting tools. To supply
local tools instead, set `WASM_BINDGEN_BIN` (CLI version must match
`wasm-bindgen` in `../Cargo.lock`), `WASM_OPT_BIN` and `ESBUILD_BIN`.

1. In Firebase, register the Android app as `dev.jmgao.passhkey`, download its
   `google-services.json`, and enable the Firebase Cloud Messaging HTTP v1 API
   in that project. Create a **dedicated** Google service account with only
   `cloudmessaging.messages.create` on that project. Do not use a project owner
   or a broadly privileged Firebase Admin account.
2. Configure routing and audience binding in `wrangler.jsonc`. This checkout
   routes `https://passhkey.jmgao.dev/api/*` in the `jmgao.dev` zone to the
   Worker and sets `vars.BASE_URL` to `https://passhkey.jmgao.dev/api`. Ensure
   the hostname has a **proxied DNS record** in Cloudflare pointing to your
   website, and keep Cloudflare's *Pseudo IPv4 (Overwrite Headers)* disabled so
   `CF-Connecting-IP` preserves IPv6 `/64` masking. The route leaves the website
   outside `/api/*` alone. The `workers.dev` endpoint and preview URLs are
   disabled.

   For another deployment, change `routes[0].zone_name` and `routes[0].pattern`,
   and set both `vars.API_PREFIX` and `vars.BASE_URL`:
   - Set `vars.API_PREFIX` to the path before `/*`, e.g. `/api` or `/ssh/v1`,
     **without** a trailing slash. Cloudflare passes the entire path through; do
     not add a rewrite rule. Use only letters, digits and `-._~` in each segment
     (no empty, `.` or `..` segments). Missing or invalid `API_PREFIX` returns
     503. To serve the Worker at a dedicated `workers.dev` root instead, remove
     `routes`, set `workers_dev` to true and set `API_PREFIX` to `""`.
   - Set `vars.BASE_URL` to the canonical `https://` base URL (including
     `API_PREFIX`, without a trailing slash, credentials, query or fragment)
     that clients configure. The Worker canonicalizes `BASE_URL` via
     `passhkey_protocol::wake::base_url` and uses `SHA-256(canonical_base_url)`
     as the signed `broker` audience on all wake-broker messages; it never
     derives the audience from the `Host` header. Missing or invalid `BASE_URL`
     fails closed with 500.

   Choose a unique Worker name and unique rate-limit namespace IDs for **both**
   bindings in your account: `INGRESS` (default `1001`, 120/min) and
   `REGISTER_INGRESS` (default `1002`, 10/min). The `exports` entries provision
   `WakeRegistry` and `RelayRoom` with SQLite storage. `RelayRoom` creates its
   SQLite tables lazily only when a socket closes with active rolling-window
   usage, and schedules a cleanup alarm to wipe them once expired and idle.

   ```sh
   npm ci
   npm run check
   npm run bundle    # dry run, no upload
   npx wrangler login
   npm run deploy
   ```

3. **Public Android config:** use `jq` to upload only the four needed strings
   from the Android app's `google-services.json` as Worker secrets. Keep the
   original file outside the checkout; don't upload or serve it as-is. This
   Bash command selects exactly one matching package and rejects invalid input
   before emitting anything to Wrangler:

   ```bash
   (set -o pipefail; jq -ces '
     try (
       select(length == 1) | .[0]
       | [.client[] | select(.client_info.android_client_info.package_name == "dev.jmgao.passhkey")] as $clients
       | select($clients | length == 1)
       | .project_info.project_id as $project
       | .project_info.project_number as $sender
       | $clients[0].client_info.mobilesdk_app_id as $app
       | $clients[0].api_key[0].current_key as $key
       | select($project | test("\\A[a-z][a-z0-9-]{4,28}[a-z0-9]\\z"))
       | select($sender | test("\\A[0-9]{1,20}\\z"))
       | select($app | test("\\A1:\($sender):android:[0-9a-fA-F]{1,64}\\z"))
       | select($key | test("\\AAIza[A-Za-z0-9_-]{35}\\z"))
       | {FCM_PROJECT_ID: $project, FCM_PROJECT_NUMBER: $sender, FCM_APP_ID: $app, FCM_API_KEY: $key}
     ) catch empty
     // error("invalid Passhkey Android Firebase config")
   ' /secure/path/to/google-services.json | npx wrangler secret bulk)
   ```

   These values are **public** even though Wrangler stores them as secrets.
   Use a client API key limited to the APIs the Android app needs, not a key
   that authorizes privileged access. `FCM_PROJECT_ID` is also used by the
   private FCM sender.
4. **Private FCM sender:** on a trusted admin machine, stream the dedicated
   service account email and PKCS#8 PEM (with real newlines) from a key file
   held **outside the checkout**. Confirm that the key belongs to the project
   uploaded in step 3. This command checks both files agree without uploading
   either file or changing `FCM_PROJECT_ID`:

   ```bash
   (set -o pipefail; jq -ces --slurpfile android /secure/path/to/google-services.json '
     try (
       select(length == 1 and ($android | length) == 1) | .[0]
       | select(.project_id == $android[0].project_info.project_id)
       | select(.project_id | type == "string" and length > 0)
       | select(.client_email | type == "string" and length > 0)
       | select(.private_key | startswith("-----BEGIN PRIVATE KEY-----\n"))
       | {FCM_CLIENT_EMAIL: .client_email, FCM_PRIVATE_KEY: .private_key}
     ) catch empty
     // error("invalid service account key or Firebase project mismatch")
   ' /secure/path/to/key.json | npx wrangler secret bulk)
   ```

   The sender exchanges an RS256 service-account JWT (one-hour lifetime,
   audience `https://oauth2.googleapis.com/token`, Firebase Messaging scope)
   for an OAuth bearer token to call FCM HTTP v1. Neither POST follows redirects.
   It caches a non-extractable Web Crypto signing key and short-lived access
   tokens in memory, coalesces refreshes and caps upstream bodies at 16 KiB.
   Non-extractability does not protect the original PEM from Worker code.
   Rotate the key and restrict who can change Worker code or view storage. Never
   put the service account key in Wrangler config, the Android app, the desktop,
   a QR code, or git. Before sender setup, valid wake routes return 503; the
   public config route and relay don't need the service account credentials.
5. On first launch, choose remote setup on the phone and accept the default
   `https://passhkey.jmgao.dev/api`, or enter the HTTPS base URL for your Worker
   including its prefix (no wildcard). The phone fetches its Firebase config
   at runtime; don't bundle `google-services.json` or set a build-time URL.
   Bluetooth-only setup does not need the Worker. For remote pairing, use the
   same URL on the desktop (`wake_url` or `PASSHKEY_WAKE_URL`), then
   [pair the devices](../README.md#optional-remote-setup). Changing the base URL
   requires re-pairing. Smoke-test the Worker routes without sending a push:

   ```sh
   export PASSHKEY_WAKE_URL=https://passhkey.jmgao.dev/api
   zeros=$(printf '%064d' 0)
   curl -sS -o /dev/null -w '%{http_code}\n' "$PASSHKEY_WAKE_URL/google-services.json"  # 200
   curl -i "$PASSHKEY_WAKE_URL/ready/$zeros/$zeros"  # 404, Cache-Control: no-store
   curl -i "$PASSHKEY_WAKE_URL/relay"                # 426 Upgrade Required
   ```

All paths below are relative to that base URL. Routes reject query strings
(404) and non-HTTPS requests (403). Before charging rate limits, the Worker
returns 403 if its runtime exposes an `Origin` header or a `Sec-Fetch-Site`
value other than `none`. These checks discourage browser use, not native
clients: headers can be omitted or normalized away before reaching the Worker.
They do not authenticate the caller.

## Public Android config contract

`GET /google-services.json` is unauthenticated and uses the shared `INGRESS`
per-IP limit (429 when exhausted). It returns 200 with `application/json`,
`Cache-Control: no-store`, and `X-Content-Type-Options: nosniff`. The response
contains only `project_info` with string `project_number` and `project_id`, and
a `client` array with one entry: `client_info.mobilesdk_app_id`,
`client_info.android_client_info.package_name` (`dev.jmgao.passhkey`), and
`api_key[0].current_key`. The project number must match the sender in the
Firebase Android app ID. Missing or invalid config returns an empty 503. The
Worker does not read the original file, use the private sender credentials, or
log config requests.

The phone bounds the download to 16 KiB, requires exactly one matching package
and extracts only those four validated strings, ignoring extra endpoints or
other Firebase settings. It reuses the saved options on startup; a versioned
copy in Android's no-backup directory lets the messaging service start cold.
Changing options requires disabling FCM and restarting the process so callbacks
from one default Firebase app cannot be mistaken for another's. The config
endpoint selects the push sender for new enrollments.

## Relay contract

Connect to `wss://passhkey.jmgao.dev/api/relay` (adjust the host and prefix for
your deployment) using `GET` and `Upgrade: websocket`, with no query string.
Supply:

- `Authorization: Bearer <64 lowercase hex characters>` (32 bytes). The desktop
  uses a random bearer for the QR rendezvous and a separate bearer exported from
  the `passhkey/pair/1` TLS 1.3 handshake for the lifetime of the pairing. The
  phone bearer is SHA-256 of the **raw desktop bearer bytes**. The room name is
  the lowercase hex SHA-256 of the **raw phone bearer bytes**. A phone bearer
  supplied as a desktop bearer selects a different room.
- `X-Passhkey-Role: desktop` or `phone`.
- `X-Passhkey-Stream: <32 lowercase hex characters>` (16 bytes), on phone
  upgrades only.

The edge validates method, `Upgrade` and the header formats before charging
`INGRESS`. It selects a `RelayRoom` Durable Object by the derived room name,
forwarding only the upgrade, role and optional stream headers. There is no
lookup of an issued bearer, paired identity, grant expiry or revocation.

Each room allows one desktop socket and up to 16 concurrent phone-side streams.
This bounds open sockets per room, not the number of phones registered with the
broker. A paired phone reserves the all-zero stream ID and can join before the
desktop. It multiplexes up to 16 independent logical requests on that **one**
socket. Other stream IDs (such as a temporary pairing rendezvous) return 409 if
the desktop is offline. Opening a new stream beyond capacity returns 429;
reconnecting an existing stream works even at capacity. Replacing a socket
leaves other sockets open without notifying them.

Hibernation preserves live socket tags and usage counters in WebSocket
attachments. `RelayRoom` does **not** create SQLite tables on construction, on
rejected upgrades (such as 409 for an offline desktop), or for sockets that
close without recent traffic. Only when a socket closes with active usage in the
10-second window does `RelayRoom` lazily create `meta` and `closed_usage` (at
most two rows, `desktop` and `phone`) and schedule a Durable Object cleanup
alarm 11 seconds ahead. When the alarm fires, it deletes expired rows,
reschedules if active rows remain, and calls `storage.deleteAll()` once no
active rows and no open WebSockets remain (closing the last live socket after an
earlier drain also schedules the cleanup alarm).

Each binary WebSocket message is 17–65,792 bytes including its first 16 bytes,
the stream ID. A phone may send only its own stream ID; a desktop sends to the
addressed stream. The relay forwards the whole message unchanged. Invalid
messages close only the sender. The Worker neither interprets control frames
inside the binary payload nor acknowledges or retries delivery. It drops
failed sends and traffic to absent peers or peers whose buffered bytes plus
the message would exceed four maximum-sized messages.

**Endpoint delivery protocol.** Inside the zero stream, clients multiplex by
flight handle. WebSocket ping/pong tests the path to the relay, not the peer.
Clients pace writes across reconnects and use jittered exponential backoff
(longer on 429). An explicit probe can interrupt that wait after suspend.
While a request is live, the desktop resends the same flight, slowing to once
every five seconds after a phone-signed `ACCEPTED` rather than assuming the
reply will arrive. The phone signs `RESPONSE`; for non-handshake replies it
retries the same signed frame every second for up to seven seconds awaiting
a desktop-signed `RECEIPT`. These signatures bind the pairing, logical stream,
nonce, frame kind and SHA-512 digest of the relevant envelope. The receipt
echoes a fresh response nonce. Checking the phone signature first prevents
forged replies from eliciting receipts or ending the exchange. A receipt
confirms delivery only; [channel verification](../docs/SECURITY-MODEL.md#operational-tls-channels)
still has to succeed.

Upgrades use the `INGRESS` per-IP quota (with IPv6 addresses normalized to
`/64`). Rolling 10-second send quotas are enforced **independently per role**:
256 messages and 2 MiB for `desktop`, and 256 messages and 2 MiB for all `phone`
streams combined (512 messages and 4 MiB total per room), carried across
reconnects and hibernation. Neither role can exhaust the other's quota, and
closing many phone streams cannot evict or reset `desktop`'s quota. A limit
violation closes only the offending socket (1008). The counters include
messages addressed to offline peers. Holders of a phone bearer share the room's
phone-side capability; stream IDs route messages, but do not independently
authenticate phones. End-to-end authentication and encryption are client
responsibilities. Keep bearer headers and relay traffic out of logs.

Room creation is public: the client chooses the desktop bearer. A wake grant
is required for a reconnect push, **not** to create a room. Anyone can relay
arbitrary bytes between cooperating clients or create many rooms. Per-role
limits are not an account-wide spending cap. Monitor usage and set Cloudflare
alerts before exposing a deployment to the public.

## Wake broker contract

The Worker uses [the same verifier](../crates/passhkey-protocol/src/wake.rs)
as the clients, including `WakeRequest::verify_self_contained` at the stateless
edge (using the embedded `phone` public key to check `grant.phone`, `broker`,
grant lifetime, `grant.signature`, and the `desktop` signature before routing to
`WakeRegistry`). Both ML-DSA-87 and P-384 must verify, and every signed message
must match the configured `BASE_URL` `broker` ID at both the edge and inside
`WakeRegistry`. Web Crypto signs the Google OAuth assertions, not the device
requests. POSTs require `Content-Type: application/json` (checked before
charging rate limits; otherwise 415) and take at most 64 KiB (otherwise 413).
Client-supplied epochs and expiry timestamps must fit in a JavaScript safe
integer (`<= 2^53 - 1`, otherwise 400). Responses have no body.

Signatures cover SHA-256 digests of `passhkey/wake/v1/`, an operation label
and length-prefixed fields, not serialized JSON. The phone signs a grant over
a random 128-bit ID, broker, both public-key hashes, invitation digest, epoch,
issue time and expiry. This lets the broker check a grant on demand without
seeing the invitation secrets or maintaining a list of paired desktops.
The desktop signs the grant digest, interactive flag, nonce and wake expiry.
Checking proofs twice keeps invalid signatures away from the shared registry
without making its authorization depend on the edge. Valid signatures alone
do not prove enrollment.

- `POST /register`: signed `broker`, phone identity, FCM token, monotonic
  `min_epoch`, and timestamp within 120 seconds. Returns 204 for an existing
  binding (still advancing `min_epoch` if higher) or 202 after FCM accepts a
  normal-priority `passhkey_challenge`. For an already-registered phone, a
  higher `min_epoch` advances immediately and prunes `revoked` rows with
  `grant_epoch < min_epoch`; for a new phone, `min_epoch` is held on the
  pending claim and applied when `/confirm` creates the row (so re-registering
  after a database reset restores the floor without ever lowering it). A failed
  send leaves the previous challenge valid; older timestamps cannot replace
  newer pending registrations.
- `POST /confirm`: 204 after the same phone signs `broker`, `token_hash`
  (`SHA-256` of the claimed FCM token, verified in constant time), and the
  matching 256-bit challenge within 120 seconds of admission. The registry
  accepts a live in-flight claim as well as the pending one: delivery can race
  the FCM HTTP response. A successful send supersedes older challenges for
  that phone in admission order, not response order. Confirmation atomically
  rotates the token, merges `min_epoch` monotonically, prunes older `revoked`
  rows and invalidates competing claims to the token. The previous binding
  stays active until confirmation.
- `GET /ready/{phone_hash_hex}/{token_hash_hex}`: 204 for the confirmed pair
  of SHA-256 hashes, otherwise 404. This unauthenticated status check reveals
  whether a known pair is bound; it cannot change ownership.
- `POST /revoke`: 204 for a signed selective grant revocation (`grant_id` set)
  or standalone monotonic `min_epoch` advance (`grant_id: null`,
  `grant_epoch: 0`, `expires: 0`). Grant `expires` may be at most
  `now + 365 days + 60 seconds` (matching `Grant`'s maximum accepted expiry;
  otherwise 400). A live grant, standalone epoch advance, or non-zero
  `min_epoch` requires a registered phone (otherwise 403). A higher floor
  applies even when `grant_id` is `null` or `expires <= now`; it prunes
  `revoked` rows with `grant_epoch < min_epoch`. Already-satisfied revocations
  (`min_epoch` not advancing and `grant_id` absent, expired, below `min_epoch`,
  or already stored with `expires >= req.expires`) return 204 as a free
  idempotent no-op without charging the revocation write quota. If a new
  grant ID still won't fit under the 128-row per-phone cap after pruning,
  the registry commits any floor advance but returns **507 Insufficient
  Storage** (distinct from 429 rate limiting). Android can then send a newer
  floor separately and retry if the grant epoch is still at or above it.
- `POST /wake`: checks `broker`, phone registration, `phone` key match,
  `grant_epoch >= min_epoch`, revocation, and replay nonces inside
  `WakeRegistry` before re-running `WakeRequest::verify` (inserting into
  `replays` only after verification succeeds). Enforces bounded grant lifetime
  (at most 365 days, with up to 60 seconds of future `issued_at` skew, no
  grace after expiry). Clients set wake expiry 30 seconds ahead. It must be
  in the future, at most 35 seconds ahead and no later than grant expiry.
  The 96-bit nonce is unique per phone until wake expiry, across all grants.
  202 means FCM accepted `passhkey_wake: reconnect`, **not** delivery. Only
  the signed interactive flag selects high priority; it is not independently
  verifiable. TTL is limited to the remaining lifetime at dispatch.

Invalid proofs or wrong `broker` return 403, conflicts or replays 409, rate
limits 429, a full per-phone revocation table 507, and OAuth/FCM delivery
errors 502. An FCM 401 triggers one retry with refreshed credentials within the
original 5-second timeout. Other failures are not retried. Delivery failures
still consume reserved quota and wake nonces: use a fresh signed request. An
already admitted push cannot be recalled by revocation or token rotation.

The phone retries queued revocations with backoff only for the enabled broker.
It prioritizes higher floors and drops entries covered by an acknowledged
floor. Auth failures, 404, 429, 5xx (including 507) and even 400 for a live
grant can be transient, e.g. due to clock skew. Only 422 and 400 for an
already expired grant are treated as permanent rejections.

## Storage, limits and privacy

All tenants share **one named object** (`registry`). This allows a single
synchronous SQL transaction to enforce unique token ownership across phones,
resolve the current token, check `min_epoch` and revocation, consume a nonce
and reserve push quota before external I/O. The object need not stay awake.
This is a deliberate single coordination point, not a horizontally sharded
service. Writes persist a clock floor so a backward clock step cannot revive
pruned nonces or revocations; a forward jump can instead reject fresh requests.
Changing the object's name, class or namespace creates a different registry.
Restoring old state can lose selective revocations and allow replay of still-valid
requests. Re-registration carries the phone's floor, not a complete revocation
history.

Both `WakeRegistry` and `RelayRoom` record an explicit `schema_version` (`1`)
in a `meta(key, value)` SQLite table and verify it on initialization. There are
no automatic legacy migrations: an unversioned existing database or a
`schema_version` mismatch fails closed with 500 (and `RelayRoom` refuses to
wipe an incompatible schema in its alarm). Wipe or recreate the Durable Object
storage when upgrading across incompatible pre-release schemas.

Wake and registration-challenge quotas are separate globally and per target.
Anyone can generate an identity and sign a registration, so a per-phone
limit alone would not bound challenges to one unclaimed token. In a sliding
minute, `WakeRegistry` permits:

- `/wake`: 6 per phone, 6 per exact token, and 120 globally.
- `/register` challenges: 6 per phone, 6 per exact token, and 60 globally.
- `/revoke` (non-idempotent writes): 16 per phone and 256 globally, with up to
  128 active `revoked` rows per phone and expiry up to 365 days + 60 seconds.

At the edge, Cloudflare's approximate per-location rate limiters apply after
scheme, browser-header, method, and header/content-type checks:
`REGISTER_INGRESS` (namespace `1002`, 10/min per IP/`/64`) governs `/register`
exclusively, and `INGRESS` (namespace `1001`, 120/min per IP/`/64`) governs all
other routes, so `/register` cannot drain a client IP's `INGRESS` quota. These
do not replace the durable quotas. Clients behind a NAT share ingress limits;
`/confirm` and `/ready` still compete with wakes and relay upgrades. A distributed
client can exhaust global budgets, and even rejected proofs cost edge CPU.
Monitor usage and add edge abuse controls as needed.
Storage reads/writes, CPU and requests are billable according to your Cloudflare
plan; the local tests do not establish production latency or cost.

Confirmed phone public keys and FCM tokens persist until replaced or evicted.
When FCM returns `404` with error code `UNREGISTERED` for a wake push, the
Worker clears the dead FCM token and keeps a tombstone row in `phones` so
`signed_at` monotonicity, `min_epoch`, and active revocations stay intact.
Pending tokens, challenge hashes, push history, replay records, expired
revocations, and tombstones older than 365 days + 60 seconds (with no remaining
active revocations) are pruned on subsequent writes, not on a timer. There is
no account deletion endpoint. Treat storage and backups as sensitive. Keep
request, URL and body logging disabled (`/ready` includes hashes). The Worker
never needs a pairing secret or SSH material.

## Local tests

Run `npm test` from this directory. It checks the WASM target, builds the
release bundle with Wrangler, and exercises it in Miniflare/workerd with
persistent temporary SQLite storage. Host-only `cargo test -p passhkey-wake`
covers only pure non-WASM helpers, not the Worker runtime. A
[native Rust fixture generator](../crates/passhkey-protocol/examples/wake_fixture.rs)
produces client requests using disposable identities. Tests use a generated
RSA key, verify the OAuth assertions, and intercept all outbound requests. The
Android config tests use dummy bindings and check exact JSON, prefix and method
handling, HTTPS and browser-header checks, missing or invalid config, and
ingress limit isolation. No Cloudflare account, Google credential or phone is
required. The relay tests use real TLS WebSocket (`wss://`) connections to
local workerd and force Durable Object hibernation with live sockets. Live
Cloudflare deployment and device delivery are separate tests.
