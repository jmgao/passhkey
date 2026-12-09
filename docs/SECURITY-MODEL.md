# passhkey security model

- [Threat model](#threat-model) and [identity keys](#identities-and-signature-contexts)
- [Pairing](#pairing), [TLS channels](#transport-and-virtual-tls-channels) and [wake service](#remote-wake-and-resume)
- [SSH approval](#signing-and-approval), [key storage](#algorithms-and-key-storage) and [certificates](#user-certificates)
- [Attestation](#hardware-attestation) and [private-key import](#importing-keys)
- [Local interfaces](#local-interfaces), [persistent state](#state-at-rest) and [release verification](#release-verification)

## Threat model

Passhkey lets an Android phone sign SSH requests without giving the desktop the SSH
private key. Each user signature requires biometric approval on the phone. The goal is
to prevent a compromised desktop or hostile transport from extracting the phone's keys
or authorizing a request. This doesn't erase an imported key's original copy or stop
someone from misleading a user into approving the wrong request.

### Terminology

- **Phone (server):** the Android app holding SSH key material and enforcing biometric approval.
- **Desktop (client):** the machine requesting SSH signatures (e.g., your laptop).
- **Agent:** passhkey's `ssh-agent` process running on the desktop.

### Adversaries in scope

- **Compromised desktop or same-user process:** Can read desktop state (including the pairing
  PSK, device identity key, and relay bearer) and submit arbitrary signing, sync, or import
  requests, but cannot extract SSH private keys from the phone or obtain a signature without
  interactive biometric approval. On multi-user desktops, OS-level user isolation (Unix `0700`/`0600`
  permissions with peer-UID and ancestor checks; Windows SDDL pipe ACLs, existing-path owner/DACL
  and reparse-point checks, and user-scoped DPAPI) isolates the agent and its state from other local
  users. (Because Windows' `\\.\pipe\` namespace is global across users, another local user can
  still pre-create `\\.\pipe\passhkey-ssh-agent-<SID>` to deny startup or observe metadata from a
  client that connects directly without verifying the pipe server owner.)
- **Active network, BLE, relay, wake broker, and FCM attackers:** Can observe, delay, replay,
  reorder, spoof, or drop messages and trigger arbitrary wake pushes, but cannot read encrypted
  application payloads, forge paired-device requests or replies, or authorize an operation.
  **BLE does not provide tracking privacy:** when enabled, the phone advertises the constant
  `PASSHKEY_SERVICE_UUID` (with no rolling tag) whenever it has an active or pending pairing or is
  actively pairing, so nearby observers can detect and track it; leave BLE disabled (the Android
  default) and use the relay to avoid BLE emissions.
- **Unprivileged local Android apps:** Blocked from capturing sensitive screens or tapjacking
  prompts via `FLAG_SECURE`, overlay hiding (`minSdk = 31`, Android 12+), and filtering of both
  fully and partially obscured touches, and excluded from Android backups and device transfers
  (including device-protected storage domains). On Android's `passhkey://pair` custom URI scheme
  (kept `BROWSABLE` for system-camera scanning and self-built APKs), another installed app can
  register the same scheme to intercept a QR scanned outside Passhkey, and webpages/apps can
  trigger the pairing preview; pairing attestation, the 128-bit fingerprint check, TLS-exported
  relay bearers, strict URI validation, and first-wins queueing prevent silent impersonation.
- **Harvest-now, decrypt-later observers:** Pairing (`passhkey/pair/1`) and private-key import
  (`passhkey/import/1`) use hybrid post-quantum key exchange (`SecP384r1MLKEM1024`), and device
  identities are hybrid (ML-DSA-87 + P-384). Other operational channels (`passhkey/1`) and the
  relay QR wrapper (`passhkey/qr`) mix a 384-bit (or 256-bit) external PSK with ephemeral P-384
  ECDH, preserving confidentiality against a quantum observer as long as the PSK stays secret.
  Those non-import channels do **not** provide post-quantum forward secrecy: an adversary who
  later steals the PSK and breaks P-384 can decrypt recorded signing/sync metadata (not imported
  private keys, which require `passhkey/import/1`).

### Trusted components and assumptions

- The Android OS, hardware keystore (StrongBox/TEE), and biometric stack on the phone.
- Confidentiality and integrity of the out-of-band pairing QR code or link, and the user
  comparing the phone's fingerprint during pairing.
- The user inspecting approval prompts—especially SSHSIG digests, unknown SSH servers, key
  imports, and CA certificate subjects.
- The local SSH client's own `known_hosts` verification (phone-side host naming is UX, not a
  substitute for `known_hosts`).

### Out of scope

- **Compromised phone OS or hardware:** Root access on the phone can tamper with app memory,
  bypass UI prompts, or extract CPU-tier or software-only keys (though StrongBox/TEE keys
  remain hardware-bound).
- **Availability and traffic analysis:** A hostile relay, push service, or nearby BLE jammer
  can disrupt delivery or suppress cancellations. Operational TLS payloads (`passhkey/1` and
  `passhkey/import/1`) are padded to 1 KiB buckets (the `passhkey/pair/1` ACK and `passhkey/qr`
  wrapper are not), which reduces size leakage but does not prevent timing or volume correlation.
- **State rollback:** Phone state seals detect tampering, not restoring a valid older snapshot
  from the same installation, which can also roll back replay counters.
- **Original imported keys on desktop:** Importing an existing desktop key copies it into
  Android Keystore; the original desktop file remains exportable until you remove it.

---

## Identities and signature contexts

A device identity authenticates **protocol messages**, not SSH users. The desktop and phone
each generate a software ML-DSA-87 + ECDSA P-384 key pair. They must be able to authenticate
handshakes and wake traffic unattended. These keys are distinct from user SSH keys, Android
attestation keys and the release owner's APK signing keys. A valid device signature does not
mean a human approved anything.

[Device identities](../crates/passhkey-crypto/src/identity.rs) reuse the SSH composite key and
signature encoding so there's one parser and verifier for this algorithm. For message `M`,
both components cover `"CompositeAlgorithmSignatures2025" || label || 0x00 || SHA-512(M)`,
where `label` is `COMPSIG-MLDSA87-ECDSA-P384-SHA512`, the context length is zero, and
ML-DSA also uses the label as its signing context. **Both** components must verify; a classical
signature alone is not a fallback. The composite label identifies the algorithm, not the operation:
callers construct distinct signed inputs for pairing, relay control frames, wake grants and
import. The operational TLS handshake instead authenticates possession of a pairing-derived PSK.

Passhkey's [binary codec](../crates/passhkey-protocol/src/codec.rs) uses little-endian integers,
fixed-width fields without prefixes and a `u32` byte count for variable byte strings and UTF-8.
This is not SSH's big-endian wire encoding, even when the field contains an SSH blob. The
[protocol vectors](../crates/passhkey-protocol/tests/vectors.rs) exercise the encodings, retries
and rejection of mismatched transcripts.

## Pairing

Each desktop pairs with at most one phone because of how SSH clients select keys [^1].
Device identities are ML-DSA-87 + ECDSA P-384. Pins are SHA-256 of the public SSH blob;
displayed fingerprints are the first 128 bits in grouped hex. Names are labels, not pins.

**Invitation.** The desktop issues a 300 s [QR code or link](../crates/passhkey-protocol/src/pairing/qr.rs)
(`passhkey://pair?...`). Base43 fits QR alphanumeric mode without URI escaping. The payload
carries version 1, the full desktop pin, a random 32-byte seed, Unix expiry,
hostname and transport choice. The phone requires `now < expires_at <= now + 360` (60 s
clock allowance). Native scans and deep links give the WebView a preview and a single-use
handle, not the URI; manually pasted links necessarily pass through the WebView. The phone
requires biometric confirmation showing the desktop name, transport and fingerprint.

Keep the invitation private and verify its origin. A substituted QR can pin an attacker's
desktop; a copied seed lets someone else answer as a candidate phone, but not sign as the
pinned desktop. HKDF-SHA384 with no explicit salt derives a public 16-byte invitation ID
(info `passhkey/1/qr-channel\0`) and a separate 32-byte rendezvous key
(`passhkey/1/qr-rendezvous\0`) from the seed. The relay gets neither seed nor key.

**One transport per invitation.** BLE carries the signed hello openly. For remote pairing
the QR adds a temporary phone-side room capability (SHA-256 of a random desktop bearer)
and either a default-broker flag or SHA-256 of the canonical HTTPS base URL including path.
The phone must already have the matching service configured; the QR cannot supply a URL.
Inside WSS the **phone** initiates `passhkey/qr` TLS to the desktop. This wraps the
entire exchange to hide the hello's desktop identity and hostname from the relay.
The desktop tracks up to 32 binder-verified random attempt IDs per invitation to reject
replays. The temporary room confers no access to the paired room.

**Authenticated exchange.** Inside that wrapper, or directly over BLE, the **desktop**
is the TLS client. See the [TLS profiles](#operational-tls-channels) and
[pairing transcript](../crates/passhkey-protocol/src/pairing/exchange.rs). Below, `D(name)`
means `passhkey/1/<name>\0`, `||` concatenation, and exporter labels have the prefix
`EXPORTER-passhkey-1-`. Hashes use [binary wire encoding](../crates/passhkey-protocol/src/codec.rs),
not display strings.

1. **Desktop → phone.** The desktop signs SHA-512 of `D(agent-hello) || Q || unsigned_hello`.
   `Q` hashes the compact QR bytes with SHA-512, appending the resolved broker ID and
   rendezvous key to the hash input for remote pairing. The hello includes version,
   invitation ID, expiry, hostname, `skip_attestation`, desktop key and exact TLS
   ClientHello. The phone checks expiry, invitation reuse, QR fields, pin, signature
   and PSK binder before replying.
   Let `H` be SHA-512 of the full signed `AgentPairHello`.
2. **Handshake.** The desktop verifies server Finished before sending client Finished.
   The phone verifies the latter before issuing a grant or requesting
   [hardware attestation](#hardware-attestation). Unless the signed skip flag is set
   (`--no-verify-hardware`), Android attests a throwaway hardware P-256 key and the app
   requests its immediate deletion. The challenge is SHA-256 of
   `D(pair-attestation-challenge) || E || phone_pin || H`, where `E` is the 32-byte
   `pair-attestation` export with context `H`. This ties the evidence to this handshake
   and identity; it does not attest the identity key or every SSH key.
3. **Encrypted ACK.** The phone signs SHA-512 of `D(phone-ack) || B || payload`, with
   the 48-byte `phone-binding` export over `H` as `B`. The exact payload includes the
   phone key and name, attestation chain, initial key list (count only if compressed
   size exceeds 10 KiB), and, for remote pairing, a signed 365-day wake grant bound to
   both identities and the invitation. The desktop checks the signature, grant and
   attestation policy. These checks alone cannot identify the intended handset:
   `passhkey pair` requires explicit TTY confirmation after displaying the evidence
   and asking the user to compare the phone fingerprint with the app.
4. **Shared state and confirmation.** Both sides compute `T` as SHA-512 of
   `D(confirmation) || H || encoded_ACK` (invitation ID and length-prefixed tagged TLS
   ciphertext). The pairing ID is the first 16 bytes of SHA-256 of `D(pairing-id) || T`.
   The `operational-psk` exporter with context `T` yields the 48-byte long-lived secret;
   `relay-bearer` with `H || pairing_id || broker_id || grant_id` yields the 32-byte
   remote desktop bearer. Neither can be reconstructed from the QR alone.

Client Finished, ACK and `PairComplete` append HMAC-SHA256 over the step (`finished\0`,
`ack\0` or `complete\0`) and TLS records, keyed by the 32-byte `pair-flight` export with
invitation ID as context. Checking this tag before OpenSSL prevents a forged flight from
corrupting the only live TLS stream. Exact retries reuse cached flights, not new TLS writes.
The desktop may regenerate a hello under the same QR before accepting the server flight,
but a live phone session accepts only the original hello. Losing the link after that
commitment and before a verified ACK requires a new invitation.

**Commit and recovery.** The phone saves a pending pairing (at most eight) and records
the invitation **before releasing the ACK**. It rejects active and pending invitation IDs
and keeps a history across unpair until expiry (256 entries, earliest expiry evicted
first). The desktop commits only after confirmation, then releases `PairComplete`
containing encrypted `T` on the same channel. If that message is lost, an admitted,
replay-checked operational request before invitation expiry also promotes the pending
pairing, even after a phone restart. Thus the phone trusts proof of the new PSK, not
proof that a human answered the desktop prompt. Promotion replaces an active entry for
the same desktop key. Replacing an existing pairing with `passhkey pair --replace`
rotates that key atomically on desktop commit: **unpair the old entry on the phone**
to revoke the previous PSK and retire its wake grant. Re-pair to renew an expired grant.

---

## Transport and virtual TLS channels

A virtual channel is an in-memory TLS stream, not a socket. For paired operations the
desktop can race the **same TLS flight** over BLE and WSS; different flights can win on
different paths. The phone checks transport eligibility, then uses the same channel,
replay and approval state for both. Neither a connection nor a delivery receipt authorizes
an operation.

### Transport isolation

**Public HTTPS/WSS.** The [OpenSSL connector](../crates/passhkey-protocol/src/https.rs)
uses bundled Mozilla roots instead of system roots for consistent trust across platforms.
It omits TUBITAK because its external `.tr` constraint is absent from the DER. OpenSSL
checks DNS/IP SANs (no CN fallback or partial wildcards). Verified paths require RSA
2048–8192, P-256/P-384/P-521 or Ed25519 keys; non-anchor signatures require Ed25519 or
RSA/ECDSA with SHA-256/384/512 (also explicit SHA-2 for PSS MGF1). TLS 1.3 and ECDHE
TLS 1.2 allow AES-GCM or ChaCha20-Poly1305. No redirects, renegotiation or session reuse:
a custom connector avoids the HTTP adapter re-enabling a session cache across QR, wake
and paired connections. This removes a resumption identifier, not IP or timing correlation.

There is no HTTPS CRL/OCSP/CT check. Public roots authenticate service endpoints, including
downloads of Google's unsigned revocation list and GrapheneOS's separately signed manifest.
They do **not** authenticate devices or replace the pinned Android attestation roots.

**Bluetooth LE.** When enabled, the phone advertises the constant `PASSHKEY_SERVICE_UUID`
for any active or pending pairing or during BLE pairing. There is no device name or
rolling tag: even a rotating tag would leave a distinctive service UUID. The desktop
prefers a cached link, tries up to three operational connections per flight (4 s HELLO
reply wait), and caches a new link only after TLS authentication. Failed authentication
puts the peripheral on cooldown. Probing can reveal the pairing ID or signed hello to
an unrelated peripheral. Neither GATT addresses nor bonding are trusted; a nearby device
can track, forward or disrupt traffic.

GATT writes and notifications fragment a tagged message using little-endian transfer ID
(u32), index and count (u16 each). [Reassembly](../crates/passhkey-protocol/src/ble.rs)
accepts reordered chunks and ignores duplicate indices; only complete messages reach the
protocol. Sparse storage, 64 KiB/5,500 chunks per message, eight transfers per reassembler
and 30 s expiry bound unauthenticated input even at ATT MTU 23. Android separates up to
eight sender addresses and also limits write rate, prepared writes and queue sizes.

**Paired WSS.** Each endpoint multiplexes up to 16 live routes on one outbound socket
per remote peer. For [stateless room selection](../worker/README.md#relay-contract),
the phone stores SHA-256 of the exported desktop bearer as its own bearer. That hash
alone cannot claim the desktop socket, but the desktop can derive the phone bearer and
displace its socket. The relay sees both; neither authenticates the peer end to end. The
paired socket uses the zero outer stream, with the flight's reply handle as logical
stream ID. The desktop zeros the request's pairing ID on WSS; the phone restores it
from local state and checks the handle before channel processing. The relay can still
correlate traffic by room.

The [endpoints](../crates/passhkey-protocol/src/remote/direct.rs), not the relay, retry.
A heartbeat (30 s interval, 3 s pong timeout) and jittered backoff handle stale sockets.
Reconnect replaces the writer; only still-live exchanges retry their bytes. Requests
back off from 0.5 to 5 s. A phone-signed `ACCEPTED` slows retries to 5 s rather than
stopping them: a prompt delivered over BLE may need its cached reply recovered over WSS.
The phone signs `RESPONSE`; for DATA it retries every second for up to 7 s awaiting a
desktop-signed `RECEIPT`. Control signatures bind pairing, stream, nonce, kind and
request (`ACCEPTED`) or reply digest. The desktop checks routing and signature **before**
sending a receipt, then verifies TLS and the operation binding.
See [Remote wake and resume](#remote-wake-and-resume) for wake policy.

### Operational TLS channels

**TLS profiles.** [Virtual TLS](../crates/passhkey-protocol/src/channel/tls.rs) authenticates
with a high-entropy external PSK rather than a public hostname. It requires TLS 1.3,
`TLS_AES_256_GCM_SHA384`, the expected ALPN and the specified ephemeral group. No
certificate fallback, PSK-only exchange, tickets, session resumption or 0-RTT. OpenSSL's
“reused” flag indicates selection of the supplied PSK template, not a previous session.
The server must send Finished in its first flight, not a HelloRetryRequest. Application
data waits for server authentication to avoid early-data replay.

| ALPN | Input secret / public 16-byte PSK identity | Group | KDF context |
| --- | --- | --- | --- |
| `passhkey/pair/1` | QR seed / invitation ID | SecP384r1MLKEM1024 | ALPN |
| `passhkey/qr` | Rendezvous key / attempt ID | P-384 | SHA-256(`passhkey/qr/1\0` + temporary phone bearer) |
| `passhkey/1` | Operational PSK / random channel ID | P-384 | Operational, mode 1 |
| `passhkey/import/1` | Operational PSK / random channel ID | SecP384r1MLKEM1024 | Operational, mode 2 |

The [PSK schedule](../crates/passhkey-protocol/src/channel/psk.rs) uses RFC 8446 external
binders, **not** RFC 9258 imported PSKs. Instead of sharing one raw key across protocols,
HKDF-SHA384 (no explicit salt) derives 48 bytes with info
`passhkey/1/tls13-external-psk\0 || identity || context`. Operational context is
`ALPN || 0x00 || mode || reply_handle || timestamp_le64`, so the binder covers these
otherwise public routing choices. The phone rejects `PrepareImport`, `InstallWrapped`
and `InstallSplitHybrid` outside `passhkey/import/1`. Signing, key sync and public certificate
attachment use smaller P-384 handshakes. These and the QR wrapper trade post-quantum
forward secrecy for smaller flights: later secret compromise plus a break of P-384 exposes
recorded traffic. A stolen operational PSK permits TLS impersonation in either direction
but cannot itself produce a device signature, SSH signature or biometric approval.

**Framing.** An operational [envelope](../crates/passhkey-protocol/src/envelope.rs)
length-prefixes header and flight separately (u32 little-endian). The header carries version,
kind, route (pairing ID or reply handle), and 41 bytes of routing data: tag, channel ID,
random 16-byte reply handle and a little-endian u64 (Unix seconds for HELLO or sequence
for DATA). Replies echo the routing data. The first DATA carries client Finished plus
the request **after** server authentication; the phone verifies Finished before reading it.
Flights are limited to 60 KiB and contain complete TLS records. TLS application messages
use a **big-endian** u32 length and at most 48 KiB. Operational JSON is zero-padded to
1 KiB multiples before framing; padding is checked, but buckets, timing and handshake
mode remain visible. Pairing and QR messages lack this padding.

TLS authenticates ordered records, but feeding a forged record into a shared stream can
destroy it before the honest copy arrives. Every DATA flight therefore appends HMAC-SHA256
keyed by the 32-byte `EXPORTER-passhkey-1-flight-mac` export with context
`pairing_id || channel_id || mode`. It covers `passhkey/1/flight-mac\0`, direction, mode
and the length-prefixed header and TLS bytes. Verification is constant-time and precedes
buffering or TLS input. The desktop can discard a misrouted or bad-MAC reply and keep
waiting on other paths. A TLS error consumes the stream; during setup the desktop can
still try a fresh HELLO on remaining paths before application dispatch.

**Lifetimes and retries.** The [phone](../crates/passhkey-protocol/src/channel/server.rs)
accepts new HELLO timestamps within ±60 s and remembers binder-verified channel IDs through
that window in RAM (256 per pairing, 1,024 total). Incomplete handshakes expire after 45 s
and have separate caps (8 per pairing/transport, 16 per transport, 32 total). These limit
flooding, not denial of service: shared limits can force eviction or refusal. Live channels
(16 per pairing, 64 total) expire after 15 minutes idle or 24 hours total. Age uses the
greater of elapsed monotonic and wall time to include suspend. No live TLS state survives
process death.

The [desktop](../crates/passhkey/src/transport.rs) checks payload size before wake or
counter reservation and uses one channel per in-flight request. Signing, certificate
attachment and each private import leg start fresh: losing a channel must not trigger
automatic resubmission with a new ID. Only read-only sync can reuse an idle `passhkey/1`
stream and retry on a fresh channel with a new ID. A pooled attempt gets half the page
budget to leave time for recovery. `timeout.device` bounds setup or an entire
sync page (10 s default, 20 s on Windows with Bluetooth); `timeout.signing` bounds each
other exchange including setup (180 s default). Both cap at 600 s. Retries share the
original deadline. Receivers check pairing, creation no later than expiry, and expiry
between now and 660 s ahead; clock skew can still cause early rejection.

### Replay protection, cancellation, and key-list refresh

**Two sequences.** A channel sequence orders DATA from zero. Exact duplicate flights
can retrieve the cached server handshake or most recent unexpired reply without advancing
TLS or dispatching twice. Independently, the desktop reserves a durable little-endian
128-bit request counter per pairing after size checks and channel setup, before sealing
each operation or sync page. Crashes may skip numbers. Replies must match type, request
ID, expiry and the SHA-512 digest of `passhkey/1/flight-digest\0 || request_envelope`,
including the flight MAC. This binds the reply to more than a routing handle.

The phone's [replay window](../crates/passhkey-protocol/src/counter.rs) rejects previously
seen IDs and all IDs at or below a contiguous floor. Concurrent channels can arrive out of
order. Gaps close when filled, lazily after 60 s measured from higher arrivals, or
lowest gap first above 512 sparse entries. The phone persists the high-water mark before
exposing prompts, installing keys or returning sync results. Restart closes all lower gaps:
a late first delivery can be lost rather than reopening a consumed ID.

**Cancellation is best effort.** On timeout, shutdown, pairing replacement or applicable
client disconnect, the desktop tries for up to 5 s on paths that might have dispatched
an unanswered signing or import request, while the original channel is still usable.
Import disconnects interrupt preparation and certificate review, not installation.
`CancelRequest` uses the next DATA sequence on that channel, the same target ID and
request digest, and its own 60 s expiry. If it overtakes the request, the phone buffers
one MAC-verified flight, processes both in TLS order and dispatches only the matching
cancellation, consuming the ID. Otherwise cancellation can dismiss still-pending work,
not undo a signature or installation. A transport can delay first delivery or suppress
cancellation; timeout does not prove failure. SSH user authentication signatures remain
bound to the original session, unlike general SSHSIG signatures.

**Key-list refresh.** After local edits the phone can notify connected relay peers,
including unexpired pending pairings. `KEYS_CHANGED` signs a pairing-bound nonce and
timestamp, not key metadata. The desktop checks ±60 s freshness and a bounded in-memory
nonce cache. A notice only triggers authenticated sync; neither notices nor startup sync
send wake pushes. See [public-key sync](#public-key-sync) for snapshot validation.

---

## Remote wake and resume

**A wake is a hint, not a request.** The [Worker](../worker/README.md) runs both an HTTPS
broker that asks Firebase Cloud Messaging (FCM) to wake Android and a WSS relay that forwards
live traffic. A wake grant authorizes pushes, a relay bearer routes frames, and neither
authenticates an operation. Only the endpoints run the [paired channels](#operational-tls-channels).
A compromised service can disrupt delivery and waste battery, not grant SSH access.

### Opt-in and token registration

Android starts with both transports off. A Bluetooth-only setup does not initialize Firebase
or contact the Worker. On desktop, `bluetooth.enabled` defaults to `true`, and `passhkey pair`
uses the relay unless given `--ble-only`. Both devices default to `https://passhkey.jmgao.dev/api`.
[Pairing](#pairing) commits to the locally selected `wake_url`; neither an invitation nor a push
can supply a destination.

Changing the URL or enabling the relay requires biometric confirmation on the phone.
Editing alone is local. Enabling fetches [public Firebase options](../worker/README.md#public-android-config-contract)
so self-hosting needs no custom APK. The phone validates the options, but the broker chooses
the Firebase project. Firebase auto-initialization and notification delegation default off.

1. The phone signs its FCM token, identity, broker, grant epoch floor and timestamp (±120 s).
   An existing binding needs no new challenge. For a new token, the broker sends a random
   256-bit challenge via FCM so knowing someone else's token alone cannot establish ownership.
2. Only during a local, in-memory enrollment or refresh window (at most 60 s) does the phone
   sign the challenge with its identity, broker and **local** token hash. The broker checks
   the matching claim (120 s lifetime) and atomically rotates the token; the old binding
   remains usable until confirmation. This proves reachability assuming honest FCM delivery,
   not hardware identity.
3. Initial setup waits for confirmation (polling `/ready` for up to 30 s after a challenge).
   Startup refresh and token rotation do not poll. A delayed challenge or process death can
   leave registration incomplete; a saved Firebase configuration alone never enables relay access.

### Wake authorization and revocation

The [wake protocol](../worker/README.md#wake-broker-contract) binds every signed message to
SHA-256 of the canonical HTTPS base URL, including its path, so another broker cannot reuse it
under a different audience. During pairing the desktop checks the phone-signed grant against
both identities, the invitation and broker. It signs each wake over the grant digest, priority
flag, fresh 96-bit nonce and 30-second expiry. A copied grant alone cannot authorize a wake.

The edge verifies both signatures before involving the shared registry. The registry checks
the registered key, expiry, revocation and replay state, re-verifies the signatures and commits
the nonce and quota before calling FCM. [Separate limits](../worker/README.md#storage-limits-and-privacy)
reserve a push budget for token rotation. A desktop can still exhaust the phone's wake budget
or falsely claim interactivity. The broker cannot inspect the operation.

**Unpair on the phone** to remove local authority immediately. The phone persists signed
revocations for the original broker, including for discarded pending pairings. It advances
`min_epoch` to the oldest remaining remote pairing's epoch (including unexpired pending ones)
or the next epoch if none remain. One floor invalidates all older grants; individual IDs revoke
newer ones without cutting off older desktops. Retries require that broker to be enabled.
Until revocation reaches it or the grant expires, a removed desktop may still trigger pushes.
Neither revocation nor token rotation recalls a push already admitted.

Disabling the relay cancels pending relay work and stops local relay access without unpairing
or disabling BLE. FCM token deletion is best effort, not broker-side erasure. To switch brokers,
remove remote pairings and disable the relay first. Grant expiry also stops paired relay use
in both clients; re-pair to renew after 365 days.

### Reconnect and delivery

The desktop requests a wake alongside the first relay flight even on a warm socket: a successful
write need not mean Android is awake. Only signing uses high priority. Explicit sync (first page)
and import exchanges, including certificate attachment, use normal priority. Background sync
sends no push. A push failure does not stop the socket exchange.

Android checks the configured sender and rejects notification payloads before SDK display.
Apart from challenges, it accepts only the data field `passhkey_wake: reconnect`. There is
no command, pairing ID, URL, secret or end-to-end proof of freshness. To avoid naming a peer
to FCM, the handler probes **all** pairings with valid grants for the enabled broker in parallel,
including unexpired pending ones. A repeated or forged hint can trigger this work again.
The seven-second wake budget bounds the wait for socket activity, not the user's approval time.

The [relay](../worker/README.md#relay-contract) has no mailbox. Clients reconnect independently
and retry live flights. A signed delivery receipt is not approval. A signing notification
carries a handle, not resumable credentials. The phone rechecks relay eligibility, expiry and
the digests of the live request and displayed details before replying on the original logical
stream. [Expired or cancelled requests](#replay-protection-cancellation-and-key-list-refresh)
cannot be resumed. Process death loses pending approvals and channel state; retry from the desktop.

### What third parties can observe

- **Wake broker:** Client IPs, phone public keys and FCM tokens, desktop public keys and grants
  presented for wakes, revocations, timing and requested priority. The wake API receives no
  relay bearer, pairing ID or SSH payload.
- **FCM:** Project, token, timing, priority, TTL and challenge or reconnect data. The Worker
  does not forward device public keys, grants or signed wake requests to Google.
- **Relay:** Both peers' IPs, bearer headers, streams, connection lifetimes and traffic patterns.
  It sees handshake flights, control frames and routing metadata (including channel IDs,
  handshake mode, timestamps or sequence numbers). Paired requests zero the pairing ID on WSS,
  but the room is stable. The same operator can correlate relay and broker traffic.
- **Passive network observers:** IPs, timing, sizes and potentially hostnames, not HTTPS/WSS
  headers or bodies. Operational payloads use 1 KiB buckets; pairing ACKs and the QR wrapper
  do not. Padding does not prevent traffic analysis.
- **BLE observers:** The constant `PASSHKEY_SERVICE_UUID` makes presence trackable. Peers
  receiving BLE probes can see `AgentPairHello` during pairing or the pairing ID in operational
  request headers.
- **Attestation endpoints:** During `passhkey pair` and `passhkey keys import` (unless
  `--no-verify-hardware` is set), Google's attestation revocation-list host sees the desktop's IP
  address and fetch timing, including in `--ble-only` mode. `grapheneos.org` sees the same only
  when verifying a `SelfSigned` device not already in `allowed_verified_boot_keys` with
  `trust_grapheneos = true`.

---

## Signing and approval

The [agent](../crates/passhkey/src/ssh_agent.rs) and the
[phone](../mobile/src-tauri/src/request_manager.rs) independently
[parse the bytes to sign](../crates/passhkey-crypto/src/ssh_request.rs). They accept only
signed-form `SSH_MSG_USERAUTH_REQUEST` for `ssh-connection` and SSHSIG, not arbitrary data,
unsigned key probes or trailing bytes. Both check the requested identity and sign flags.
For login, the embedded public key or [certificate](#user-certificates) and algorithm must
also match. The phone uses its own keys and pairing record, not the desktop's cache or a
description of what the caller wants signed.

**What proves the destination?** By default the phone requires both halves of OpenSSH's
host binding:

- `publickey-hostbound-v00@openssh.com` puts the server's host key in the bytes the user
  signs, alongside the session ID (1–128 bytes), username and credential. By itself this
  only says which key the client supplied.
- `session-bind@openssh.com` supplies the host key and its signature over the SSH session
  ID (the initial exchange hash). The agent verifies the signature; the phone verifies
  it again and requires the exact session ID and host key from userauth. A proof alone
  cannot make plain `publickey` host-bound: a malicious server could sign another
  session's ID with its own key to mislabel a login to a different server. Even both
  checks together do not prove the session is still live or that the user initiated it.

On one agent connection, up to four forwarding binds may precede one terminal bind.
Malformed, invalid, excess, duplicate-session or post-terminal binds disable signing on
that connection rather than falling back to an unverified login. The agent rejects login
to a forwarding-hop session ID, a terminal bind mismatch, and SSHSIG after a terminal bind.
Forwarded connections have a separate budget (16 of 64); the agent drops the local jump
host's `target_host` hint. The phone verifies each supplied hop signature, but neither the
forwarding flag nor the order or completeness of the path is signed. A compromised desktop
can omit hops. The warning describes reported forwarding, not proof of where a request began.

Enabling `allow_unverified_public_key` requires biometrics. It permits direct plain
`publickey` with or without a bind, and host-bound login without a terminal proof even
when forwarded. Neither qualifies for verified status or a new pin. A supplied invalid
login proof still fails. Both endpoints reject plain `publickey` on reported forwarded
connections (`ssh -A`) even with this option enabled.

**What the user recognizes.** The full review shows the paired desktop's saved name and
a 64-bit prefix of its identity hash. This identifies the pairing, not a process or
operator. The phone maps SHA-256 host-key fingerprints to names across desktops, not
names to keys: `localhost` can mean a different host on every desktop. For a new verified
key, the user can approve once without saving or save a name with approval. An untrusted
client hint (e.g. from Linux `/proc`) can prefill the name. A collision warns and leaves
the field blank, never replacing a pin. Names are 1–64 printable ASCII characters, unique
after folding case and whitespace and stripping trailing dots. Renaming or forgetting an
existing pin requires biometrics. A known key uses its saved name regardless of the hint.
This cannot distinguish servers sharing a key or authenticate DNS, the first-use hint,
or a lookalike server. Check new fingerprints independently; the SSH client still needs
its own `known_hosts` policy.

**SSHSIG** signs a namespace (1–256 UTF-8 bytes), empty reserved field, hash algorithm
and exact-length SHA-256 or SHA-512 digest. Full review shows the namespace, key
fingerprint, algorithm and full digest. The phone never sees the document or Git object:
compare the digest against independently trusted content. Unlike login, SSHSIG binds
neither a session nor a certificate. The UI marks a requested certificate's CA as
unbound: the signature can be presented with another credential for the same key.

**Consent and release.** The [phone](../mobile/src-tauri/src/ingress.rs) saves replay
state under the state lock before prompting; a failed save discards the prompt. The
[Android review](../mobile/plugins/tauri-plugin-passhkey/android/src/main/java/dev/passhkey/plugin/SignApprovalActivity.kt)
reloads the pending request by handle; a notification can deny but cannot authorize
signing. Full review uses `FLAG_SECURE`, hides overlays, filters obscured touches and
briefly disables approval on presentation to avoid taps carrying over between requests.
The notification can go straight to biometrics only for verified, known logins with no
reported forwarding and a username matching `[A-Za-z0-9._-]{1,32}`. This keeps ambiguous
usernames out of the compact prompt, which includes short key and, when used, CA fingerprints.

Each signature requires a fresh, serialized `BIOMETRIC_STRONG` prompt, without PIN or
password fallback. Keystore authorizes an operation, not the text the user read. The
[phone app](../mobile/src-tauri/src/approval.rs) must keep the displayed request, original
bytes, flags, identity and request digest together. Interrupted authorization can return to
pending; process death loses the live request. Denial, authenticated cancellation, expiry,
unpairing, disabling the transport, losing the required key or certificate, or a trust
edit invalidating the displayed decision prevents a late result from being released.
The phone rechecks authorization at commit and saves any new pin before caching a reply.
Cancellation cannot recall a released signature.

The [desktop](../crates/passhkey/src/transport.rs) verifies the returned SSH signature
against the original bytes, subject key and exact flags and checks that the pairing
has not changed before returning it. After an authenticated user denial it suppresses
retries with other keys for the same pairing and SSH session (up to 128 digests in memory
for ten minutes). This limits repeat prompts from SSH fallback, not new sessions or a
malicious desktop.

---

## Algorithms and key storage

**SSH identities.** The phone supports Ed25519, ECDSA P-384 with SHA-384, RSA-3072/4096
and two composites: `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384`. Classical keys have
broader interoperability. Composites add post-quantum authentication without relying
on ML-DSA alone, at the cost of larger messages and requiring support at both ends.
For RSA, `ssh-rsa` is the key format only. Exactly one agent flag must select PKCS#1
v1.5 with `rsa-sha2-256` (`0x02`) or `rsa-sha2-512` (`0x04`); SHA-1 is disabled.
All other keys require zero flags. Session-bind verification also accepts P-256 and
RSA sizes from 2048 through 16384 bits, but not SSH host certificates.

[Composite SSH signatures](../crates/passhkey-crypto/src/keys.rs) use the
[composite representative](#identities-and-signature-contexts) with the label for the
selected algorithm and hedged (randomized) ML-DSA signing. The prefix and label separate
these component signatures from ordinary SSH signatures. The phone verifies **both** components against the stored
composite key before release, including after import, so a mismatched sealed seed cannot
silently yield a different credential. Neither component is offered separately. The
desktop verifies every algorithm, not just composites.

**Where the secrets live.** The SSH algorithm does not specify storage. Passhkey's
[Keystore manager](../mobile/plugins/tauri-plugin-passhkey/android/src/main/java/dev/passhkey/plugin/KeystoreManager.kt)
probes individual capabilities, preferring StrongBox and trying ordinary Keystore on
unsupported operations. It test-signs with a disposable Ed25519 key because some devices
can generate but not use one. Generation requires biometric approval and requests an
unlocked device for key use. Generation and signing check actual `KeyInfo`, including
strong-biometric policy, hardware enforcement for hardware keys and the required
per-operation or timed authorization. Signing rejects a lower level than recorded.
The default excludes software-only storage.

- **StrongBox / TEE:** The private key signs inside a dedicated secure element or the
  main processor's trusted execution environment, respectively. `BiometricPrompt`
  authorizes that specific `Signature` operation. The UI's “Trusty” denotes the TEE
  security level, not verification of a particular TEE implementation.
- **CPU (sealed):** Without hardware Ed25519, generation can instead seal an Ed25519
  seed or both seeds of ML-DSA-44 + Ed25519 under a hardware AES-256-GCM key. Each
  signature requires a biometric-authorized decryption `Cipher`. Generated seed blobs
  use a 96-bit IV, a 128-bit tag and the alias and key type as associated data to prevent
  substitution. Signing runs in app memory; hardware protects unwrapping, not the
  plaintext seed once released.
- **Hybrid (hardware + CPU):** The classical key signs in hardware; the CPU signs with
  a 32-byte ML-DSA seed sealed under AES-256-GCM. The reported level is the weaker of the two
  Keystore keys. Android accepts only one `CryptoObject` per prompt, so the classical
  signature remains per-operation while the companion AES key accepts strong biometric
  authentication within five seconds. **Any** strong biometric authentication on the
  device can open that window for code in Passhkey's UID. The app starts decryption
  within the window but releases the seed only after the classical signature succeeds.
  The window starts at recognition, not confirmation; the app asks to skip extra system
  confirmation, which Android may override. On authorization expiry before unwrapping,
  it can prompt once more with fresh operations for the same request, never on cancel
  or with an extended deadline.
- **Software-only:** Biometric opt-in permits new generation when a signing or wrapping
  key lacks hardware backing. Strong biometrics are still requested, but a compromised
  OS or software Keystore can bypass software enforcement. Disabling the option does
  not upgrade or disable existing keys. [Private-key imports](#importing-keys) never
  use this fallback.

Enrollment invalidation is off by default: newly enrolled strong biometrics can use
existing keys made under that policy. Enabling invalidation trades that risk for possible
permanent loss of access on enrollment changes. The setting applies only to subsequent
generation and import; disabling it requires biometric confirmation.

### Public-key sync

A paired desktop can read the phone's public keys, IDs, labels,
certificates and protection metadata without biometric approval. No private keys or
sealed seeds are synced. Storage claims come from the phone, not per-key attestation.
Listing identities uses the cache so an offline phone need not wake. An unknown signing
identity can trigger a rate-limited local refresh; the cache never authorizes signing.

To fit BLE frames, [key sync](../crates/passhkey-protocol/src/key_sync.rs) pages a
zstd-compressed snapshot in 8 KiB chunks. Each authenticated page commits to the same
revision and SHA-256 of the entire compressed list. The desktop checks order, bounds,
digest and a 256 KiB decompression limit before publishing a changed list. A matching
first page including the whole-list digest can confirm a cached multipage list without
fetching the rest. Older revisions cannot overwrite newer ones. Validation checks ID
and label bounds, unique IDs and public blobs, recomputed algorithms and fingerprints,
and certificate subjects, intervals and uniqueness. A stale cache can advertise an
unusable key; the phone still checks its own current state.

---

## Hardware attestation

By default the desktop checks fresh Android Keystore evidence before committing a pairing
or sending wrapped private material. The two checks answer different questions:

- **Pairing** attests a throwaway, hardware-generated P-256 signing key (SHA-256). The
  [pairing challenge](../crates/passhkey-protocol/src/pairing/exchange.rs) binds a dedicated
  TLS exporter, the phone identity hash and the signed hello digest. The app requests
  deletion after collecting the chain. This ties the evidence to the exchange; it does
  **not** certify that the phone identity key or any SSH key in the snapshot lives in hardware.
- **Import** attests the actual recipient of the [wrapped key](#importing-keys). The leaf
  must describe a hardware-generated RSA key of the advertised size, authorized only for
  wrapping with SHA-256 OAEP. If the MGF digest authorization is present it must allow
  MGF1-SHA1. A pairing attestation cannot substitute for this check: it says nothing about
  who can unwrap a later transfer.

The [desktop verifier](../crates/passhkey/src/import_key/hardware_attestation.rs) applies
the following policy to both operations:

- **Certificate path.** Only the bundled Google RSA and EC roots are trust anchors. The
  verifier checks the built path's dates and CA constraints, requires a single Android
  `KeyDescription` on the non-CA leaf and none on its issuers, and checks the exact
  32-byte challenge and hardware authorizations. It requires `attestationVersion >= 3`,
  `keymintVersion >= 4` and matching attestation and key security levels (TEE or StrongBox).
  The minimum is 112-bit security (RSA 2048–8192 or EC P-256/P-384/P-521), except for the
  [temporary RSA-1024 leaf](#importing-keys). RSA-PSS signatures require SHA-256/384/512
  for both the digest and MGF1. A non-root EKU, if present, must allow client authentication;
  requiring digital-signature key usage would exclude wrapping keys.
- **Revocation.** Even over BLE, verification requires a live download of Google's
  [status list](https://android.googleapis.com/attestation/status). The desktop rejects
  any listed serial on the verified path, including the root. It compares locally, without
  submitting the chain. The list relies on [HTTPS](../crates/passhkey-protocol/src/https.rs)
  with bundled Mozilla roots for authenticity. Fetch or parse failure blocks verification;
  there is no separate revocation bypass.
- **Boot.** Hardware must report a locked bootloader and nonzero 32-byte `verifiedBootKey`
  and `verifiedBootHash`. `Verified` is accepted directly. For `SelfSigned`, a relocked
  device alone is insufficient: the boot key must match `[attestation] allowed_verified_boot_keys`
  or, by default, GrapheneOS's signed [list](https://grapheneos.org/attestation.json).
  The desktop contacts GrapheneOS only for a local miss with `trust_grapheneos = true`.
  It verifies `attestation.json.sig` over the exact bytes with either pinned OpenSSH signer
  (P-521 or Ed25519), namespace `attestation keys`. The timestamp must meet both the built-in
  and saved desktop floors and be at most one day in the future. Saving the highest timestamp
  limits rollback, but does not prove the list is the latest. This policy trusts a boot
  authority, not a specific OS image or minimum patch level.
- **App.** `attestationApplicationId` (tag 709) must name exactly the expected package and
  report at least one signing certificate SHA-256 digest. Every reported digest must be
  allowed, but not every pin must be present. Explicit `app_signing_cert_sha256`
  values replace the built-ins. Only `dev.jmgao.passhkey` defaults to the
  [release pins](RELEASING.md#release-owner-create-the-android-keystore-once); an empty
  pin set fails closed. Android supplies this tag in `softwareEnforced`, so the check relies
  on the trusted boot chain and OS. It authenticates the signer, not the APK contents,
  version freshness or running process integrity.

**Opt-outs.** For a self-build, prefer [configuring its pins](../README.md#hardware-attestation-and-self-built-apks).
`disable_app_pinning = true` or `--disable-app-pinning` drops both package and signer checks:
another app on an accepted OS can obtain qualifying hardware evidence. `--no-verify-hardware`
skips the entire check for that command, including boot and revocation. Pairing still requires
fingerprint confirmation. Import still checks the paired identity's approval signature and
parses the RSA recipient certificate, but a compromised peer can now supply an extractable
key and read the private material. Neither switch enables software import on the phone.

## Importing keys

`passhkey keys import` **copies** a key. The CLI reads a regular OpenSSH file (at most
64 KiB), decrypts it locally if needed and [checks the key pair](../crates/passhkey-crypto/src/openssh.rs)
by signing and verifying a fixed message. The CLI wraps the key itself; neither the agent
nor the phone receives the passphrase or plaintext key over the wire. Import cannot undo
prior exposure, protect against a compromised source desktop or erase the file or its backups.

**Offer and approval.** Import takes two requests: offer the public key, then install
wrapped material. Both require [hybrid TLS](#operational-tls-channels) (`passhkey/import/1`,
`SecP384r1MLKEM1024`) with the same pairing and a foreground phone app. The phone persists
replay state before review or installation. `PrepareImport` carries the SSH public blob, a
fresh 32-byte desktop nonce and whether to skip attestation. The phone rejects duplicates
and checks hardware capabilities before review. The native dialog shows the desktop name,
algorithm, full SHA-256 fingerprint, storage mode, enrollment policy and a warning if
attestation was skipped. Compare the fingerprint with the intended key. Approval requires
a strong biometric; this is an app-level check, not a `CryptoObject` authorization of the
staging key or proof of a biometric event to the desktop.

After approval, Android generates a temporary RSA-2048 wrapping key. KeyMint imports at
the wrapping key's security level, so the phone tries StrongBox only if it supports the
classical algorithm and, for hybrids, AES-GCM. Unsupported StrongBox generation can fall
back to TEE. Capability probes do not guarantee secure import support; there is no software
fallback, even if enabled for key generation.

The [protocol](../crates/passhkey-protocol/src/key_import.rs) binds the two requests as follows:

1. The phone derives the attestation challenge as a domain-separated SHA-256 hash of
   `phone_id_pk`, `pairing_id`, the public blob, desktop nonce and enrollment-policy bit.
   This prevents reusing evidence from a different pairing, offer or policy.
2. `HardwareApproved` carries a random 16-byte grant, the policy bit, the certificate chain
   (just the recipient certificate if verification was skipped) and a signature by the
   phone identity key. The domain-separated SHA-512 digest covers pairing ID, grant,
   nonce, derived challenge, public blob and the ordered chain, with length framing.
   The [CLI](../crates/passhkey/src/import_key.rs) always verifies this signature, even
   if attestation is off: knowing the channel PSK alone must not let a peer substitute
   its own wrapping key. By default it then verifies the chain, reports the app, boot
   state and hardware level, and saves any GrapheneOS timestamp **before wrapping**.
3. The phone retains one in-memory grant, scoped to the pairing, approved key, mode,
   wrapping size and enrollment policy. It expires at the earlier of the offer deadline
   and 60 seconds after preparation. Once `InstallWrapped` or `InstallSplitHybrid` claims
   the grant, even a failed installation consumes it.

**Key wrapping.** TLS protects the transfer in transit. Android's
[SecureKeyWrapper](https://developer.android.com/privacy-and-security/keystore#ImportingEncryptedKeys)
keeps the classical private key out of phone app memory, even where TLS terminates.
For each wrapper the [CLI](../crates/passhkey/src/import_key/wrapper.rs) generates a fresh
AES-256 transport key and 12-byte IV. AES-GCM encrypts the key material with the exact DER
`keyDescription` as associated data and a 16-byte tag. RSA-OAEP encrypts the transport key
to the staging key. SHA-256 with **MGF1-SHA1** and an all-zero transport-key mask match
Android's `WrappedKeyEntry` convention; SHA-1 here is not a signature digest.

- A classical import wraps a sign-only PKCS#8 key with no `AUTH_TIMEOUT`: each signature
  requires hardware-enforced strong biometric authentication.
- A hybrid import uses the same approval and recipient for two independent wrappers:
  the classical key (Ed25519 or P-384) and a fresh, raw, decrypt-only AES-256-GCM key
  (`MIN_MAC_LENGTH = 128`, `AUTH_TIMEOUT = 5`; see [why](#algorithms-and-key-storage)).
  That second key seals **only** the 32-byte ML-DSA seed. Its separate 60-byte record is
  a 12-byte nonce, ciphertext and 16-byte tag, with
  `passhkey-split-hybrid-v1:<hex grant>:<composite SHA256 fingerprint>` as associated data.
  The phone stores the public blob's SHA-256 digest with this record and reconstructs
  the associated data from it and the grant-derived alias when signing. It does **not**
  decrypt or validate the seed at install. A wrong seed can make the key unusable;
  the phone verifies each assembled signature against the approved composite key and
  request before release.

**Enforcing the offer.** An authenticated desktop can still send a wrapper with a weaker
policy. Both Rust and [Kotlin](../mobile/plugins/tauri-plugin-passhkey/android/src/main/java/dev/passhkey/plugin/SecureKeyWrapper.kt)
parse the outer DER and require a byte-for-byte canonical description for the approved
algorithm and policy, including `USER_AUTH_TYPE = 2` and no extra tags. Kotlin also checks
the encrypted transport length against the staging key. After KeyMint unwraps the keys,
the [importer](../mobile/plugins/tauri-plugin-passhkey/android/src/main/java/dev/passhkey/plugin/WrappedKeyImporter.kt)
checks `KeyInfo` for secure-import origin, hardware level, purpose, cryptographic parameters
and hardware-enforced authentication, and compares the classical public key with the
approved component. The signing and companion AES keys must be at the same hardware
level. Android can report Ed25519 size as `-1`; the DER must still specify 256 bits and
the Ed25519 public key must be 32 bytes.

**Commit and recovery.** Android Keystore and phone state cannot commit atomically.
The [phone](../mobile/src-tauri/src/key_import.rs) journals the grant before installation
(up to eight pending per mode), refuses alias reuse, and rechecks cancellation, pairing,
transport, expiry, key and protection before saving. It commits the key metadata, sealed
seed if any, activity and key-list revision together with removal of the journal entry.
Failure triggers alias cleanup. Before publishing state on restart, the phone retries
deletion only for journaled installs without a committed key, retaining failed cleanups.
It never infers orphanhood just from missing metadata. The importer deletes the staging
key on success and attempts deletion on failure, cancellation or grant expiry. Grants die
with the process; the importer sweeps leftover staging aliases at initialization and
before preparing another key.

**Receipt.** Only after saving does the phone return `Stored`. This is a channel-authenticated
reply bound to the install request, not an independently signed receipt, attestation of the
installed SSH key or proof it can sign. A peer impersonating the phone with a stolen PSK
could fake this reply, unlike `HardwareApproved`. The CLI checks the public blob, algorithm,
fingerprint, tier, authentication policy, enrollment setting and attested hardware level.
Without attestation it accepts either reported hardware level except that RSA-1024 staging
requires TEE. Cache refresh is separate. Interrupting an install or losing its reply does
not undo it; use `passhkey sync` to reconcile. **Keep the original until a signature from
the imported key verifies.**

**Enrollment binding.** The phone's “Invalidate keys on new biometric enrollment”
setting applies to new imports and generated keys, never retroactively. Both parts of
a hybrid import use the same policy. With invalidation off (the default), the `USER_SECURE_ID = 1`
placeholder selects the GateKeeper root SID. Newly enrolled strong biometrics can then
use the key. With invalidation on, `USER_SECURE_ID = 2` selects the biometric SID and
the phone also requires `KeyInfo` to report invalidation. Neither policy allows PIN or
password authentication. For root binding the phone relies on the exact SID placeholder:
a signed/unsigned comparison in Android can misreport a root SID with its high bit set
as enrollment-bound.

**RSA-4096 size fallback.** The [Trusty HAL](https://android.googlesource.com/platform/system/core/+/android-17.0.0_r1/trusty/keymint/src/keymint_hal_main.rs#39)
limits the entire serialized request to 4,000 bytes, including the opaque staging key blob.
The Pixel 10 Pro needed 4,235 bytes for an RSA-4096 import with an RSA-2048 wrapping key.
Android doesn't expose that size. After approval, Passhkey probes the TEE staging key with
a synthetic RSA-4096-sized wrapper and a deliberately incompatible OAEP digest. This
lets the app tell whether a request reached KeyMint without decrypting anything. Only if
the large request returns `INVALID_ARGUMENT` and a shorter control reaches KeyMint's
`INCOMPATIBLE_DIGEST` check does it replace the staging key with a fresh RSA-1024 key.
Unknown results keep RSA-2048. No version allowlist or cached downgrade survives an OTA.

Only an RSA-4096 signing key can use this exception. The CLI warns before transfer and
by default verifies the selected TEE wrapping leaf, not the phone's size probe. The
phone binds the grant to that key size.

The weaker RSA-OAEP layer protects the AES transport key **inside** hybrid TLS. An attacker
who obtains the wrapper and factors the temporary RSA-1024 public key could recover the
SSH private key even after staging-key deletion. The SSH key itself remains RSA-4096;
only hardware unwraps it. No CA, pairing key, signature algorithm or biometric policy
is relaxed for this fallback.

**Android enrollment bug.** With invalidation enabled, Android 17
[`keystore2`](https://android.googlesource.com/platform/system/security/+/android-17.0.0_r1/keystore2/src/security_level.rs#965)
selects the first strong biometric secure ID (SID) for the single
[`biometricSid` argument](https://android.googlesource.com/platform/hardware/interfaces/+/android-17.0.0_r1/security/keymint/aidl/android/hardware/security/keymint/IKeyMintDevice.aidl#523)
of `importWrappedKey`. KeyMint's `FINGERPRINT` label covers strong face unlock too.
For enrollment-bound keys, the [framework](https://android.googlesource.com/platform/frameworks/base/+/android-17.0.0_r1/keystore/java/android/security/keystore2/KeyStoreCryptoOperationUtils.java#82)
requires **every** current biometric SID. On a Pixel 10 Pro with both Class 3 face
and fingerprint enrolled, signing with imported keys failed with
`KeyPermanentlyInvalidatedException` before either biometric could be used.
Enrollment hadn't changed. Passhkey now initializes a signing operation before
accepting an import so Android can report an unusable key immediately.

On the same Pixel with invalidation off, both Ed25519 and ML-DSA-44 + Ed25519
imports succeeded with verified TEE attestation. Two signatures from each imported
key verified independently. A key generated on the phone with invalidation enabled
also worked with both biometrics. The failure is independent of wrapping key size.

Passhkey cannot reliably count enrolled strong authenticators through the public SDK.
`canAuthenticate(BIOMETRIC_STRONG)` checks whether **any** qualify. Android 17's
[`getEnrollmentStatus()`](https://android.googlesource.com/platform/frameworks/base/+/android-17.0.0_r1/core/java/android/hardware/biometrics/BiometricManager.java#751)
is a system API, and sensor strength does not establish enrollment. Passhkey warns
when enabling invalidation and never silently switches an import to the root SID.

---

## User certificates

OpenSSH user certificates let servers trust a CA (`TrustedUserCAKeys` or
`cert-authority`) rather than update every server on key rotation. Three decisions
are separate: the CA issues a credential, the phone attaches it, and `sshd` decides
whether to accept it. A valid signature proves integrity under the embedded CA key,
not that the CA is trusted, the username is authorized or the certificate is unrevoked.
A large offline RSA CA need not fit the phone's Keystore. Its signatures protect
integrity, not confidentiality, but a future forgery against a still-trusted classical
CA could authorize a new key even if today's user keys are post-quantum.

**Issuance.** [`passhkey keys sign`](../crates/passhkey/src/import_key/certificate.rs)
syncs the phone's keys and freezes a signing plan before reading the local CA private
key. It validates the subject blobs and algorithms, recomputes SHA-256 fingerprints,
and shows the subjects, reported protection, individually quoted principals, extensions
and validity. By default it selects **all** subjects and requires interactive TTY
confirmation showing the count. An explicit `--key-fingerprint` list preapproves only
those keys; every requested fingerprint must match. There is no `--yes`. Verify the
fingerprints independently: a phone can report someone else's public key, and bounded
terminal labels and principals can be truncated.

The default principal is the local username. The CLI grants the usual `ssh-keygen`
permissions (PTY, user rc, X11, agent and port forwarding), backdates the start by
five minutes for clock skew, and defaults to 90 days (`--valid-days` 1–36,500;
`--no-expiry` for perpetual). The CA key stays on the desktop and is dropped before
attachment. **Rejecting attachment cannot undo issuance.** A compromised CA desktop
can issue credentials without the phone. Use a separate trusted CA and
`passhkey keys attach-cert` for a certificate issued elsewhere.

**Attachment.** The [parser](../crates/passhkey-crypto/src/openssh.rs) accepts only
user certificates with a supported subject, nonempty validity interval and verifiable
signature. It rejects DSA, RSA CAs below 2048 bits and SHA-1 signatures. It strips
unsigned comments and derives metadata and the certificate fingerprint from the signed
blob. The line is capped at 16 KiB; key IDs, principals and options have individual
bounds. Before review the [phone](../mobile/src-tauri/src/key_import.rs) requires a
matching local subject, rejects expired certificates and checks that the resulting key
fits both the 32 KiB receipt and the sync list. An identical attachment is a no-op.

Each change requires biometric consent, not a signature by the subject key. Review
shows the paired desktop and short hash, subject/CA/certificate fingerprints, key ID,
serial, validity, principals, critical options and extensions, plus a summary of any
certificate being replaced. [Android](../mobile/plugins/tauri-plugin-passhkey/android/src/main/java/dev/passhkey/plugin/CertificateFormatting.kt)
truncates long list items and key IDs at 512 UTF-16 code units. After approval the
phone rechecks the live request, unchanged key and certificates, expiry and size.
The desktop checks the receipt for the exact certificate and subject and one entry
for that issuer. Multiple attachments are not atomic.

Only one certificate per CA per key is retained. A future-dated replacement immediately
displaces the old one, potentially leaving a gap. Future starts, shorter expiry and
lower serials trigger warnings, not rejection: serials need not increase (the CLI
chooses random nonzero serials). Removal requires biometrics and targets the exact
certificate fingerprint. Neither removal nor replacement revokes copies elsewhere.

**Use.** The agent offers active certificates before their raw key. Both sides check
`valid_after <= now < valid_before` against their own clocks, so expired or future
certificates can sync without being usable. OpenSSH may request the raw identity to
sign login bytes containing its certificate. The desktop sends the raw key identifier
to avoid transmitting a large certificate twice; the phone requires the exact embedded
certificate to be attached to that key. The approval deadline cannot outlive it.
Removing or replacing it invalidates dependent approvals, not use of the raw key.
A server that also accepts the raw key need not enforce the certificate's restrictions.

---

## Local interfaces

### Desktop agent and control sockets

The [SSH agent](../crates/passhkey/src/ssh_agent.rs) accepts repeated SSH agent frames
(big-endian `u32` length, nonempty payload up to 256 KiB).
The CLI uses a [separate control endpoint](../crates/passhkey/src/control_ipc.rs)
(`.ctl` suffix on Unix, `-control` on Windows). Forwarding the SSH agent must not also forward
the ability to pair a phone, import keys or stop the daemon. Only forward the SSH endpoint.

- **Peer authentication:** Unix listeners use `0600` sockets in owner-only directories, check
  ancestors, and require the peer UID to match the effective UID. The control client also
  checks the server UID. A failed probe alone doesn't justify unlinking a socket: connection
  refusal and a matching socket inode are required. Windows uses local-only named pipes with
  a current-user DACL and first-instance protection. The server checks the client SID after
  reading the first bounded frame (Windows requires a read before impersonation) but before
  dispatch. The control client restricts impersonation to identification and verifies the
  pipe owner before sending. See [IPC security](../crates/passhkey/src/ipc_security.rs).
- **Control framing:** One request and one reply per connection. Each is a little-endian
  `u32` length, then a nonempty JSON body of at most 1 MiB: `{"version":1,"message":…}`.
  Both ends check the version before parsing the command (`cmd`) or reply (`status`). Each listener allows
  64 connections. Only 32 control calls can hold slow import/sync slots so waiting on the
  phone doesn't consume all capacity for status and shutdown.
- **Authority:** The OS account, not an executable or a per-process token, is the boundary.
  The control protocol has no additional MAC or encryption. A same-user program can request
  a QR secret, drive or abort pairing, and change desktop state. For daemon-assisted pairing,
  the daemon holds the TLS session and verifies the ACK; the CLI checks attestation and asks
  for confirmation before requesting commit. The daemon does not independently witness that
  prompt. A channel ID selects one of up to four live pairing sessions across calls; it
  does not authenticate the CLI. A relay offer must match the daemon's configured broker.
  These checks protect an honest CLI from a hostile transport, not from a compromised desktop.
- **Lifecycle:** Status probes can check the state path before reusing an agent; a timeout
  or malformed reply is not proof that no daemon exists. [Shutdown](../crates/passhkey/src/start_server.rs)
  normally uses a control RPC. On Linux the fallback prefers a pidfd after rechecking the
  control peer and executable, to avoid signaling a recycled PID. Process names are a safety
  check, not authentication.

### Android app boundary

The release WebView loads packaged assets. The [CSP](../mobile/src-tauri/tauri.conf.json)
restricts sources and forbids embedded frames and form submissions. The main window's
[core permissions](../mobile/src-tauri/capabilities/default.json) allow adding and
removing event listeners. The WebView is still a trusted component: it can invoke
registered application commands, including settings and key management. Native code keeps
plaintext private keys out of the JS bridge. The [pairing](#pairing) preview handle selects
a staged invitation, not an authenticated desktop. Pasting a link, unlike scanning it in
the app, exposes its seed to the clipboard and WebView.

A deep link or notification is a request to show UI, not a signature or a grant. The
[merged manifest check](../scripts/verify_android_manifest.py) runs on the release variant
because dependencies can add exported components or change permissions during manifest
merging. Signing and certificate approval activities are not exported. Native code resolves
pending requests in the live process; saved notification data cannot recreate a TLS session.

## State at rest

Until the first release, Passhkey keeps state, wire and control IPC formats at version 1.
A matching version does not guarantee compatibility between development builds.

- **Desktop:** Persists versioned (`version = 1`, checked before full deserialization; no legacy
  migration) device identity, pairing PSK, relay bearer, cached-key revision, monotonic
  GrapheneOS attestation timestamp, and replay counter atomically (syncing in-memory state if
  parent-directory `fsync` fails after `rename`, while still returning an error).
  A [single writer](../crates/passhkey/src/state.rs) holds a separate lock file because
  replacing the state file would replace its inode. The writer durably reserves a checked
  128-bit counter before sending: losing a number on a crash is safer than reusing it.
  Changing pairings resets the counter and advances an in-memory generation; stale pairing
  attempts cannot overwrite a newer commit.
  Windows seals the serialized `DiskState` JSON in a versioned user-scoped DPAPI envelope
  with `pOptionalEntropy` label `passhkey/desktop-state/v1\0` (not a secret), and checks
  ownership, DACLs and reparse points. Unix stores **unencrypted** JSON in a single-link
  `0600` regular file (opened with `O_NOFOLLOW | O_NONBLOCK`) inside an owner-only directory
  with ancestor checks. Protect backups accordingly. Status IPC never returns PSKs or relay bearers.
- **Android:** Stores versioned (`version = 1`, checked before full deserialization) binary
  MessagePack records in `noBackupFilesDir/passhkey_mobile_state.bin` (non-backed-up, excluded
  from cloud backup and device transfer along with device-protected domains). The
  [frame](../mobile/src-tauri/src/storage/format.rs) contains a big-endian `u32` sealed
  length, the sealed private record, then the exact metadata bytes. The private record
  includes SHA-256 of those bytes, checked **before** metadata decoding. This keeps bulky
  public data out of the Keystore operation without allowing metadata substitution.

### Android state keys

The Android Keystore key `passhkey_mobile_state_wrap` seals identity, pairing secrets, relay
bearers, trust policy, host history, replay state and the activity key with AES-256-GCM
(12-byte IV, ciphertext, 16-byte tag; AAD `passhkey-mobile-state`). Background BLE and FCM
must resume while locked, so this key requires **no biometric or unlock**. Its security
level is inspected but software backing is not rejected. It is separate from user-auth
SSH keys. Unsealing never creates a missing key. A version or integrity failure stops
loading rather than overwriting the original file. Non-Android release builds of
`passhkey-mobile` are rejected at compile time.

Key IDs, public keys, labels, storage tiers, certificates, desktop public identities,
broker IDs and signed grants/revocations remain readable with raw file access. Nonempty
activity history is one unpadded AES-256-GCM ciphertext in the metadata, with a fresh
32-byte key and 12-byte nonce per snapshot and AAD `passhkey-mobile-activity-v1`. This
hides individual entry boundaries, not overall length or the presence of activity. The four
public FCM options (`noBackupFilesDir/passhkey-fcm.json`) and notification/key-failure
`SharedPreferences` are unsealed and versioned. A valid old snapshot still authenticates;
atomic replacement and authenticated storage do not establish freshness.

## Release verification

Three checks answer different questions. See [release instructions](RELEASING.md) for
the commands and [release verifier](../scripts/release.py) for the exact acceptance rules.

1. **Who distributed these bytes?** Verify detached OpenPGP signatures on both APKs,
   the Linux executable and the checksum manifest against an independently trusted
   fingerprint. Recompute the manifest. Downloading the key and its fingerprint from
   the same untrusted mirror would let the mirror replace both.
2. **What can Android install?** The owner uses APK Signature Scheme v3.2 with P-521
   and ML-DSA-87 on API 37+, and the same P-521 certificate under v3 for older supported
   releases. The latter cannot enforce the post-quantum signature. The release verifier
   requires both schemes and checks each role against independently obtained certificate
   digests. This is stricter than checking whether a single device accepts the APK.
   Android key attestation reports app identity, not a hash of the installed APK.
3. **What was built?** Rebuild a separately identified source revision and its pinned
   submodule. Compare the Linux executable and **unsigned** APK byte for byte. Signing
   happens separately so independent builders need no release keys. The signed APK
   comparison permits only zero alignment padding, the APK Signing Block and the ZIP
   directory offset adjustment; comparing extracted files would miss changes to the
   container. Repeatability on one machine alone cannot rule out a compromised toolchain
   or a malicious source revision.

---

[^1]: When authenticating, an SSH agent offers its key list, the SSH client asks the server
      which key matches, and the server picks one to sign. If that key lives on an unavailable
      phone, OpenSSH does not retry with another key. Pairing a desktop with multiple phones
      would therefore require every key on every phone or strictly disjoint `authorized_keys`
      across servers—neither is useful in practice (use per-host SSH config if you really want
      that).
