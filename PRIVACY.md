# Passhkey privacy notice

**Bluetooth and Relay are off by default on Android.** On the desktop,
`passhkey pair` uses the relay by default. To avoid the relay and Firebase,
leave Relay off and run `passhkey pair --ble-only`. The desktop still fetches
public lists for the hardware checks below.

## On your devices

- **Signing:** The desktop gets signatures, not SSH private keys. Android
  checks your biometrics for each signature without sharing biometric data
  with Passhkey. Android Keystore protects keys directly or encrypts them for
  use in app memory. [Hardware protection](docs/SECURITY-MODEL.md#algorithms-and-key-storage)
  is the default. Software-only key generation is opt-in.
- **Pairing:** Both devices store identities and pairing secrets. The desktop
  caches public keys, labels and certificates. Importing a private key leaves
  the original file on the desktop.
- **History:** The phone remembers SSH servers and keeps up to 100 encrypted
  activity entries. These can include usernames, hostnames, key labels,
  timestamps, approval decisions and message hashes. Passhkey excludes app
  data from Android cloud backup and device transfer.

## Android permissions and Bluetooth

The in-app scanner uses the camera locally without saving images. Keep the QR
code private: it contains a one-time secret. Approval notifications can show
usernames and servers. Muting alerts in Settings doesn't disable Relay.

**Nearby devices** allows Bluetooth LE advertising and connections. A foreground
service keeps Bluetooth available with an ongoing notification. When Bluetooth
is enabled, the app advertises a fixed identifier while pairing or whenever a
pairing is active or pending. Nearby observers can track its presence. Bluetooth
traffic can reveal pairing IDs and, during pairing, the desktop hostname and
public identity.

## Desktop hardware checks

During pairing and key import, the desktop normally downloads Google's
Android attestation revocation list. For self-signed boot keys not trusted
locally, it also fetches GrapheneOS's signed list unless you disable
GrapheneOS trust.
These sites see your desktop's IP address and request timing. The desktop
verifies the phone's attestation locally without uploading it.
`--no-verify-hardware` skips the downloads **and** the hardware, verified
boot and app identity checks.

## Optional relay and push notifications

Relay uses internet access to reach `https://passhkey.jmgao.dev/api` or your
chosen service. For [self-hosting](worker/README.md), set the same URL on both
devices. The supplied setup still uses Cloudflare and Google, under the
operator's accounts.

SSH requests, key imports and replies are end-to-end encrypted over both
Bluetooth and the relay.

- **Cloudflare Worker:** The relay forwards messages without storing them
  for later delivery. It sees IP addresses, routing identifiers, timing and
  traffic volume. The wake service receives both devices' public identities,
  the phone's push token and signed permission to wake the phone.
- **Google Firebase Cloud Messaging (FCM):** Enabling Relay registers the phone
  for push delivery. Google sees the token, timing and priority. Pushes carry
  registration challenges or reconnect signals, not SSH requests. The phone
  builds approval notifications locally.

## Retention and deletion

- **Devices:** Delete keys or certificates, forget servers and clear Activity
  in the app. Unpairing blocks a client immediately and queues revocation of
  its wake permission. Clearing app storage or uninstalling can permanently
  destroy phone-only keys. To remove desktop pairing data, stop the agent and
  delete its `state.json` separately.
- **Relay:** Turning Relay off attempts to delete the FCM token, not the
  [Worker's records](worker/README.md#storage-limits-and-privacy). Confirmed
  phone identities and tokens have no fixed expiry or deletion endpoint.
  If FCM reports an unregistered token during a wake, the Worker clears it.
  The remaining phone record becomes eligible for cleanup after 365 days plus
  60 seconds with no outstanding revocations. Cleanup runs on later writes,
  as it does for expired challenges, push history and replay records. Other
  operators' logging and retention may differ.

For general privacy questions, use the [GitHub repository](https://github.com/jmgao/passhkey).
Don't post sensitive details publicly. For security-sensitive reports, follow
[SECURITY.md](SECURITY.md).
