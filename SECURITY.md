# Passhkey security policy

## Report a vulnerability privately

1. Sign in to GitHub and open [Passhkey security advisories](https://github.com/jmgao/passhkey/security/advisories).
   If **Report a vulnerability** is available, use it to submit a private report.
2. If you can't use that option, email Josh Gao at <josh@jmgao.dev> with the
   subject `Passhkey security report`. Start with a brief, non-sensitive
   summary and arrange a secure channel before sharing sensitive details.

Please don't open a public issue or pull request. Coordinate disclosure timing
with the maintainer before publishing details or a proof of concept.

## What to include

- Affected component, release or commit SHA, desktop and Android versions,
  and whether you used Bluetooth LE or the relay, as applicable.
- What access an attacker needs, what they can do, and minimal steps to
  reproduce with disposable keys and test devices. Include what the phone
  showed and what you approved, if anything.

Never send SSH or device private keys, passphrases, Android Keystore entries,
agent or app state, pairing QR codes or links, shared secrets, relay credentials,
or push tokens. Share only relevant excerpts from SSH debug logs or `logcat`.
Redact usernames, hostnames, addresses, key fingerprints, device identifiers,
and attestation data from excerpts and screenshots.

## Supported versions and scope

Passhkey is preparing its first release. There is no supported release yet.
Report issues against the current source and identify the exact commit tested.

Reports can cover the desktop SSH agent, Android app and Keystore integration,
pairing and transport protocols, [relay and wake broker](worker/README.md),
and [release signing and verification](docs/RELEASING.md). See the
[security model](docs/SECURITY-MODEL.md) for trust assumptions and known limits.
