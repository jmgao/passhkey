# Passhkey

Passkeys on mobile devices are almost strictly better than using a USB security key like the Yubikey:
- Phones are capable of biometric authentication, instead of just looking for a finger
- Phones have a screen that can show you what you're actually authenticating.
- Almost everyone has a mobile phone on their person at all times.

For SSH authentication, mobile devices have all of these benefits and are also able to support
post-quantum encryption with hybrid algorithms running a classical algorithm on the secure
element, and a post-quantum algorithm on the CPU.

Passhkey implements an SSH agent (supporting Linux, Windows, and Mac (probably)) that talks to an
Android application that implements the keystore.

Bluetooth LE is used when the devices are nearby, an external [self-hostable relay](worker/README.md)
is enabled by default if you want to ssh from devices that aren't in Bluetooth range without using
ssh-agent passthrough.

[Security model](docs/SECURITY-MODEL.md) · [Report a vulnerability](SECURITY.md) ·
[Privacy](PRIVACY.md) · [License](#license)

## Reproducing a release

On x86-64 Linux, check out the release commit and use Nix with flakes enabled.
The Android SDK requires accepting Google's SDK license (see `shell.nix`).
Run as an ordinary user with unprivileged user namespaces enabled for Bubblewrap:

```bash
git submodule update --init
nix develop --no-update-lock-file --command scripts/verify-reproducible.sh ../verified
```

The verifier requires a clean tracked tree and a new or empty output directory.
It builds the Linux agent and unsigned ARM64 APK twice from Git archives, using
separate source trees, homes, dependency downloads and build outputs. Both builds
see the same paths inside their namespaces, including the prefix compiled into
vendored OpenSSL. Allow network access for dependency downloads and disk space
beside the output directory for two clean builds. Only if both pairs match byte
for byte does the verifier write `passhkey`, `passhkey-unsigned.apk` and
`SHA256SUMS` to `../verified`.

Compare those hashes with the authenticated release checksums. See
[release signing and verification](docs/RELEASING.md) for how to check the
installable APK against the unsigned one. The Linux executable uses the pinned
Nix runtime; ordinary developer builds below are not the reference artifacts.

## Desktop Setup

Build from this checkout with Rust/Cargo 1.91 or later. Cargo builds vendored
OpenSSL (3.5 or later is required for hybrid TLS). Install a C toolchain, Perl
and Make. On Windows use Visual Studio C++ build tools and Strawberry Perl;
NASM enables optimized assembly. The Linux `shell.nix` includes the native
dependencies.

Run Cargo from inside this checkout so it picks up `.cargo/config.toml`.
Release builds use Rust fat LTO and strip symbols from the native artifacts.
Android builds only the `cdylib` library because also emitting an `rlib`
prevents Cargo from applying LTO to the `.so`.
The vendored OpenSSL build reads `.cargo/openssl/passhkey.conf` to omit unused
protocols and algorithms and optimize its C code for size in release builds.
Cargo does not track edits to that file. After changing it, clean `openssl-sys`
for the affected targets before rebuilding, for example:

```bash
cargo clean -p openssl-sys
cargo clean --manifest-path mobile/src-tauri/Cargo.toml --target aarch64-linux-android -p openssl-sys
```

To install the desktop agent:

```bash
git submodule update --init
cargo install --locked --path crates/passhkey
passhkey ssh-config >> ~/.ssh/config
```

Use `passhkey agent` to run in the foreground, or `passhkey start-agent` to
start in the background. Use `passhkey restart-agent` and `passhkey kill-agent`
to restart and stop it. Relay pairing and `passhkey sync` with a relay pairing
start the agent if needed, so later commands reuse its connection.

If you tap **Deny** during SSH login, the agent rejects subsequent Passhkey
keys and certificates for that SSH session without prompting again. To retry,
start a new SSH connection. The agent remembers up to 128 denied sessions in
memory for ten minutes. Automatic key rejections do not trigger this behavior.

### Hardware attestation and self-built APKs

Both `passhkey pair` and `passhkey keys import` verify Android Keystore
hardware attestation (including locked verified boot, Google's live revocation
list, and the attested APK package and signing certificate SHA-256 digest) by
default. Configure `[attestation]` in `config.toml` (or pass `--app-package`,
`--app-signing-cert-sha256`, `--disable-app-pinning`,
`--allow-verified-boot-key`, or `--no-trust-grapheneos`) for self-built APKs or
relocked custom ROMs:

```toml
[attestation]
app_package = "dev.jmgao.passhkey"
app_signing_cert_sha256 = ["<64-hex-sha256>"]
disable_app_pinning = false
trust_grapheneos = true
allowed_verified_boot_keys = []
```

The desktop client embeds the P-521 and ML-DSA-87 certificate digests from
`crates/passhkey/src/import_key/roots/apk-signing.sha256`, populated during
[release key generation](docs/RELEASING.md#release-owner-create-the-android-keystore-once).
An empty file leaves pinning fail-closed unless `app_signing_cert_sha256`
or `disable_app_pinning = true` is set. Pass
`--no-verify-hardware` to skip hardware attestation entirely (e.g., on
unlocked bootloaders or devices without hardware Keystore).

### Android import limitation: face and fingerprint

With **Invalidate keys on new biometric enrollment** enabled, an Android bug can
prevent key imports when both Class 3 face unlock and fingerprint are enrolled.
On a Pixel 10 Pro running Android 17, Android accepted the keys but rejected
signing before the biometric prompt. Both classical and hybrid imports were affected.

You can generate a new key on the phone instead, or turn off invalidation before
importing. With it off, newly enrolled strong biometrics can use the key. Changing
the setting doesn't affect existing keys. **Keep the original key until you've
verified a signature.** [Android bug details](docs/SECURITY-MODEL.md#importing-keys).

### RSA-4096 import

On phones where the KeyMint request is too large with the usual RSA-2048 wrapping
key, Passhkey automatically tries a temporary TEE-backed **RSA-1024 wrapping key**
and reports it before transfer. The SSH key stays RSA-4096. The smaller wrapper
is weaker if captured outside the hybrid TLS channel; the phone app still never
receives the plaintext RSA private key. See the [security model](docs/SECURITY-MODEL.md#importing-keys).

### Attaching SSH certificates

For `passhkey keys sign`, approve each certificate on the phone. If Passhkey is in
the background, tap the certificate notification to authenticate. If Android
stops the app before approval, retry the command. Ctrl-C sends a best-effort
cancellation for the pending attachment; it cannot undo certificates already saved.

### Importing a hybrid SSH key

Run `passhkey keys import <private-key-file>` with the Android app in the
foreground. An import can request a normal-priority wake if necessary, but
cannot bring the app to the foreground for approval. On supported phones, the Ed25519 or P-384
component signs in hardware; only the ML-DSA seed is unwrapped in app memory.
The public key and fingerprint do not change. A device that cannot securely
import both components rejects the import.

See [the security model](docs/SECURITY-MODEL.md#importing-keys) for the biometric policy.

## License

Passhkey is licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
Third-party components, including `vendor/ssh-key`, retain their own licenses.
