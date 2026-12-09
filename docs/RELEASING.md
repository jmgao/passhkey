# Passhkey releases

Only `passhkey` (Linux) and `passhkey-unsigned.apk` are reproducible build
outputs. `passhkey.apk` is the same Android payload signed for installation.
`SHA256SUMS` covers all three, and each of the four files has a detached
OpenPGP signature (`.asc`). No build, packaging or verification step uploads
anything.

Use a clean checkout of the reviewed release commit, including submodules.
Obtain the following **independently of the release download**:

- `SIGNER`: the release owner's full 40-hex OpenPGP primary fingerprint;
- `CERT_SHA256` and `PQC_CERT_SHA256`: the P-521 and ML-DSA-87 signing
  certificate SHA-256 digests (64 hex digits each, no colons), not the
  public key or APK digests;
- the intended source commit and the release owner's OpenPGP public key.

Set the named variables in your shell. Run commands from the repository root.
Use private working directories outside the checkout.

## Verify a release without secret keys

Put just the eight downloaded assets in `$assets`. Point `$public_key` at
the OpenPGP public key file. Use a fresh public-only keyring:

```sh
work=$(mktemp -d)
mkdir -m 700 "$work/gnupg"
nix develop --command env GNUPGHOME="$work/gnupg" gpg --batch --import "$public_key"
nix develop --command env GNUPGHOME="$work/gnupg" scripts/release.py verify "$assets" \
  --signer "$SIGNER" --cert-sha256 "$CERT_SHA256" --pqc-cert-sha256 "$PQC_CERT_SHA256"
```

The verifier checks all four signatures against the pinned fingerprint,
recomputes the manifest, and runs Android SDK `apksigner verify` with warnings
fatal. It pins both v3.2 signing certificates and requires the v3 signer
to match the classical certificate. It compares the APK bytes, allowing
only zero alignment padding, the APK Signing Block and the corresponding ZIP
central-directory offset change. No files, including `META-INF` entries,
are excluded from the comparison.

To check that the signed release corresponds to the intended source, rebuild
at that commit and compare **both** reproducible outputs:

```sh
nix develop --command scripts/verify-reproducible.sh "$work/rebuilt" &&
  cmp "$work/rebuilt/passhkey" "$assets/passhkey" &&
  cmp "$work/rebuilt/passhkey-unsigned.apk" "$assets/passhkey-unsigned.apk"
```

Stop on any failure. Only install `passhkey.apk`, never the unsigned APK.
The signatures alone don't establish which source revision was built.

## Release owner: create the Android keystore once

Before building the release, use a writable checkout on a trusted signing
host. Choose a new keystore path in a private directory outside the checkout.
The pinned shell uses JDK 25 for ML-DSA and JDK 21 for Gradle.

```sh
KEYSTORE=/private/path/passhkey.p12
nix develop --no-update-lock-file --command scripts/generate-keystore.sh "$KEYSTORE"
```

Choose a strong, unique password (at least 12 printable ASCII characters).
The PKCS#12 file contains two private keys and their self-signed certificates:
`p521` (secp521r1) and `mldsa87` (ML-DSA-87). Record the printed
`CERT_SHA256` and `PQC_CERT_SHA256` and publish these **public** fingerprints
through a trusted channel. Back up the keystore and password separately
and test restoration before release. **Reuse this keystore for updates.**
Never put it in the checkout or upload it.

The generator also fills `crates/passhkey/src/import_key/roots/apk-signing.sha256`
with the two raw 32-byte certificate hashes, P-521 first. Review and commit
**only this public pin file** before building the desktop client. To compare
it to the two printed fingerprints, run:

```sh
od -An -v -tx1 -w32 crates/passhkey/src/import_key/roots/apk-signing.sha256 | tr -d ' '
```

The generator refuses to replace populated pins. Use a disposable checkout
with an empty pin file for test keys.

Both scripts prompt without echo on a terminal. For automation, supply
one newline-terminated password on standard input from a secret manager,
not a command-line argument or environment variable.

## Release owner: build, sign and package

```sh
work=$(mktemp -d)
nix develop --command scripts/verify-reproducible.sh "$work/verified"
```

Use **only** that successful run's output. Packaging checks the supplied
checksums, not how the files were produced. Keep the directory under your
control; if transferring between machines, authenticate the checksums.

Sign on the owner's signing host, with `KEYSTORE` pointing at the existing
keystore. Android 17 (API 37) and later use APK Signature Scheme v3.2
(P-521 + ML-DSA-87); older supported platforms use v3 with the same
P-521 key. The script checks both signatures and the unchanged payload
before atomically replacing the destination. You can use the same path
for input and output, but keep the verified unsigned APK for packaging.

```sh
nix develop --no-update-lock-file --command scripts/sign-apk.py "$KEYSTORE" \
  "$work/verified/passhkey-unsigned.apk" "$work/passhkey.apk"
```

With that signed APK and access to the OpenPGP signing key, explicitly
request a new local release directory. The packager validates the build
checksums, Android signature, certificate and payload **before** signing.
It verifies the detached signatures before exposing the directory.

```sh
assets="$work/release"
nix develop --command scripts/release.py package "$work/verified" "$assets" \
  --signed-apk "$work/passhkey.apk" --signer "$SIGNER" \
  --cert-sha256 "$CERT_SHA256" --pqc-cert-sha256 "$PQC_CERT_SHA256"
```

## Optional publication

Set `tag` to the existing release tag. With an authenticated GitHub CLI,
check that the remote tag resolves to the reviewed commit and upload only
the verified files to a **draft**:

```sh
repo=jmgao/passhkey
commit=$(git rev-parse HEAD) &&
  test "$(gh api "repos/$repo/commits/$tag" --jq .sha)" = "$commit" &&
  nix develop --command scripts/release.py verify "$assets" \
    --signer "$SIGNER" --cert-sha256 "$CERT_SHA256" --pqc-cert-sha256 "$PQC_CERT_SHA256" &&
  gh release create "$tag" --repo "$repo" --verify-tag --draft \
    --title "$tag" --notes "Built from $commit" \
    "$assets/passhkey" "$assets/passhkey.asc" \
    "$assets/passhkey-unsigned.apk" "$assets/passhkey-unsigned.apk.asc" \
    "$assets/passhkey.apk" "$assets/passhkey.apk.asc" \
    "$assets/SHA256SUMS" "$assets/SHA256SUMS.asc"
```

Review the draft, tag and asset list. Publish the draft manually on GitHub
only after independent verification. Never upload keys or the work directory.
