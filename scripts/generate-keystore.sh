#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C

if [[ $# != 1 || -z $1 ]]; then
    echo "Usage: $0 KEYSTORE.p12" >&2
    exit 2
fi
keytool=${PASSHKEY_SIGNING_JAVA_HOME:?Run in the pinned Nix shell}/bin/keytool
if [[ -e $1 || -L $1 ]]; then
    echo "Refusing to overwrite $1" >&2
    exit 1
fi

roots=$(dirname -- "$0")/../crates/passhkey/src/import_key/roots
pins=$roots/apk-signing.sha256
exec 9< "$roots"
flock -n 9
if [[ -s $pins ]]; then
    echo "Refusing to replace existing Android signing certificate pins: $pins" >&2
    exit 1
fi

set +x
unset password confirm
if [[ -t 0 ]]; then
    IFS= read -rs -p 'New keystore password: ' password
    echo >&2
    IFS= read -rs -p 'Confirm keystore password: ' confirm
    echo >&2
    if [[ $password != "$confirm" ]]; then
        echo "Passwords do not match" >&2
        exit 1
    fi
    unset confirm
else
    IFS= read -r password
fi
if [[ ! $password =~ ^[[:print:]]{12,}$ ]]; then
    echo "Use at least 12 printable ASCII characters for the PKCS#12 password" >&2
    exit 1
fi

work=$(mktemp -d -- "$(dirname -- "$1")/.keystore.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
store=$work/release.p12
tool() {
    printf '%s\n' "$password" | "$keytool" -storetype PKCS12 -keystore "$store" \
        -storepass:file /dev/stdin "$@"
}

tool -genkeypair -alias p521 -keyalg EC -groupname secp521r1 -sigalg SHA512withECDSA \
    -dname 'CN=Passhkey' -validity 36500
tool -genkeypair -alias mldsa87 -keyalg ML-DSA-87 -dname 'CN=Passhkey' -validity 36500

classical=$(tool -exportcert -alias p521 | sha256sum)
pqc=$(tool -exportcert -alias mldsa87 | sha256sum)
pending=$(mktemp -- "$pins.XXXXXXXX")
trap 'rm -rf -- "$work"; rm -f -- "$pending"' EXIT
python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' \
    "${classical%% *}${pqc%% *}" > "$pending"
chmod 644 "$pending"
ln -T -- "$store" "$1"
mv -T -- "$pending" "$pins"
printf 'CERT_SHA256=%s\nPQC_CERT_SHA256=%s\n' "${classical%% *}" "${pqc%% *}"
