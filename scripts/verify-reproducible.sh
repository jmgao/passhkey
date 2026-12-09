#!/usr/bin/env bash
# Run inside the locked flake shell. No credentials or build caches enter either build.
set -euo pipefail
umask 022

if [[ $# != 1 || -z $1 ]]; then
    echo "Usage: $0 OUTPUT_DIR" >&2
    exit 2
fi
: "${PASSHKEY_BUILD_PATH:?Run nix develop --command scripts/verify-reproducible.sh OUTPUT_DIR}"
export PATH=$PASSHKEY_BUILD_PATH
out=$(realpath -m -- "$1")
cd "$(dirname "$0")/.."
if [[ -e $out ]] && [[ ! -d $out || -n $(find "$out" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
    echo "Refusing to overwrite $out; use an empty output directory" >&2
    exit 1
fi
commit=$(git rev-parse --verify HEAD)
ssh_key=$(git rev-parse "$commit:vendor/ssh-key")
if ! git diff --quiet --ignore-submodules=untracked "$commit" -- ||
    [[ $(git -C vendor/ssh-key rev-parse HEAD) != "$ssh_key" ]]; then
    echo "Expected a clean checkout with git submodule update --init" >&2
    exit 1
fi
mkdir -p "$(dirname "$out")"
work=$(mktemp -d "$(dirname "$out")/.passhkey-build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

# Paths are part of the output (notably vendored OpenSSL's configured prefix).
# Expose the same paths, not the same files, to each compiler invocation.
build() {
    local root=$1
    mkdir -p "$root"/{src,home,out}
    git archive "$commit" | tar -x -C "$root/src"
    git -C vendor/ssh-key archive "$ssh_key" | tar -x -C "$root/src/vendor/ssh-key"
    printf 'builder:x:1000:1000:builder:/build/home:/bin/sh\n' > "$root/passwd"
    printf '127.0.0.1 localhost builder\n' > "$root/hosts"

    bwrap --die-with-parent --new-session --unshare-pid --unshare-ipc \
        --unshare-uts --hostname builder --unshare-user --uid 1000 --gid 1000 \
        --ro-bind /nix/store /nix/store --proc /proc --dev /dev --tmpfs /tmp \
        --ro-bind /etc/resolv.conf /etc/resolv.conf \
        --ro-bind "$root/passwd" /etc/passwd --ro-bind "$root/hosts" /etc/hosts \
        --symlink "$(command -v sh)" /bin/sh --symlink "$(command -v bash)" /bin/bash \
        --symlink "$(command -v env)" /usr/bin/env \
        --symlink "$SSL_CERT_FILE" /etc/ssl/certs/ca-certificates.crt \
        --bind "$root" /build --chdir /build/src --clearenv \
        --setenv PATH "$PATH" --setenv HOME /build/home --setenv USER builder \
        --setenv TZ UTC --setenv LC_ALL C.UTF-8 --setenv SOURCE_DATE_EPOCH 1704067200 \
        --setenv SSL_CERT_FILE "$SSL_CERT_FILE" \
        --setenv NIX_HARDENING_ENABLE "$NIX_HARDENING_ENABLE" \
        --setenv PKG_CONFIG_PATH "$PASSHKEY_PKG_CONFIG_PATH" \
        --setenv LD_LIBRARY_PATH "$PASSHKEY_LD_LIBRARY_PATH" \
        --setenv ANDROID_HOME "$ANDROID_HOME" --setenv ANDROID_SDK_ROOT "$ANDROID_SDK_ROOT" \
        --setenv ANDROID_NDK_HOME "$ANDROID_NDK_HOME" --setenv NDK_HOME "$NDK_HOME" \
        --setenv JAVA_HOME "$JAVA_HOME" --setenv GRADLE_OPTS "$GRADLE_OPTS" \
        --setenv RANLIB_aarch64_linux_android "$RANLIB_aarch64_linux_android" \
        --setenv CARGO_INCREMENTAL 0 \
        --setenv RUSTFLAGS '--remap-path-prefix=/build/src=/src/passhkey --remap-path-prefix=/build/home/.cargo=/cargo' \
        --setenv CFLAGS '-ffile-prefix-map=/build/src=/src/passhkey' \
        -- bash -euo pipefail -c '
            find . -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
            cargo build --locked --release -p passhkey --bin passhkey &
            linux=$!
            scripts/build-android.sh /build/out/passhkey-unsigned.apk
            wait "$linux"
            install -m755 target/release/passhkey /build/out/passhkey
        '
}

echo "Building $commit (1/2)" >&2
build "$work/first"
echo "Building $commit (2/2)" >&2
build "$work/second"

artifacts=(passhkey passhkey-unsigned.apk)
for file in "${artifacts[@]}"; do
    if ! cmp "$work/first/out/$file" "$work/second/out/$file"; then
        sha256sum "$work"/{first,second}/out/"$file" >&2
        exit 1
    fi
done
(cd "$work/first/out" && sha256sum "${artifacts[@]}" | tee SHA256SUMS)
mv -T "$work/first/out" "$out"
