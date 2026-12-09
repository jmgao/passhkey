#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 || $1 != /*.apk ]]; then
    echo "Usage: $0 /absolute/path/to/output.apk" >&2
    exit 2
fi

cd "$(dirname "$0")/../mobile"
project=src-tauri/gen/android
if [[ -e $project ]]; then
    echo "Build in a fresh checkout: mobile/$project already exists" >&2
    exit 1
fi

npm ci --no-audit --no-fund
cargo metadata --manifest-path src-tauri/Cargo.toml --locked \
    --format-version 1 --filter-platform aarch64-linux-android >/dev/null
npm run tauri android init -- --ci --skip-targets-install
cp -R android/app/src "$project/app/"
cp android/gradle/verification-metadata.xml "$project/gradle/"
cp android/gradle/wrapper/gradle-wrapper.properties "$project/gradle/wrapper/"
wrapper_sha256=497c8c2a7e5031f6aa847f88104aa80a93532ec32ee17bdb8d1d2f67a194a9c7
echo "$wrapper_sha256  $project/gradle/wrapper/gradle-wrapper.jar" | sha256sum -c -

export GRADLE_OPTS="${GRADLE_OPTS:-} -Dorg.gradle.daemon=false -Dorg.gradle.configuration-cache=false"
npm run tauri android build -- --ci --target aarch64 --apk -- --locked

build=$project/app/build
python3 ../scripts/verify_android_manifest.py \
    "$build/intermediates/merged_manifests/universalRelease/processUniversalReleaseManifest/AndroidManifest.xml"
install -m644 -T "$build/outputs/apk/universal/release/app-universal-release-unsigned.apk" "$1"
