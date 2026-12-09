# Unsigned ARM64 APK

`scripts/build-android.sh /absolute/path/to/passhkey.apk` is the Android
packaging step. Run it in the pinned build environment with a fresh checkout
(including `vendor/ssh-key`), `SOURCE_DATE_EPOCH=1704067200` and the same
Rust and C path remapping as the reproducibility check. Keep the shell's
`RANLIB_aarch64_linux_android` for vendored OpenSSL and `GRADLE_OPTS` for
Nix's patched `aapt2`. The script refuses to overwrite an existing
`mobile/src-tauri/gen/android` project. It neither needs `google-services.json`
nor signs or installs the app.

`npm ci` pins the Tauri CLI and thus the Android Studio template. The script
applies `mobile/android/app/src` **after** `tauri android init`: the template
alone lacks Passhkey's secure-window, overlay, back-button and inset handling
and launcher resources. The CLI regenerates the Rust plugin bindings and
runs the frontend, Cargo and Gradle builds. `universalRelease` contains only
`arm64-v8a` because Tauri is given exactly one target. The merged release
manifest must pass `scripts/verify_android_manifest.py` before export.

## Updating build inputs

- On a Tauri CLI update, compare a newly generated project with the overlay,
  especially `MainActivity.kt` and `AndroidManifest.xml`. Check the template's
  wrapper JAR SHA-256 and the distribution checksum in
  `mobile/android/gradle/wrapper/gradle-wrapper.properties` against
  [Gradle's published checksums](https://gradle.org/release-checksums/).
  The wrapper JAR may predate the distribution it downloads.
- Gradle checks Maven artifacts and metadata against
  `mobile/android/gradle/verification-metadata.xml`. To refresh after a
  dependency change, use a disposable checkout. After Tauri has generated
  the Gradle project and plugin settings, run:

  ```sh
  cd mobile/src-tauri/gen/android
  ./gradlew --no-configuration-cache --write-verification-metadata sha256 help
  ```

  Review new coordinates and validate checksums before copying the generated
  `gradle/verification-metadata.xml` back to `mobile/android/gradle/`. Repeat
  the release build from fresh sources with verification enabled.
