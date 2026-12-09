# Optional Android FCM

The same APK supports BLE-only use and optional Firebase Cloud Messaging (FCM).
Do not add `google-services.json`, Firebase resources, or a Firebase setup script
to the Android build.

After the user opts in, Rust fetches and validates the relay's **public** Android
Firebase configuration. It calls `PasshkeyNative::fcm_token(options)` with a JSON
object containing the string fields `projectId`, `appId`, `senderId`, and
`apiKey`. Android explicitly initializes the default `FirebaseApp` with those
options. The token goes only to Rust; Rust handles signed challenge registration
and keeps the settings and configuration in sealed state.

Android keeps a private, versioned, non-backed-up copy (`noBackupFilesDir/passhkey-fcm.json`)
of just the four public options so a data message or token rotation can initialize FCM even
if the app process is cold. Token rotations reach Rust through
`nativeOnFcmToken(stateDir, token, appId)`, where `stateDir` is `Context.getNoBackupFilesDir()`.
Rust must check that the app ID matches its active configuration before registering the token.

While the process runs, each eligible pairing shares one reconnecting WebSocket
across requests and approval resumes. No foreground service keeps the process
alive. The desktop requests a parallel data-only FCM wake for each command,
including when the socket is warm. `passhkey_wake: reconnect` only starts or
probes locally authorized sockets. The app validates the signed request, persists
replay state, and posts the notification. Pending requests and TLS channel state
live only in memory: after process death, in-flight requests fail closed without
replay, and stale approval notifications are cleared on startup.

FCM accepts only a reconnect signal or a separate `passhkey_challenge`
registration message. Notification delegation is disabled and notification
payloads are rejected before the Firebase SDK can display them. `WakeBridge`
hands the data to Rust for authentication. Android may display only the local
approval or error UI requested by Rust; Rust fetches requests and sends replies
over the relay.

`PasshkeyNative::disable_fcm()` clears the Android opt-in and stops local
delivery even offline and across process restarts. If the SDK is running, token
deletion is attempted in the background. The same configuration can be enabled
again in the same process once pending deletion finishes. To change
configuration, disable FCM, fully restart the app process, and then opt in
with the new configuration.

## Merged release manifest verification

After building a release APK, verify the merged `AndroidManifest.xml` (checking
`minSdkVersion >= 31`, backup/extraction rules, `usesCleartextTraffic="false"`,
Firebase component removals/disabling, activity `taskAffinity`/`launchMode`, and
exported components):

```sh
python3 scripts/verify_android_manifest.py \
  mobile/src-tauri/gen/android/app/build/intermediates/merged_manifests/universalRelease/processUniversalReleaseManifest/AndroidManifest.xml
```

Adjust the variant directory if building a single-ABI or `release` variant, or
invoke the Gradle task (pass `-PmergedManifest=<path>` to override the default
`release` path):

```sh
(cd mobile/src-tauri/gen/android && ./gradlew :tauri-plugin-passhkey:verifyMergedReleaseManifest -PmergedManifest=<path>)
```

## Opt-in Android Keystore benchmark

The plugin's `androidTest` source set builds a standalone, self-instrumenting
APK (`dev.passhkey.plugin.keystorebenchmark`). It does not need the Passhkey app
installed or configured. Use a physical device with Android 12 (API 31) or
newer (`minSdk = 31`), and a StrongBox-capable device to get both sets of
numbers. Missing or unavailable StrongBox is reported as a skip; a generated
key at an unexpected security level fails that backend without recording timings.

From the repository root, with the Tauri Android project already generated and
including `:tauri-plugin-passhkey`, build the test APK (use `--offline` when the
SDK and dependencies are cached):

```sh
(cd mobile/src-tauri/gen/android && ./gradlew --offline :tauri-plugin-passhkey:assembleDebugAndroidTest)
```

Building does not install or run anything. When ready to run on a test device:

```sh
adb install -t mobile/plugins/tauri-plugin-passhkey/android/build/outputs/apk/androidTest/debug/tauri-plugin-passhkey-debug-androidTest.apk
adb shell am instrument -w -e keystoreBenchmark true \
  dev.passhkey.plugin.keystorebenchmark/dev.passhkey.plugin.KeystoreAesGcmBenchmark
adb uninstall dev.passhkey.plugin.keystorebenchmark
```

The separate workflow benchmark (`WorkflowBenchmark`) uses
`-e keystoreBenchmark workflow` with the same standalone APK. Without either
opt-in, instrumentation skips before opening Keystore.

In `true` mode the test uses only synthetic plaintext and 32 bytes of synthetic AAD.
It generates a fresh AES-256 key at a unique alias in the test APK's own UID for
each backend and deletes the alias in `finally`. Uninstall the test APK if the
process was killed before cleanup. No key material, aliases, IVs, plaintext,
AAD, or ciphertext are included in the report.

The instrumentation output contains CSV timing rows for encryption and
decryption, from 32 to 65,536 plaintext bytes (powers of two plus 18,454). Each
size/backend gets 10 warmup and 31 measured encrypt/decrypt pairs. Encryption
uses a Keystore-generated IV per operation, and every decryption is checked
against the synthetic input. The columns give independent medians in nanoseconds
for `Cipher.init`, `updateAAD`, `doFinal`, and the per-operation interval from
just before `init` through `doFinal` (not the sum of phase medians). These are
app-observed latencies, excluding key generation, cipher lookup, decryption
parameter construction, and round-trip verification. A `FAIL` line marks a
failed run (`INSTRUMENTATION_CODE: 0`); successful completion or a skip returns
`INSTRUMENTATION_CODE: -1`.
