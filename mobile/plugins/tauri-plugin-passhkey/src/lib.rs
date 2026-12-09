//! Tauri v2 native platform bridge for Android (Kotlin).
//!
//! All IPC payload structs use `#[serde(rename_all = "camelCase")]` to match Kotlin `@InvokeArg`
//! fields 1:1. `ScanQrResult` redacts `content` in `Debug`.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use passhkey_crypto::keys::{
    BiometricAuthPolicy, HardwareSecurityLevel, ProtectionTier, SshKeyAlgorithm,
};
use serde::{Deserialize, Serialize};
use tauri::{
    AppHandle, Manager, Runtime,
    plugin::{Builder, PluginApi, TauriPlugin},
};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    #[error("native plugin invocation failed: {0}")]
    Native(String),
    #[error("unsupported on desktop build (run on Android)")]
    UnsupportedPlatform,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateKeyRequest {
    pub alias: String,
    pub key_type: SshKeyAlgorithm,
    pub label: String,
    pub allow_software: bool,
    pub invalidate_on_biometric_enrollment: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeystoreCapabilities {
    pub aes_gcm_security_level: HardwareSecurityLevel,
    pub ed25519_security_level: HardwareSecurityLevel,
    pub ec_p384_security_level: HardwareSecurityLevel,
    pub rsa3072_security_level: HardwareSecurityLevel,
    pub rsa4096_security_level: HardwareSecurityLevel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeKeyItem {
    pub alias: String,
    pub key_type: SshKeyAlgorithm,
    pub protection_tier: ProtectionTier,
    pub has_sealed_seed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeystoreKeyStatus {
    Valid,
    Invalidated,
    Incompatible,
    Missing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateKeyResult {
    pub hardware_public_key_b64: Option<String>,
    pub ssh_public_key_blob_b64: Option<String>,
    pub sealed_seed_b64: Option<String>,
    pub protection_tier: ProtectionTier,
    pub security_level: HardwareSecurityLevel,
    pub auth_policy: BiometricAuthPolicy,
    pub invalidate_on_biometric_enrollment: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareImportArgs {
    pub request_handle: String,
    pub alias: String,
    pub pairing: String,
    pub public_blob: String,
    pub signing_public_blob: String,
    pub key_type: SshKeyAlgorithm,
    pub algorithm_name: String,
    pub desktop: String,
    pub expires_at: u64,
    pub challenge: Option<String>,
    pub invalidate_on_biometric_enrollment: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FinishImportArgs {
    pub alias: String,
    pub pairing: String,
    pub wrapper: String,
    pub aes_wrapper: String,
    pub sealed_seed: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BleServerConfig {
    pub service_uuid: String,
    pub request_char_uuid: String,
    pub response_char_uuid: String,
    pub advertise: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanQrResult {
    pub content: Option<String>,
    pub cancelled: bool,
}

impl fmt::Debug for ScanQrResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanQrResult")
            .field("content", &self.content.as_ref().map(|_| "<redacted>"))
            .field("cancelled", &self.cancelled)
            .finish()
    }
}

#[cfg_attr(not(mobile), allow(dead_code))]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendBlePayloadArgs {
    payload_b64: String,
    transfer_id: i32,
    target_addr: Option<String>,
}

/// Android's normal plugin dispatch needs a Wry Activity, even for service calls.
#[cfg(target_os = "android")]
pub struct AndroidServiceBridge(pub fn(&str, &str) -> Result<(), String>);

type PairingUriHandler = Arc<dyn Fn(Zeroizing<String>) + Send + Sync>;

/// Rust-only sink for live `passhkey://pair` deep links.
///
/// Kept off Tauri's event bus because `emit` and `emit_to(EventTarget::App, ...)`
/// both dispatch to JS listeners registered via `core:event:allow-listen`.
#[derive(Default)]
struct PairingUriSink {
    handler: Option<PairingUriHandler>,
    pending: Option<Zeroizing<String>>,
}

impl PairingUriSink {
    #[cfg(any(target_os = "android", test))]
    fn dispatch(sink: &Mutex<Self>, uri: Zeroizing<String>) {
        let handler = {
            let mut state = sink.lock().unwrap();
            match &state.handler {
                Some(handler) => Some(Arc::clone(handler)),
                None => {
                    // First-wins while waiting for app setup to register a handler.
                    state.pending.get_or_insert(uri);
                    return;
                }
            }
        };
        if let Some(handler) = handler {
            handler(uri);
        }
    }

    fn set_handler(sink: &Mutex<Self>, handler: PairingUriHandler) {
        let pending = {
            let mut state = sink.lock().unwrap();
            state.handler = Some(Arc::clone(&handler));
            state.pending.take()
        };
        if let Some(uri) = pending {
            handler(uri);
        }
    }
}

/// Handle exposed via `app.state::<PasshkeyNative<R>>()`.
pub struct PasshkeyNative<R: Runtime> {
    #[cfg(mobile)]
    handle: tauri::plugin::PluginHandle<R>,
    #[cfg(not(mobile))]
    _marker: std::marker::PhantomData<fn() -> R>,
    pairing_uri_sink: Arc<Mutex<PairingUriSink>>,
}

impl<R: Runtime> PasshkeyNative<R> {
    #[cfg(mobile)]
    fn invoke<T: serde::de::DeserializeOwned>(
        &self,
        cmd: &str,
        payload: impl Serialize,
    ) -> Result<T, PluginError> {
        self.handle
            .run_mobile_plugin(cmd, payload)
            .map_err(|e| PluginError::Native(e.to_string()))
    }

    #[cfg(mobile)]
    fn service_command(&self, cmd: &str, payload: impl Serialize) -> Result<(), PluginError> {
        #[cfg(target_os = "android")]
        if let Some(bridge) = self.handle.app().try_state::<AndroidServiceBridge>() {
            let args =
                serde_json::to_string(&payload).map_err(|e| PluginError::Native(e.to_string()))?;
            return (bridge.0)(cmd, &args).map_err(PluginError::Native);
        }
        self.invoke(cmd, payload)
    }

    pub fn device_name(&self) -> Result<Option<String>, PluginError> {
        #[cfg(mobile)]
        {
            #[derive(Deserialize)]
            struct Response {
                name: Option<String>,
            }
            self.invoke::<Response>("getDeviceName", serde_json::json!({}))
                .map(|response| response.name)
        }
        #[cfg(not(mobile))]
        {
            Ok(None)
        }
    }

    /// Returns Android's `Context.getNoBackupFilesDir()` path for sealed mobile state.
    pub fn state_dir(&self) -> Result<String, PluginError> {
        #[cfg(mobile)]
        {
            #[derive(Deserialize)]
            struct Response {
                path: String,
            }
            self.invoke::<Response>("getStateDir", serde_json::json!({}))
                .map(|response| response.path)
        }
        #[cfg(not(mobile))]
        {
            Err(PluginError::UnsupportedPlatform)
        }
    }

    /// Returns the security level of the existing Android Keystore state-wrapping key, if created.
    pub fn state_key_security_level(&self) -> Result<Option<HardwareSecurityLevel>, PluginError> {
        #[cfg(mobile)]
        {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Response {
                security_level: Option<HardwareSecurityLevel>,
            }
            self.invoke::<Response>("getStateKeySecurityLevel", serde_json::json!({}))
                .map(|response| response.security_level)
        }
        #[cfg(not(mobile))]
        {
            Ok(Some(HardwareSecurityLevel::Software))
        }
    }

    pub fn probe_keystore_capabilities(&self) -> Result<KeystoreCapabilities, PluginError> {
        #[cfg(mobile)]
        {
            self.invoke("probeKeystoreCapabilities", serde_json::json!({}))
        }
        #[cfg(not(mobile))]
        {
            Ok(KeystoreCapabilities {
                aes_gcm_security_level: HardwareSecurityLevel::Software,
                ed25519_security_level: HardwareSecurityLevel::Software,
                ec_p384_security_level: HardwareSecurityLevel::Software,
                rsa3072_security_level: HardwareSecurityLevel::Software,
                rsa4096_security_level: HardwareSecurityLevel::Software,
            })
        }
    }

    pub fn probe_key_statuses(
        &self,
        keys: Vec<ProbeKeyItem>,
    ) -> Result<HashMap<String, KeystoreKeyStatus>, PluginError> {
        #[cfg(mobile)]
        {
            #[derive(Serialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                keys_json: String,
            }
            #[derive(Deserialize)]
            struct Response {
                statuses: HashMap<String, KeystoreKeyStatus>,
            }
            let keys_json =
                serde_json::to_string(&keys).map_err(|e| PluginError::Native(e.to_string()))?;
            self.invoke::<Response>("probeKeyStatuses", Args { keys_json })
                .map(|response| response.statuses)
        }
        #[cfg(not(mobile))]
        {
            Ok(keys
                .into_iter()
                .map(|k| (k.alias, KeystoreKeyStatus::Valid))
                .collect())
        }
    }

    pub fn authenticate_biometric(
        &self,
        title: String,
        subtitle: Option<String>,
    ) -> Result<(), PluginError> {
        #[cfg(mobile)]
        {
            #[derive(Serialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                title: String,
                subtitle: Option<String>,
            }
            self.invoke("authenticateBiometric", Args { title, subtitle })
        }
        #[cfg(not(mobile))]
        {
            let _ = (title, subtitle);
            Ok(())
        }
    }

    pub fn generate_key(&self, req: GenerateKeyRequest) -> Result<GenerateKeyResult, PluginError> {
        #[cfg(mobile)]
        {
            self.invoke("generateKey", req)
        }
        #[cfg(not(mobile))]
        {
            let _ = req;
            Err(PluginError::UnsupportedPlatform)
        }
    }

    pub fn prepare_import(&self, args: PrepareImportArgs) -> Result<Vec<String>, PluginError> {
        #[cfg(mobile)]
        {
            #[derive(Deserialize)]
            struct Response {
                chain: Vec<String>,
            }
            self.invoke::<Response>("prepareImport", args)
                .map(|response| response.chain)
        }
        #[cfg(not(mobile))]
        {
            let _ = args;
            Err(PluginError::UnsupportedPlatform)
        }
    }

    pub fn finish_import(&self, args: FinishImportArgs) -> Result<GenerateKeyResult, PluginError> {
        #[cfg(mobile)]
        {
            self.invoke("finishImport", args)
        }
        #[cfg(not(mobile))]
        {
            let _ = args;
            Err(PluginError::UnsupportedPlatform)
        }
    }

    /// Generate a throwaway TEE EC P-256 attestation chain (leaf-first base64 DER) for a 32-byte
    /// base64-encoded pairing challenge, deleting the key before returning.
    pub fn attest_pairing(&self, challenge_b64: String) -> Result<Vec<String>, PluginError> {
        #[cfg(mobile)]
        {
            #[derive(Serialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                challenge_b64: String,
            }
            #[derive(Deserialize)]
            struct Response {
                chain: Vec<String>,
            }
            self.invoke::<Response>("attestPairing", Args { challenge_b64 })
                .map(|response| response.chain)
        }
        #[cfg(not(mobile))]
        {
            let _ = challenge_b64;
            Err(PluginError::UnsupportedPlatform)
        }
    }

    pub fn cancel_biometric_prompt(&self, scope_tag: Option<String>) -> Result<(), PluginError> {
        #[cfg(mobile)]
        {
            #[derive(Serialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                scope_tag: Option<String>,
            }
            self.service_command("cancelBiometricPrompt", Args { scope_tag })
        }
        #[cfg(not(mobile))]
        {
            let _ = scope_tag;
            Ok(())
        }
    }

    pub fn cancel_import(&self, request_handle: String, alias: Option<String>) -> Result<(), PluginError> {
        #[cfg(mobile)]
        {
            #[derive(Serialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                request_handle: String,
                alias: Option<String>,
            }
            self.service_command(
                "cancelImport",
                Args {
                    request_handle,
                    alias,
                },
            )
        }
        #[cfg(not(mobile))]
        {
            let _ = (request_handle, alias);
            Ok(())
        }
    }

    pub fn delete_key(&self, alias: String) -> Result<(), PluginError> {
        #[cfg(mobile)]
        {
            #[derive(Serialize)]
            struct Args {
                alias: String,
            }
            self.service_command("deleteKey", Args { alias })
        }
        #[cfg(not(mobile))]
        {
            let _ = alias;
            Err(PluginError::UnsupportedPlatform)
        }
    }

    pub fn connection_permissions(
        &self,
        request: Option<String>,
    ) -> Result<serde_json::Value, PluginError> {
        #[cfg(mobile)]
        {
            self.invoke(
                "connectionPermissions",
                serde_json::json!({ "request": request }),
            )
        }
        #[cfg(not(mobile))]
        {
            let _ = request;
            Ok(serde_json::json!({ "notifications": false, "bluetooth": false }))
        }
    }

    pub fn open_setup_link(&self, page: String) -> Result<(), PluginError> {
        #[cfg(mobile)]
        {
            self.invoke("openSetupLink", serde_json::json!({ "page": page }))
        }
        #[cfg(not(mobile))]
        {
            let _ = page;
            Err(PluginError::UnsupportedPlatform)
        }
    }

    pub fn start_ble_server(&self, cfg: BleServerConfig) -> Result<(), PluginError> {
        #[cfg(mobile)]
        {
            self.service_command("startBleServer", cfg)
        }
        #[cfg(not(mobile))]
        {
            let _ = cfg;
            Err(PluginError::UnsupportedPlatform)
        }
    }

    pub fn stop_ble_server(&self) -> Result<(), PluginError> {
        #[cfg(mobile)]
        {
            self.service_command("stopBleServer", serde_json::json!({}))
        }
        #[cfg(not(mobile))]
        {
            Err(PluginError::UnsupportedPlatform)
        }
    }

    pub fn send_ble_response(
        &self,
        payload_b64: String,
        transfer_id: u32,
        target_addr: Option<String>,
    ) -> Result<(), PluginError> {
        #[cfg(mobile)]
        {
            self.service_command(
                "sendBleResponse",
                SendBlePayloadArgs {
                    payload_b64,
                    transfer_id: transfer_id as i32,
                    target_addr,
                },
            )
        }
        #[cfg(not(mobile))]
        {
            let _ = (payload_b64, transfer_id, target_addr);
            Err(PluginError::UnsupportedPlatform)
        }
    }

    /// Opt in to Android FCM using validated public projectId, appId, senderId and apiKey.
    pub fn fcm_token(&self, options: serde_json::Value) -> Result<String, PluginError> {
        #[cfg(mobile)]
        {
            #[derive(Deserialize)]
            struct Response {
                token: String,
            }
            self.invoke::<Response>("getFcmToken", options)
                .map(|response| response.token)
        }
        #[cfg(not(mobile))]
        {
            let _ = options;
            Err(PluginError::UnsupportedPlatform)
        }
    }

    /// Turn off Android FCM locally, without waiting for remote token deletion.
    pub fn disable_fcm(&self) -> Result<(), PluginError> {
        #[cfg(mobile)]
        {
            self.invoke("disableFcm", serde_json::json!({}))
        }
        #[cfg(not(mobile))]
        {
            Ok(())
        }
    }

    pub fn show_error_notification(
        &self,
        request_handle: String,
        title: String,
        body: String,
    ) -> Result<(), PluginError> {
        #[cfg(mobile)]
        {
            #[derive(Serialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                request_handle: String,
                title: String,
                body: String,
            }
            self.service_command(
                "showErrorNotification",
                Args {
                    request_handle,
                    title,
                    body,
                },
            )
        }
        #[cfg(not(mobile))]
        {
            let _ = (request_handle, title, body);
            Ok(())
        }
    }

    pub fn dismiss_notification(&self, request_handle: String) -> Result<(), PluginError> {
        #[cfg(mobile)]
        {
            #[derive(Serialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                request_handle: String,
            }
            self.service_command("dismissNotification", Args { request_handle })
        }
        #[cfg(not(mobile))]
        {
            let _ = request_handle;
            Ok(())
        }
    }

    pub fn show_toast(&self, message: String, long_duration: bool) -> Result<(), PluginError> {
        #[cfg(mobile)]
        {
            #[derive(Serialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                message: String,
                long_duration: bool,
            }
            self.invoke(
                "showToast",
                Args {
                    message,
                    long_duration,
                },
            )
        }
        #[cfg(not(mobile))]
        {
            let _ = (message, long_duration);
            Ok(())
        }
    }

    pub fn scan_qr_code(&self) -> Result<ScanQrResult, PluginError> {
        #[cfg(mobile)]
        {
            self.invoke("scanQrCode", serde_json::json!({}))
        }
        #[cfg(not(mobile))]
        {
            Err(PluginError::UnsupportedPlatform)
        }
    }

    pub fn take_pending_pairing_uri(&self) -> Result<Option<String>, PluginError> {
        #[cfg(mobile)]
        {
            #[derive(Deserialize)]
            struct Response {
                uri: Option<String>,
            }
            self.invoke::<Response>("takePendingPairingUri", serde_json::json!({}))
                .map(|response| response.uri)
        }
        #[cfg(not(mobile))]
        {
            Ok(None)
        }
    }

    /// Registers a Rust-only handler for live `passhkey://pair` deep links
    /// without exposing raw pairing URIs on Tauri's WebView-visible event bus.
    pub fn set_pairing_uri_handler<F>(&self, handler: F)
    where
        F: Fn(Zeroizing<String>) + Send + Sync + 'static,
    {
        PairingUriSink::set_handler(&self.pairing_uri_sink, Arc::new(handler));
    }

    pub fn flush_pending_notification_actions(&self) -> Result<(), PluginError> {
        #[cfg(mobile)]
        {
            self.invoke("flushPendingNotificationActions", serde_json::json!({}))
        }
        #[cfg(not(mobile))]
        {
            Ok(())
        }
    }
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("passhkey")
        .setup(|app, api| {
            let native = register_native(app, api)?;
            app.manage(native);
            Ok(())
        })
        .build()
}

fn register_native<R: Runtime>(
    _app: &AppHandle<R>,
    api: PluginApi<R, ()>,
) -> Result<PasshkeyNative<R>, Box<dyn std::error::Error>> {
    let pairing_uri_sink = Arc::new(Mutex::new(PairingUriSink::default()));
    #[cfg(target_os = "android")]
    {
        let handle = api.register_android_plugin("dev.passhkey.plugin", "PasshkeyPlugin")?;
        // Route `"pairing-uri"` straight to Rust over a native JNI-backed Channel so raw
        // pairing tokens never enter Tauri's WebView-visible event bus.
        bridge_pairing_uri(&handle, Arc::clone(&pairing_uri_sink))?;
        Ok(PasshkeyNative {
            handle,
            pairing_uri_sink,
        })
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = api;
        Ok(PasshkeyNative {
            _marker: std::marker::PhantomData,
            pairing_uri_sink,
        })
    }
}

#[cfg(target_os = "android")]
fn bridge_pairing_uri<R: Runtime>(
    handle: &tauri::plugin::PluginHandle<R>,
    sink: Arc<Mutex<PairingUriSink>>,
) -> Result<(), Box<dyn std::error::Error>> {
    use tauri::ipc::{Channel, InvokeResponseBody};

    #[derive(Serialize)]
    struct RegisterListenerPayload {
        event: &'static str,
        handler: Channel<serde_json::Value>,
    }

    #[derive(Deserialize)]
    struct PairingUriEvent {
        uri: String,
    }

    let ch = Channel::new(move |body| {
        if let InvokeResponseBody::Json(raw) = body {
            let raw = Zeroizing::new(raw);
            if let Ok(ev) = serde_json::from_str::<PairingUriEvent>(&raw) {
                PairingUriSink::dispatch(&sink, Zeroizing::new(ev.uri));
            }
        }
        Ok(())
    });
    handle.run_mobile_plugin::<()>(
        "registerListener",
        RegisterListenerPayload {
            event: "pairing-uri",
            handler: ch,
        },
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_schema_uses_camel_case_matching_kotlin_invoke_args() {
        let payload = serde_json::to_value(SendBlePayloadArgs {
            payload_b64: "abc".into(),
            transfer_id: 42,
            target_addr: Some("AA:BB:CC:DD:EE:FF".into()),
        })
        .unwrap();
        assert!(payload.get("payloadB64").is_some());
        assert!(payload.get("transferId").is_some());
        assert!(payload.get("targetAddr").is_some());
        assert!(payload.get("payload_b64").is_none());

        let gen_req = serde_json::to_value(GenerateKeyRequest {
            alias: "k_0123456789abcdef".into(),
            key_type: SshKeyAlgorithm::Ed25519,
            label: "work".into(),
            allow_software: false,
            invalidate_on_biometric_enrollment: true,
        })
        .unwrap();
        assert_eq!(gen_req["keyType"], "ed25519");
        assert_eq!(gen_req["label"], "work");
        assert_eq!(gen_req["allowSoftware"], false);
        assert_eq!(gen_req["invalidateOnBiometricEnrollment"], true);

        let prepare = serde_json::to_value(PrepareImportArgs {
            request_handle: "request".into(),
            alias: "wrapped_0123456789abcdef".into(),
            pairing: "pairing".into(),
            public_blob: "abc".into(),
            signing_public_blob: "abc".into(),
            key_type: SshKeyAlgorithm::Ed25519,
            algorithm_name: "ssh-ed25519".into(),
            desktop: "desktop".into(),
            expires_at: 123,
            challenge: Some("challenge".into()),
            invalidate_on_biometric_enrollment: false,
        })
        .unwrap();
        assert_eq!(prepare["invalidateOnBiometricEnrollment"], false);

        let probe = serde_json::to_value(ProbeKeyItem {
            alias: "k_0123456789abcdef".into(),
            key_type: SshKeyAlgorithm::MlDsa44Ed25519,
            protection_tier: ProtectionTier::HybridHardwarePlusSealedPqc,
            has_sealed_seed: true,
        })
        .unwrap();
        assert_eq!(probe["protectionTier"], "hybrid_hardware_plus_sealed_pqc");

        let ble = serde_json::to_value(BleServerConfig {
            service_uuid: "svc".into(),
            request_char_uuid: "req".into(),
            response_char_uuid: "resp".into(),
            advertise: true,
        })
        .unwrap();
        assert_eq!(ble["advertise"], true);
        assert!(ble.get("bleTagHex").is_none());
        assert!(ble.get("bleRpaKeyHex").is_none());
    }

    #[test]
    fn scan_qr_result_debug_redacts_content() {
        let secret = "passhkey://pair?super-secret-token";
        let rendered = format!(
            "{:?}",
            ScanQrResult {
                content: Some(secret.into()),
                cancelled: false,
            }
        );
        assert!(!rendered.contains("super-secret-token"));
        assert!(!rendered.contains("passhkey://"));
        assert!(rendered.contains("<redacted>"));

        let empty = format!(
            "{:?}",
            ScanQrResult {
                content: None,
                cancelled: true,
            }
        );
        assert!(empty.contains("None"));
        assert!(empty.contains("true"));
    }

    #[test]
    fn pairing_uri_sink_buffers_first_uri_and_delivers_live_uris() {
        let sink = Mutex::new(PairingUriSink::default());
        PairingUriSink::dispatch(&sink, Zeroizing::new("passhkey://pair?first".into()));
        PairingUriSink::dispatch(&sink, Zeroizing::new("passhkey://pair?second".into()));

        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_c = Arc::clone(&seen);
        PairingUriSink::set_handler(
            &sink,
            Arc::new(move |uri| seen_c.lock().unwrap().push(uri.as_str().to_owned())),
        );
        PairingUriSink::dispatch(&sink, Zeroizing::new("passhkey://pair?third".into()));

        assert_eq!(
            *seen.lock().unwrap(),
            vec!["passhkey://pair?first", "passhkey://pair?third"]
        );
    }
}
