//! Atomic app-private storage. Android Keystore seals the secret state and
//! authenticates the public section.

mod format;

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use passhkey_crypto::identity::{DeviceIdentityKeyPair, DeviceIdentityPublicKey};
use passhkey_crypto::keys::ProtectionTier;
use passhkey_crypto::random_bytes;
use passhkey_protocol::{
    pairing::PairingPsk,
    types::PublicKeySummary,
    wake::{Credentials, PhoneBearer, Routed},
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Upper bound for wake grant epochs (JS `Number.MAX_SAFE_INTEGER` for Worker SQL storage).
pub const MAX_GRANT_EPOCH: u64 = (1u64 << 53) - 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredMobileKey {
    pub summary: PublicKeySummary,
    pub sealed_seed_b64: Option<String>,
    pub authorized_key_line: String,
}

/// Public-only view of a stored SSH key returned to the WebView (strips `sealed_seed_b64`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredMobileKeyView {
    pub summary: PublicKeySummary,
    pub certificate_details: Vec<passhkey_crypto::openssh::CertificateDetails>,
    pub authorized_key_line: String,
}

impl From<&StoredMobileKey> for StoredMobileKeyView {
    fn from(k: &StoredMobileKey) -> Self {
        Self {
            summary: k.summary.clone(),
            certificate_details: k
                .summary
                .certificates
                .iter()
                .map(|c| {
                    let mut details = c.details().clone();
                    details.key_id =
                        crate::request_manager::format_auth_field_lossless(&details.key_id);
                    details.principals = details
                        .principals
                        .iter()
                        .map(|p| crate::request_manager::format_auth_field_lossless(p))
                        .collect();
                    details.critical_options = details
                        .critical_options
                        .iter()
                        .map(|(k, v)| {
                            (
                                crate::request_manager::format_auth_field_lossless(k),
                                crate::request_manager::format_auth_field_lossless(v),
                            )
                        })
                        .collect();
                    details.extensions = details
                        .extensions
                        .iter()
                        .map(|(k, v)| {
                            (
                                crate::request_manager::format_auth_field_lossless(k),
                                crate::request_manager::format_auth_field_lossless(v),
                            )
                        })
                        .collect();
                    details
                })
                .collect(),
            authorized_key_line: k.authorized_key_line.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileSettings {
    pub ble_server_enabled: bool,
    pub remote_setup_complete: bool,
    pub remote_enabled: bool,
    pub wake_url: String,
    /// Opt-in `setInvalidatedByBiometricEnrollment` (defaults to off).
    pub invalidate_on_biometric_enrollment: bool,
    /// Opt-in fallback for SSH servers without hostbound or session-bind proofs (defaults to off).
    #[serde(default)]
    pub allow_unverified_public_key: bool,
    /// Opt-in fallback for devices lacking StrongBox/TEE Keystore (defaults to off).
    #[serde(default)]
    pub allow_software_keys: bool,
}

impl Default for MobileSettings {
    fn default() -> Self {
        Self {
            ble_server_enabled: false,
            remote_setup_complete: false,
            remote_enabled: false,
            wake_url: passhkey_protocol::wake::DEFAULT_WAKE_URL.into(),
            invalidate_on_biometric_enrollment: false,
            allow_unverified_public_key: false,
            allow_software_keys: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedPairedDesktop {
    pub pairing_id: [u8; 16],
    pub pair_transcript_hash: Vec<u8>,
    pub hostname: String,
    pub agent_id_pk: DeviceIdentityPublicKey,
    #[serde(default)]
    pub wake: Option<Routed<PhoneBearer>>,
    #[serde(default)]
    pub last_used_at: Option<u64>,
    pub psk: PairingPsk,
    /// Replay guard for the one-use QR invitation, not TLS session state.
    pub invitation_id: [u8; 16],
}

/// Unconfirmed pairing awaiting `PairComplete` (or implicit confirmation via the first
/// authenticated request before `expires_at`). Kept separate from `paired_desktops` so an
/// unfinished or aborted re-pair never evicts an existing active pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedPendingPairing {
    pub pairing_id: [u8; 16],
    pub pair_transcript_hash: Vec<u8>,
    pub hostname: String,
    pub agent_id_pk: DeviceIdentityPublicKey,
    #[serde(default)]
    pub wake: Option<Routed<PhoneBearer>>,
    pub expires_at: u64,
    pub psk: PairingPsk,
    /// Replay guard for the one-use QR invitation, not TLS session state.
    pub invitation_id: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownHostEntry {
    pub host: String,
    pub host_key_fingerprint: String,
    #[serde(default)]
    pub host_key_algorithm: String,
    #[serde(default)]
    pub first_seen_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    SignApproved,
    SignFailed,
    SignDenied,
    SignCancelled,
    SignExpired,
    ClientPaired,
    ClientUnpaired,
    KeyGenerated,
    KeyImported,
    KeyRenamed,
    KeyDeleted,
    CertificateAttached,
    CertificateDeleted,
}

impl ActivityKind {
    fn is_unapproved(&self) -> bool {
        matches!(
            self,
            Self::SignFailed | Self::SignDenied | Self::SignCancelled | Self::SignExpired
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityEntry {
    pub id: String,
    pub timestamp: u64,
    pub kind: ActivityKind,
    pub title: String,
    pub subtitle: String,
    #[serde(default)]
    pub transport: Option<String>,
    #[serde(default)]
    pub message_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_tier: Option<ProtectionTier>,
}

pub(crate) const MAX_ACTIVITY_ENTRIES: usize = 100;
/// Caps unapproved/automated sign outcomes so a compromised desktop cannot
/// evict approved-sign, key, pairing, or certificate audit entries.
pub(crate) const MAX_UNAPPROVED_ACTIVITY_ENTRIES: usize = 50;
pub(crate) const MAX_ACTIVITY_TITLE_CHARS: usize = 160;
pub(crate) const MAX_ACTIVITY_TITLE_BYTES: usize = 512;
pub(crate) const MAX_ACTIVITY_SUBTITLE_CHARS: usize = 240;
pub(crate) const MAX_ACTIVITY_SUBTITLE_BYTES: usize = 768;
const MAX_ACTIVITY_ID_BYTES: usize = 64;
const MAX_ACTIVITY_TRANSPORT_BYTES: usize = 32;
const MAX_ACTIVITY_MESSAGE_HASH_BYTES: usize = 128;
pub(crate) const MAX_USED_INVITATIONS: usize = 256;

/// Fixed-width 32-byte secret serialized as MessagePack `bin` rather than a
/// variable-width integer array (avoiding MSB-count leakage via file length).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SealedKey32(pub [u8; 32]);

impl Serialize for SealedKey32 {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for SealedKey32 {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Bytes32;
        impl serde::de::Visitor<'_> for Bytes32 {
            type Value = SealedKey32;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("32-byte binary key")
            }
            fn visit_bytes<E: serde::de::Error>(
                self,
                v: &[u8],
            ) -> std::result::Result<Self::Value, E> {
                v.try_into()
                    .map(SealedKey32)
                    .map_err(|_| E::invalid_length(v.len(), &self))
            }
        }
        deserializer.deserialize_bytes(Bytes32)
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ChannelSecrets {
    pub phone_mldsa87_seed: SealedKey32,
    pub phone_p384_scalar: Vec<u8>,
}

#[derive(Clone)]
pub struct PersistedMobileState {
    secrets: ChannelSecrets,
    pub keys: Vec<StoredMobileKey>,
    pub key_revision: u64,
    pub next_grant_epoch: u64,
    pub min_grant_epoch: u64,
    pub settings: MobileSettings,
    pub paired_desktops: Vec<PersistedPairedDesktop>,
    pub pending_pairings: Vec<PersistedPendingPairing>,
    /// Recently consumed pairing `invitation_id`s and their expiry timestamps,
    /// preventing QR reuse after unpairing until the invitation expires.
    pub used_invitations: Vec<([u8; 16], u64)>,
    pub known_hosts: Vec<KnownHostEntry>,
    /// Newest first, capped at `MAX_ACTIVITY_ENTRIES`.
    pub activity: Vec<ActivityEntry>,
    /// Highest authenticated operation counter per pairing. Restart closes all gaps.
    pub request_counters: HashMap<[u8; 16], u128>,
    pub(super) remote: super::remote::State,
    /// Write-ahead journals for non-transactional Keystore imports.
    pub pending_split_installs: Vec<[u8; 16]>,
    pub pending_wrapped_installs: Vec<[u8; 16]>,
}

type StateCipher<'a> = &'a dyn Fn(&[u8]) -> Result<Vec<u8>>;

impl PersistedMobileState {
    pub fn generate_fresh() -> Result<Self> {
        let id = DeviceIdentityKeyPair::generate()?;
        let (ml_seed, p384_scalar) = id.to_seeds();
        let secrets = ChannelSecrets {
            phone_mldsa87_seed: SealedKey32(*ml_seed),
            phone_p384_scalar: p384_scalar.to_vec(),
        };
        Ok(Self {
            secrets,
            keys: Vec::new(),
            key_revision: 1,
            next_grant_epoch: 1,
            min_grant_epoch: 1,
            settings: MobileSettings::default(),
            paired_desktops: Vec::new(),
            pending_pairings: Vec::new(),
            used_invitations: Vec::new(),
            known_hosts: Vec::new(),
            activity: Vec::new(),
            request_counters: HashMap::new(),
            remote: Default::default(),
            pending_split_installs: Vec::new(),
            pending_wrapped_installs: Vec::new(),
        })
    }

    pub fn advance_min_grant_epoch(&mut self, now: u64) -> u64 {
        let min_live = self
            .paired_desktops
            .iter()
            .filter_map(|d| d.wake.as_ref().map(|w| w.credentials.epoch()))
            .chain(
                self.pending_pairings
                    .iter()
                    .filter(|p| now < p.expires_at)
                    .filter_map(|p| p.wake.as_ref().map(|w| w.credentials.epoch())),
            )
            .min()
            .unwrap_or(self.next_grant_epoch);
        self.min_grant_epoch = self.min_grant_epoch.max(min_live);
        self.min_grant_epoch
    }

    pub fn prune_used_invitations(&mut self, now: u64) {
        self.used_invitations
            .retain(|&(_, expires_at)| now < expires_at);
    }

    pub fn record_used_invitation(&mut self, id: [u8; 16], expires_at: u64, now: u64) {
        self.prune_used_invitations(now);
        if now >= expires_at {
            return;
        }
        if let Some((_, existing)) = self.used_invitations.iter_mut().find(|(k, _)| *k == id) {
            *existing = (*existing).max(expires_at);
            return;
        }
        if self.used_invitations.len() >= MAX_USED_INVITATIONS
            && let Some((oldest_idx, _)) = self
                .used_invitations
                .iter()
                .enumerate()
                .min_by_key(|&(_, &(_, exp))| exp)
        {
            self.used_invitations.swap_remove(oldest_idx);
        }
        self.used_invitations.push((id, expires_at));
    }

    pub fn push_activity(&mut self, mut entry: ActivityEntry) {
        use crate::request_manager::sanitize_ui_display_bounded;

        entry.id = sanitize_ui_display_bounded(&entry.id, MAX_ACTIVITY_ID_BYTES, MAX_ACTIVITY_ID_BYTES);
        entry.title = sanitize_ui_display_bounded(
            &entry.title,
            MAX_ACTIVITY_TITLE_CHARS,
            MAX_ACTIVITY_TITLE_BYTES,
        );
        entry.subtitle = sanitize_ui_display_bounded(
            &entry.subtitle,
            MAX_ACTIVITY_SUBTITLE_CHARS,
            MAX_ACTIVITY_SUBTITLE_BYTES,
        );
        entry.transport = entry.transport.map(|t| {
            sanitize_ui_display_bounded(&t, MAX_ACTIVITY_TRANSPORT_BYTES, MAX_ACTIVITY_TRANSPORT_BYTES)
        });
        entry.message_hash = entry.message_hash.map(|h| {
            sanitize_ui_display_bounded(
                &h,
                MAX_ACTIVITY_MESSAGE_HASH_BYTES,
                MAX_ACTIVITY_MESSAGE_HASH_BYTES,
            )
        });
        self.activity.insert(0, entry);
        let mut unapproved = self
            .activity
            .iter()
            .filter(|e| e.kind.is_unapproved())
            .count();
        while unapproved > MAX_UNAPPROVED_ACTIVITY_ENTRIES {
            if let Some(idx) = self.activity.iter().rposition(|e| e.kind.is_unapproved()) {
                self.activity.remove(idx);
                unapproved -= 1;
            } else {
                break;
            }
        }
        self.activity.truncate(MAX_ACTIVITY_ENTRIES);
    }

    pub fn phone_identity(&self) -> Result<DeviceIdentityKeyPair> {
        let scalar: Zeroizing<[u8; 48]> = Zeroizing::new(
            self.secrets
                .phone_p384_scalar
                .as_slice()
                .try_into()
                .context("invalid stored phone P-384 scalar")?,
        );
        Ok(DeviceIdentityKeyPair::from_seeds(
            self.secrets.phone_mldsa87_seed.0,
            *scalar,
        )?)
    }

    pub fn load_or_create(path: &Path) -> Result<Self> {
        let _lock = acquire_file_lock(path)?;
        if path.try_exists()? {
            Self::decode(&std::fs::read(path)?, &unseal_mobile_state)
                .context("loading authenticated mobile state")
        } else {
            let fresh = Self::generate_fresh()?;
            write_atomic(path, &fresh.encode(&seal_mobile_state)?)?;
            Ok(fresh)
        }
    }

    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let _lock = acquire_file_lock(path)?;
        write_atomic(path, &self.encode(&seal_mobile_state)?)
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let nonce = random_bytes::<8>()?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("passhkey_mobile_state.bin");
    let tmp = path.with_file_name(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        hex::encode(nonce)
    ));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
    }
    #[cfg(not(unix))]
    {
        if let Err(e) = std::fs::write(&tmp, data) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(e) = File::open(parent).and_then(|dir| dir.sync_all())
    {
        // `rename` already replaced the target; returning an error here would
        // cause callers to roll back RAM and diverge from disk.
        crate::log_mobile_warn(&format!("Failed syncing state directory after rename: {e}"));
    }
    Ok(())
}

pub fn default_mobile_state_path(data_dir: &Path) -> PathBuf {
    data_dir.join("passhkey_mobile_state.bin")
}

fn acquire_file_lock(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let lock_path = path.with_added_extension("lock");
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(&lock_path)
        .with_context(|| format!("opening mobile state lock {}", lock_path.display()))?;
    file.lock()
        .with_context(|| format!("acquiring mobile state lock {}", lock_path.display()))?;
    Ok(file)
}

#[cfg(target_os = "android")]
mod android_keystore {
    use std::sync::OnceLock;

    use anyhow::{Context, Result, anyhow, ensure};
    use jni::objects::{GlobalRef, JByteArray, JClass, JObjectArray, JString, JValue};
    use jni::{JNIEnv, JavaVM};
    use passhkey_crypto::keys::HardwareSecurityLevel;
    use passhkey_protocol::pairing::MAX_ATTESTATION_CHAIN_CERTS;
    use zeroize::Zeroize;

    struct KeystoreJniBridge {
        vm: JavaVM,
        keystore_class: GlobalRef,
    }

    static KEYSTORE_BRIDGE: OnceLock<KeystoreJniBridge> = OnceLock::new();

    pub fn register_keystore_class(env: &JNIEnv<'_>, cls: JClass<'_>) -> Result<()> {
        if KEYSTORE_BRIDGE.get().is_some() {
            return Ok(());
        }
        ensure!(!cls.is_null(), "null KeystoreManager class");
        let vm = env.get_java_vm().context("get_java_vm")?;
        let global = env.new_global_ref(cls).context("new_global_ref")?;
        let _ = KEYSTORE_BRIDGE.set(KeystoreJniBridge {
            vm,
            keystore_class: global,
        });
        Ok(())
    }

    /// Clear any pending JNI exception and return only its Java class name (never its message).
    fn clear_exception_class(env: &mut JNIEnv<'_>) -> Option<String> {
        if !env.exception_check().unwrap_or(false) {
            return None;
        }
        let throwable = env.exception_occurred().ok();
        let _ = env.exception_clear();
        let throwable = throwable.filter(|t| !t.is_null())?;
        let class_name = env
            .with_local_frame(4, |env| -> jni::errors::Result<String> {
                let cls = env.get_object_class(&throwable)?;
                let name = env
                    .call_method(cls, "getName", "()Ljava/lang/String;", &[])?
                    .l()?;
                if name.is_null() {
                    return Ok("unknown".into());
                }
                Ok(String::from(env.get_string(&JString::from(name))?))
            })
            .ok();
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
        let _ = env.delete_local_ref(throwable);
        class_name
    }

    fn with_keystore<T>(
        method: &str,
        frame_capacity: i32,
        f: impl FnOnce(&mut JNIEnv<'_>, &JClass<'_>) -> Result<T>,
    ) -> Result<T> {
        let bridge = KEYSTORE_BRIDGE.get().ok_or_else(|| {
            anyhow!("Android Keystore JNI bridge not initialized before state access")
        })?;
        let mut env = bridge
            .vm
            .attach_current_thread()
            .context("attach_current_thread")?;
        let result = env.with_local_frame(frame_capacity, |env| {
            let cls: &JClass<'_> = bridge.keystore_class.as_obj().into();
            f(env, cls)
        });
        // Log only the exception class name before clearing so the caller can
        // safely reuse JNI on this thread without leaking secret contents.
        if let Some(class_name) = clear_exception_class(&mut env) {
            crate::log_mobile_warn(&format!("KeystoreManager.{method} threw {class_name}"));
            return Err(match result {
                Err(err) => err.context(format!("KeystoreManager.{method} threw {class_name}")),
                Ok(_) => anyhow!("KeystoreManager.{method} threw {class_name}"),
            });
        }
        result
    }

    pub fn call_keystore_bytes(method: &str, input: &[u8]) -> Result<Vec<u8>> {
        with_keystore(method, 4, |env, cls| {
            let in_arr = env
                .byte_array_from_slice(input)
                .context("byte_array_from_slice")?;
            let ret = env
                .call_static_method(cls, method, "([B)[B", &[JValue::Object(&in_arr)])
                .with_context(|| format!("KeystoreManager.{method} JNI call failed"))?
                .l()
                .context("expected byte[] return")?;
            ensure!(!ret.is_null(), "KeystoreManager.{method} returned null");
            let out_arr = JByteArray::from(ret);
            let mut bytes = env
                .convert_byte_array(&out_arr)
                .context("convert_byte_array")?;
            if method == "unsealMobileState" && !bytes.is_empty() {
                let zeros = vec![0i8; bytes.len()];
                env.set_byte_array_region(&out_arr, 0, &zeros)
                    .inspect_err(|_| bytes.zeroize())
                    .context("clearing unsealed state")?;
            }
            Ok(bytes)
        })
    }

    pub fn attest_pairing(challenge: &[u8; 32]) -> Result<Vec<String>> {
        with_keystore("attestPairing", 16, |env, cls| {
            let in_arr = env
                .byte_array_from_slice(challenge)
                .context("byte_array_from_slice")?;
            let ret = env
                .call_static_method(
                    cls,
                    "attestPairing",
                    "([B)[Ljava/lang/String;",
                    &[JValue::Object(&in_arr)],
                )
                .context("KeystoreManager.attestPairing JNI call failed")?
                .l()
                .context("expected String[] return")?;
            ensure!(!ret.is_null(), "KeystoreManager.attestPairing returned null");
            let arr = JObjectArray::from(ret);
            let len = env.get_array_length(&arr).context("get_array_length")?;
            ensure!(
                len > 0 && (len as usize) <= MAX_ATTESTATION_CHAIN_CERTS,
                "invalid pairing attestation chain length"
            );
            let mut chain = Vec::with_capacity(len as usize);
            for i in 0..len {
                let elem = env
                    .get_object_array_element(&arr, i)
                    .context("get_object_array_element")?;
                ensure!(!elem.is_null(), "null certificate in attestation chain");
                let jstr = JString::from(elem);
                let cert = String::from(env.get_string(&jstr).context("get_string")?);
                let _ = env.delete_local_ref(jstr);
                chain.push(cert);
            }
            Ok(chain)
        })
    }

    pub fn state_key_security_level() -> Result<Option<HardwareSecurityLevel>> {
        with_keystore("stateKeySecurityLevel", 4, |env, cls| {
            let ret = env
                .call_static_method(cls, "stateKeySecurityLevel", "()Ljava/lang/String;", &[])
                .context("KeystoreManager.stateKeySecurityLevel JNI call failed")?
                .l()
                .context("expected String return")?;
            if ret.is_null() {
                return Ok(None);
            }
            let level = String::from(env.get_string(&JString::from(ret)).context("get_string")?);
            match level.as_str() {
                "strong_box" => Ok(Some(HardwareSecurityLevel::StrongBox)),
                "tee" => Ok(Some(HardwareSecurityLevel::Tee)),
                "software" => Ok(Some(HardwareSecurityLevel::Software)),
                other => Err(anyhow!("unknown state key security level: {other}")),
            }
        })
    }
}

#[cfg(target_os = "android")]
pub use android_keystore::{
    attest_pairing, register_keystore_class as register_android_keystore_class,
    state_key_security_level,
};

#[cfg(target_os = "android")]
pub fn discard_interrupted_split_key(grant: &[u8; 16]) -> bool {
    android_keystore::call_keystore_bytes("discardInterruptedSplitKey", grant)
        .is_ok_and(|result| result == [1])
}

#[cfg(target_os = "android")]
fn seal_mobile_state(plaintext: &[u8]) -> Result<Vec<u8>> {
    android_keystore::call_keystore_bytes("sealMobileState", plaintext)
}

#[cfg(target_os = "android")]
fn unseal_mobile_state(sealed: &[u8]) -> Result<Vec<u8>> {
    android_keystore::call_keystore_bytes("unsealMobileState", sealed)
}

// Host debug/test builds exercise the same framing and binary codec without Android JNI.
#[cfg(all(not(target_os = "android"), any(test, debug_assertions)))]
fn seal_mobile_state(input: &[u8]) -> Result<Vec<u8>> {
    Ok(input.to_vec())
}
#[cfg(all(not(target_os = "android"), any(test, debug_assertions)))]
use seal_mobile_state as unseal_mobile_state;

#[cfg(all(not(target_os = "android"), not(any(test, debug_assertions))))]
compile_error!(
    "non-Android release builds are unsupported: mobile state sealing requires Android Keystore"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_envelope_roundtrips_and_rejects_unsealed_or_tampered_trust_state() {
        use passhkey_crypto::aead;
        let key = random_bytes::<32>().unwrap();
        let mock_aead_seal = |plaintext: &[u8]| -> Result<Vec<u8>> {
            let nonce = random_bytes::<12>()?;
            let ct = aead::seal(&key, &nonce, plaintext, b"passhkey-mobile-state")?;
            Ok([nonce.as_slice(), &ct].concat())
        };
        let mock_aead_unseal = |sealed: &[u8]| -> Result<Vec<u8>> {
            let (nonce, ciphertext) = sealed.split_first_chunk::<12>().context("missing nonce")?;
            Ok(aead::open(&key, nonce, ciphertext.to_vec(), b"passhkey-mobile-state")?.to_vec())
        };

        let mut state = PersistedMobileState::generate_fresh().unwrap();
        state.known_hosts.push(KnownHostEntry {
            host: "prod.example.com".into(),
            host_key_fingerprint: "SHA256:trusted".into(),
            host_key_algorithm: "ssh-ed25519".into(),
            first_seen_at: 123,
        });

        let desktop = DeviceIdentityKeyPair::generate()
            .unwrap()
            .public_key()
            .unwrap();
        let invite = passhkey_protocol::wake::Invite {
            broker: [81; 32],
            target: passhkey_protocol::wake::Target {
                channel: random_bytes().unwrap(),
                key: random_bytes().unwrap(),
            },
        };
        let now = passhkey_protocol::unix_now();
        let credentials =
            Credentials::issue(&state.phone_identity().unwrap(), &desktop, &invite, 1, now)
                .unwrap();
        state.next_grant_epoch = 2;
        state.key_revision = 4;
        state.record_used_invitation([0x42; 16], now + 120, now);
        state.pending_wrapped_installs.push([0x55; 16]);
        let pairing_id = random_bytes().unwrap();
        let bearer_bytes = [0x66; 32];
        state.paired_desktops.push(PersistedPairedDesktop {
            pairing_id,
            pair_transcript_hash: vec![9; 64],
            hostname: "workstation".into(),
            agent_id_pk: desktop.clone(),
            wake: Some(
                credentials
                    .clone()
                    .for_phone(PhoneBearer::from_bytes(bearer_bytes)),
            ),
            last_used_at: Some(now),
            psk: PairingPsk::from_bytes([0x77; 48]),
            invitation_id: [7; 16],
        });
        state.pending_pairings.push(PersistedPendingPairing {
            pairing_id: random_bytes().unwrap(),
            pair_transcript_hash: vec![10; 64],
            hostname: "workstation".into(),
            agent_id_pk: desktop.clone(),
            wake: None,
            expires_at: now + 60,
            psk: PairingPsk::from_bytes([0x78; 48]),
            invitation_id: [8; 16],
        });
        let request_id = [31; 16];
        state
            .request_counters
            .insert(pairing_id, u128::from_le_bytes(request_id));
        state.settings.remote_setup_complete = true;
        state.settings.remote_enabled = true;
        state.push_activity(ActivityEntry {
            id: "a".repeat(32),
            timestamp: now,
            kind: ActivityKind::ClientPaired,
            title: "Paired workstation".into(),
            subtitle: "Relay".into(),
            transport: Some("relay".into()),
            message_hash: None,
            host_verified: None,
            protection_tier: None,
        });
        let raw = state
            .encode(&|pt| {
                assert!(pt.len() < 2048, "excessive StrongBox input: {}", pt.len());
                mock_aead_seal(pt)
            })
            .unwrap();
        let public_start = 4 + u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
        let public = &raw[public_start..];
        #[derive(Deserialize)]
        struct PublicMetadata {
            desktops: Vec<(DeviceIdentityPublicKey, Option<Credentials>)>,
        }
        let metadata: PublicMetadata = rmp_serde::from_slice(public).unwrap();
        assert_eq!(
            metadata.desktops,
            vec![(desktop.clone(), Some(credentials)), (desktop, None)]
        );
        let broker_offset = public_start
            + public
                .windows(invite.broker.len())
                .position(|w| w == invite.broker.as_slice())
                .unwrap();
        for sensitive in [
            b"prod.example.com".as_slice(),
            b"workstation".as_slice(),
            &[0x77; 48],
            &[0x78; 48],
            &request_id,
            &state.secrets.phone_mldsa87_seed.0,
            &state.secrets.phone_p384_scalar,
            &bearer_bytes,
        ] {
            assert!(!public.windows(sensitive.len()).any(|w| w == sensitive));
        }
        let decode = |raw: &[u8]| PersistedMobileState::decode(raw, &mock_aead_unseal);
        let loaded = decode(&raw).unwrap();
        assert_eq!(loaded.key_revision, 4);
        assert_eq!(loaded.next_grant_epoch, 2);
        assert_eq!(loaded.min_grant_epoch, 1);
        assert_eq!(loaded.used_invitations, vec![([0x42; 16], now + 120)]);
        assert_eq!(loaded.pending_wrapped_installs, vec![[0x55; 16]]);
        assert_eq!(loaded.known_hosts, state.known_hosts);
        assert_eq!(loaded.paired_desktops, state.paired_desktops);
        assert_eq!(loaded.pending_pairings, state.pending_pairings);
        assert_eq!(loaded.request_counters, state.request_counters);
        assert_eq!(
            loaded.phone_identity().unwrap().public_key().unwrap(),
            state.phone_identity().unwrap().public_key().unwrap()
        );
        assert!(decode(&state.encode(&|pt| Ok(pt.to_vec())).unwrap()).is_err());
        for offset in [0, 8, broker_offset, raw.len() - 1] {
            let mut damaged = raw.clone();
            damaged[offset] ^= 1;
            assert!(decode(&damaged).is_err());
        }
        let mut injected = raw.clone();
        injected.extend_from_slice(b"fake host");
        assert!(decode(&injected).is_err());
    }

    #[test]
    fn activity_budget_protects_audit_entries_and_caps_fields() {
        let mut state = PersistedMobileState::generate_fresh().unwrap();
        for i in 0..60 {
            state.push_activity(ActivityEntry {
                id: format!("ok-{i}"),
                timestamp: i,
                kind: ActivityKind::SignApproved,
                title: format!("Approved {i}"),
                subtitle: "from atlas".into(),
                transport: Some("relay".into()),
                message_hash: None,
                host_verified: Some(true),
                protection_tier: Some(ProtectionTier::HardwareSigningKey),
            });
        }
        let huge = format!("bad\n\u{202E}{}", "x".repeat(4000));
        for i in 0..200 {
            let kind = match i % 3 {
                0 => ActivityKind::SignDenied,
                1 => ActivityKind::SignCancelled,
                _ => ActivityKind::SignExpired,
            };
            state.push_activity(ActivityEntry {
                id: format!("rej-{i}"),
                timestamp: 100 + i,
                kind,
                title: huge.clone(),
                subtitle: huge.clone(),
                transport: Some("relay".into()),
                message_hash: Some("a".repeat(500)),
                host_verified: Some(false),
                protection_tier: None,
            });
        }
        assert_eq!(state.activity.len(), MAX_ACTIVITY_ENTRIES);
        let approved = state
            .activity
            .iter()
            .filter(|e| e.kind == ActivityKind::SignApproved)
            .count();
        let unapproved = state
            .activity
            .iter()
            .filter(|e| e.kind.is_unapproved())
            .count();
        assert_eq!(approved, MAX_ACTIVITY_ENTRIES - MAX_UNAPPROVED_ACTIVITY_ENTRIES);
        assert_eq!(unapproved, MAX_UNAPPROVED_ACTIVITY_ENTRIES);
        let newest = &state.activity[0];
        assert!(newest.title.len() <= MAX_ACTIVITY_TITLE_BYTES);
        assert!(newest.subtitle.len() <= MAX_ACTIVITY_SUBTITLE_BYTES);
        assert!(newest.message_hash.as_ref().unwrap().len() <= MAX_ACTIVITY_MESSAGE_HASH_BYTES);
        assert!(!newest.title.contains('\n') && !newest.title.contains('\u{202E}'));
        assert!(!newest.subtitle.contains('\n') && !newest.subtitle.contains('\u{202E}'));
    }
}
