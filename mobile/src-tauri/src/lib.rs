#[cfg_attr(not(target_os = "android"), allow(dead_code))]
mod approval;
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
mod ingress;
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
mod key_import;
mod pairing_ack;
mod remote;
pub mod request_manager;
pub mod storage;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Once, OnceLock};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
#[cfg(target_os = "android")]
use jni::JNIEnv;
#[cfg(target_os = "android")]
use jni::objects::{JByteArray, JClass, JObject, JString};
#[cfg(target_os = "android")]
use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean};
use passhkey_crypto::identity::{DeviceIdentityKeyPair, DeviceIdentityPublicKey};
use passhkey_crypto::keys::{
    HardwareSecurityLevel, LABEL_MLDSA44_ED25519, LABEL_MLDSA87_P384, ProtectionTier,
    SshKeyAlgorithm, SshPublicKey, assemble_ecdsa_p384_ssh_signature_from_der,
    assemble_ed25519_ssh_signature, assemble_rsa_ssh_signature, composite_message_representative,
};
#[cfg(target_os = "android")]
use passhkey_crypto::keys::{
    SoftwareKeyPair, assemble_mldsa44_ed25519_ssh_signature_from_hw_ed25519,
    assemble_mldsa87_p384_ssh_signature_from_der, mldsa44_public_key_from_seed,
    mldsa87_public_key_from_seed,
};
use passhkey_crypto::random_bytes;
use passhkey_crypto::ssh_request::ParsedSignPayload;
use passhkey_protocol::ble::{
    BleReassembler, BleWireKind, PASSHKEY_REQUEST_CHAR_UUID, PASSHKEY_RESPONSE_CHAR_UUID,
    PASSHKEY_SERVICE_UUID, tag_ble_message, untag_ble_message,
};
use passhkey_protocol::channel;
use passhkey_protocol::envelope::{EnvelopeKind, PasshkeyEnvelope};
use passhkey_protocol::key_sync::validate_key_list;
use passhkey_protocol::pairing::{
    AgentPairHello, MAX_PAIRING_FUTURE_EXPIRES_SECS, PairFlight, PairingPsk, PairingQrUri,
};
use passhkey_protocol::types::{
    InnerPayload, KeySyncPayload, MsgType, PublicKeySummary, SignResponsePayload,
};
use passhkey_protocol::unix_now;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, Runtime, State};
use tauri_plugin_passhkey::{
    BleServerConfig, GenerateKeyRequest, KeystoreCapabilities, KeystoreKeyStatus, PasshkeyNative,
    ProbeKeyItem,
};
use zeroize::{Zeroize, Zeroizing};

use crate::request_manager::{
    ArrivalTransport, ExpiredSignRequest, HostVerificationSummary, MAX_UI_DISPLAY_CHARS,
    PendingApprovalView, PendingImportHandle, PhoneRequestManager, prepare_sign_request_from_inner,
    sanitize_ui_display_bounded, sanitize_ui_display_str, short_fingerprint_ellipsis,
    validate_display_label, validate_host_key_algorithm, validate_host_key_fingerprint,
    validate_server_name, validate_sign_flags,
};
use crate::storage::{
    ActivityEntry, ActivityKind, KnownHostEntry, MobileSettings, PersistedMobileState,
    PersistedPairedDesktop, PersistedPendingPairing, StoredMobileKey, StoredMobileKeyView,
    default_mobile_state_path,
};

const MAX_PENDING_PAIRINGS: usize = 8;
const MAX_STAGED_PAIRINGS: usize = 4;
const MAX_RELAY_URL_BYTES: usize = 256;
const REJECT_NOTIFY_PAIRING_COOLDOWN_SECS: u64 = 10;
const REJECT_NOTIFY_GLOBAL_COOLDOWN_SECS: u64 = 2;
const MAX_REJECT_NOTIFY_PAIRINGS: usize = 64;

// Acquire before SharedState, and release SharedState before calling Android.
static BLE_LIFECYCLE: Mutex<()> = Mutex::new(());

fn has_live_pairing(persisted: &PersistedMobileState, now: u64) -> bool {
    !persisted.paired_desktops.is_empty()
        || persisted
            .pending_pairings
            .iter()
            .any(|p| now < p.expires_at)
}

fn should_advertise_ble(state: &MobileAppState, now: u64) -> bool {
    state.active_ble_pairing_channel.is_some() || has_live_pairing(&state.persisted, now)
}

fn ble_server_config(advertise: bool) -> BleServerConfig {
    BleServerConfig {
        service_uuid: PASSHKEY_SERVICE_UUID.into(),
        request_char_uuid: PASSHKEY_REQUEST_CHAR_UUID.into(),
        response_char_uuid: PASSHKEY_RESPONSE_CHAR_UUID.into(),
        advertise,
    }
}

fn restore_ble_advertising<R: Runtime>(app: &AppHandle<R>, cfg: BleServerConfig) {
    let native = app.state::<PasshkeyNative<R>>();
    if let Err(e) = native.start_ble_server(cfg) {
        log_mobile(&format!("BLE advertiser refresh failed: {e}"));
        if let Err(e) = native.stop_ble_server() {
            log_mobile(&format!("Could not stop stale BLE advertiser: {e}"));
        }
    }
}

fn refresh_ble_advertising<R: Runtime>(
    app: AppHandle<R>,
    shared: SharedState,
) -> tauri::async_runtime::JoinHandle<()> {
    tauri::async_runtime::spawn_blocking(move || {
        let _lifecycle = BLE_LIFECYCLE.lock().unwrap();
        let cfg = {
            let s = shared.lock().unwrap();
            if !s.persisted.settings.ble_server_enabled || s.active_ble_pairing_channel.is_some() {
                return;
            }
            ble_server_config(should_advertise_ble(&s, unix_now()))
        };
        restore_ble_advertising(&app, cfg);
    })
}

fn validate_relay_url(raw: &str) -> Result<String, String> {
    let normalized = passhkey_protocol::wake::base_url(raw.trim()).map_err(|e| e.to_string())?;
    if normalized.len() > MAX_RELAY_URL_BYTES {
        return Err(format!(
            "Relay URL must be {MAX_RELAY_URL_BYTES} bytes or fewer"
        ));
    }
    Ok(normalized)
}

/// Format a normalized relay URL for `BiometricPrompt`, keeping host, port, and
/// path visible. Long hosts are left-truncated so the registrable suffix and
/// port are never hidden; long paths are middle-truncated.
fn relay_host_for_prompt(normalized_url: &str) -> String {
    const MAX_HOST_CHARS: usize = 80;
    const MAX_PATH_CHARS: usize = 64;

    let without_scheme = normalized_url
        .strip_prefix("https://")
        .or_else(|| normalized_url.strip_prefix("http://"))
        .unwrap_or(normalized_url);
    let (authority, path) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, ""),
    };
    let (host, port) = if authority.starts_with('[') {
        match authority.find(']') {
            Some(end) => (&authority[..=end], &authority[end + 1..]),
            None => (authority, ""),
        }
    } else if let Some(colon) = authority.rfind(':') {
        (&authority[..colon], &authority[colon..])
    } else {
        (authority, "")
    };
    let clean = |s: &str| -> String {
        s.chars()
            .map(|ch| {
                if request_manager::is_dangerous_display_char(ch) {
                    '\u{FFFD}'
                } else {
                    ch
                }
            })
            .collect()
    };
    let safe_host = clean(host);
    let safe_port = clean(port);
    let safe_path = clean(path);

    let host_chars = safe_host.chars().count();
    let disp_host = if host_chars > MAX_HOST_CHARS {
        let tail: String = safe_host
            .chars()
            .skip(host_chars - (MAX_HOST_CHARS - 1))
            .collect();
        format!("…{tail}")
    } else {
        safe_host
    };
    let path_chars = safe_path.chars().count();
    let disp_path = if path_chars > MAX_PATH_CHARS {
        let head_len = (MAX_PATH_CHARS - 1) / 2;
        let tail_len = (MAX_PATH_CHARS - 1) - head_len;
        let head: String = safe_path.chars().take(head_len).collect();
        let tail: String = safe_path.chars().skip(path_chars - tail_len).collect();
        format!("{head}…{tail}")
    } else {
        safe_path
    };
    format!("{disp_host}{safe_port}{disp_path}")
}

fn is_allowed_navigation(url: &tauri::Url) -> bool {
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let origin = (url.scheme(), url.host_str(), url.port());
    matches!(
        origin,
        ("tauri", Some("localhost"), None) | ("http" | "https", Some("tauri.localhost"), None)
    ) || (cfg!(debug_assertions) && origin == ("http", Some("localhost"), Some(1420)))
}

struct StagedPairing {
    handle: String,
    qr: PairingQrUri,
}

fn sanitize_pairing_error(err: &impl std::fmt::Display) -> String {
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("expired") {
        "Pairing QR code has expired".into()
    } else if msg.contains("future")
        || msg.contains("too far")
        || msg.contains("lifetime")
        || msg.contains("expiry")
    {
        "Pairing QR code expiry is out of range".into()
    } else if msg.contains("already used") {
        "Pairing invitation was already used; generate a new QR code".into()
    } else if msg.contains("version") {
        "Unsupported pairing QR code version".into()
    } else {
        "Invalid pairing QR code".into()
    }
}

fn sanitize_startup_error(raw: &str) -> String {
    if raw.contains("unsupported mobile state version") {
        "Stored Passhkey data uses an incompatible format version. Existing data was left untouched."
            .into()
    } else if raw.contains("Keystore") {
        "Android Keystore could not unlock Passhkey storage. Existing data was left untouched."
            .into()
    } else if raw.contains("authentication failed")
        || raw.contains("inconsistent")
        || raw.contains("truncated")
        || raw.contains("missing state header")
    {
        "Stored Passhkey data failed integrity verification. Existing data was left untouched."
            .into()
    } else {
        "Passhkey could not open encrypted local storage. Existing data was left untouched.".into()
    }
}

struct PendingBlePairing {
    qr: PairingQrUri,
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    phone_name: String,
    session: Option<pairing_ack::LivePairing>,
    ack_sent_at: Option<tokio::time::Instant>,
    changed: Arc<tokio::sync::Notify>,
}

/// Must be called with `BLE_LIFECYCLE` held.
fn finish_ble_pairing_locked<FStart, FStop>(
    state: &SharedState,
    channel_id: [u8; 16],
    keep_live: bool,
    start_ble: FStart,
    stop_ble: FStop,
) where
    FStart: FnOnce(BleServerConfig),
    FStop: FnOnce(),
{
    let (restore_action, retain_until) = {
        let mut s = state.lock().unwrap();
        let now = unix_now();
        let mut retain_until = None;
        if s.pending_qr
            .as_ref()
            .is_some_and(|p| p.qr.channel_id == channel_id)
        {
            let mut attempt = s.pending_qr.take().unwrap();
            attempt.qr.seed.zeroize();
            if keep_live
                && s.persisted.settings.ble_server_enabled
                && let Some(session) = attempt.session.as_mut()
                && let Some(pid) = session.pairing_id()
            {
                if s.persisted
                    .paired_desktops
                    .iter()
                    .any(|d| d.pairing_id == pid)
                {
                    session.mark_completed(now);
                }
                if session.check_live(&s.persisted, now).is_ok() {
                    retain_until = Some(session.retain_until());
                    s.retained_ble_pairings.insert(channel_id, attempt);
                }
            }
        }
        if s.pending_ble_hello
            .as_ref()
            .is_some_and(|(h, _)| h.channel_id == channel_id)
        {
            s.pending_ble_hello = None;
        }
        let restore = if s.active_ble_pairing_channel == Some(channel_id) {
            s.active_ble_pairing_channel = None;
            Some((
                s.persisted.settings.ble_server_enabled,
                ble_server_config(should_advertise_ble(&s, now)),
            ))
        } else {
            None
        };
        (restore, retain_until)
    };
    if let Some(until) = retain_until {
        let state = Arc::downgrade(state);
        let delay = Duration::from_secs(until.saturating_sub(unix_now()));
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(delay).await;
            if let Some(state) = state.upgrade() {
                state
                    .lock()
                    .unwrap()
                    .retained_ble_pairings
                    .remove(&channel_id);
            }
        });
    }
    if let Some((ble_on, cfg)) = restore_action {
        if ble_on {
            start_ble(cfg);
        } else {
            stop_ble();
        }
    }
}

/// RAII guard for temporary BLE pairing advertising.
/// On exit (including cancellation or drop), clears `pending_qr` for this channel
/// and restores steady-state advertising. A successful command can retain the live
/// TLS session (with the QR seed zeroized) until `retain_until`.
struct BlePairingSessionGuard<FStart, FStop>
where
    FStart: FnOnce(BleServerConfig),
    FStop: FnOnce(),
{
    state: SharedState,
    channel_id: [u8; 16],
    changed: Arc<tokio::sync::Notify>,
    keep_live: bool,
    restore: Option<(FStart, FStop)>,
}

impl<FStart, FStop> Drop for BlePairingSessionGuard<FStart, FStop>
where
    FStart: FnOnce(BleServerConfig),
    FStop: FnOnce(),
{
    fn drop(&mut self) {
        let Some((start_ble, stop_ble)) = self.restore.take() else {
            return;
        };
        let _lifecycle = BLE_LIFECYCLE.lock().unwrap();
        finish_ble_pairing_locked(
            &self.state,
            self.channel_id,
            self.keep_live,
            start_ble,
            stop_ble,
        );
    }
}

fn begin_ble_pairing_advertising<FStartNow, FStartRestore, FStopRestore>(
    state: &SharedState,
    qr: &PairingQrUri,
    phone_name: String,
    start_now: FStartNow,
    start_restore: FStartRestore,
    stop_restore: FStopRestore,
) -> Result<BlePairingSessionGuard<FStartRestore, FStopRestore>, String>
where
    FStartNow: FnOnce(BleServerConfig) -> Result<(), String>,
    FStartRestore: FnOnce(BleServerConfig),
    FStopRestore: FnOnce(),
{
    let lifecycle = BLE_LIFECYCLE.lock().unwrap();
    let changed = Arc::new(tokio::sync::Notify::new());
    {
        let mut s = state.lock().unwrap();
        let now = unix_now();
        s.check_ble_enabled()?;
        qr.check_expiry(now).map_err(|e| e.to_string())?;
        s.prune_ble_pairings(now);
        if s.active_ble_pairing_channel.is_some()
            || s.relay_pairing_channels.contains_key(&qr.channel_id)
            || s.retained_ble_pairings.len() >= 4
        {
            return Err("a pairing attempt is already in progress".into());
        }
        pairing_ack::ensure_unused(&s.persisted, qr.channel_id, now).map_err(|e| e.to_string())?;
        s.pending_qr = Some(PendingBlePairing {
            qr: qr.clone(),
            phone_name,
            session: None,
            ack_sent_at: None,
            changed: changed.clone(),
        });
        s.active_ble_pairing_channel = Some(qr.channel_id);
    }

    // Run `start_now` before constructing the guard so a panic cleans up under
    // the already-held `BLE_LIFECYCLE` instead of re-locking it in `Drop`.
    let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        start_now(ble_server_config(true))
    }));
    match started {
        Ok(Ok(())) => {
            drop(lifecycle);
            Ok(BlePairingSessionGuard {
                state: Arc::clone(state),
                channel_id: qr.channel_id,
                changed,
                keep_live: false,
                restore: Some((start_restore, stop_restore)),
            })
        }
        Ok(Err(err)) => {
            finish_ble_pairing_locked(state, qr.channel_id, false, start_restore, stop_restore);
            drop(lifecycle);
            Err(err)
        }
        Err(payload) => {
            finish_ble_pairing_locked(state, qr.channel_id, false, start_restore, stop_restore);
            drop(lifecycle);
            std::panic::resume_unwind(payload);
        }
    }
}

fn phone_identity_short_fp(phone_id: &DeviceIdentityKeyPair) -> String {
    phone_id
        .public_key()
        .map(|pk| passhkey_protocol::pairing::identity_fingerprint(&pk))
        .unwrap_or_else(|_| "UNKNOWN".into())
}

fn desktop_short_hash(pk: &DeviceIdentityPublicKey) -> String {
    hex::encode(&pk.sha256_hash()[..8])
}

fn display_hostname(raw: &str) -> String {
    let safe = sanitize_ui_display_str(raw.trim(), MAX_UI_DISPLAY_CHARS);
    if safe.trim().is_empty() {
        "(unnamed)".into()
    } else {
        safe
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairedDesktopView {
    pub pairing_id_hex: String,
    pub hostname: String,
    pub agent_pk_short_hash: String,
    pub active: bool,
    pub uses_remote: bool,
    pub last_used_at: Option<u64>,
}

fn paired_view(d: &PersistedPairedDesktop) -> PairedDesktopView {
    PairedDesktopView {
        pairing_id_hex: hex::encode(d.pairing_id),
        hostname: d.hostname.clone(),
        agent_pk_short_hash: desktop_short_hash(&d.agent_id_pk),
        active: true,
        uses_remote: d.wake.is_some(),
        last_used_at: d.last_used_at,
    }
}

fn pending_view(p: &PersistedPendingPairing) -> PairedDesktopView {
    PairedDesktopView {
        pairing_id_hex: hex::encode(p.pairing_id),
        hostname: p.hostname.clone(),
        agent_pk_short_hash: desktop_short_hash(&p.agent_id_pk),
        active: false,
        uses_remote: p.wake.is_some(),
        last_used_at: None,
    }
}

fn survives_pending_replacement(
    existing: &PersistedPendingPairing,
    agent: &DeviceIdentityPublicKey,
    now: u64,
) -> bool {
    now < existing.expires_at && &existing.agent_id_pk != agent
}

/// Insert or replace an unconfirmed pending pairing without evicting any existing
/// active pairing for the same desktop until cryptographic confirmation.
fn upsert_pending_pairing(
    state: &mut PersistedMobileState,
    phone: &DeviceIdentityKeyPair,
    pending: PersistedPendingPairing,
    now: u64,
) -> Result<(), String> {
    let surviving = state
        .pending_pairings
        .iter()
        .filter(|existing| survives_pending_replacement(existing, &pending.agent_id_pk, now))
        .count();
    if surviving >= MAX_PENDING_PAIRINGS {
        return Err("too many pending pairings; finish or remove one first".into());
    }
    let mut removed_grants = Vec::new();
    let mut removed_invites = Vec::new();
    state.pending_pairings.retain(|existing| {
        if survives_pending_replacement(existing, &pending.agent_id_pk, now) {
            return true;
        }
        if let Some(wake) = &existing.wake {
            removed_grants.push(wake.clone());
        }
        removed_invites.push((existing.invitation_id, existing.expires_at));
        false
    });
    // Push the new pairing before retiring removed grants so `min_grant_epoch`
    // does not advance past the newly issued grant's epoch.
    state.pending_pairings.push(pending);
    for (id, expires_at) in removed_invites {
        state.record_used_invitation(id, expires_at, now);
    }
    if !removed_grants.is_empty() {
        remote::retire_grants(state, removed_grants, phone, now);
    }
    Ok(())
}

#[derive(Default)]
struct PrunedPendingPairings {
    pruned: bool,
    advertise_changed: bool,
}

fn prune_expired_pending_pairings(state: &mut MobileAppState, now: u64) -> PrunedPendingPairings {
    let before = state.persisted.pending_pairings.len();
    remote::retain_pending(&mut state.persisted, &state.phone_id, now, |p| {
        now < p.expires_at
    });
    if state.persisted.pending_pairings.len() == before {
        return PrunedPendingPairings::default();
    }
    PrunedPendingPairings {
        pruned: true,
        advertise_changed: !has_live_pairing(&state.persisted, now),
    }
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct PairingEnvelopeSnapshot<'a> {
    psk: &'a PairingPsk,
    hostname: &'a str,
    short_hash: String,
}

fn snapshot_pairing_for_envelope(
    persisted: &PersistedMobileState,
    pairing_id: [u8; 16],
    now: u64,
) -> Option<PairingEnvelopeSnapshot<'_>> {
    if let Some(d) = persisted
        .paired_desktops
        .iter()
        .find(|d| d.pairing_id == pairing_id)
    {
        return Some(PairingEnvelopeSnapshot {
            psk: &d.psk,
            hostname: &d.hostname,
            short_hash: desktop_short_hash(&d.agent_id_pk),
        });
    }
    if let Some(p) = persisted
        .pending_pairings
        .iter()
        .find(|p| p.pairing_id == pairing_id && now < p.expires_at)
    {
        return Some(PairingEnvelopeSnapshot {
            psk: &p.psk,
            hostname: &p.hostname,
            short_hash: desktop_short_hash(&p.agent_id_pk),
        });
    }
    None
}

/// Promote an unexpired pending pairing upon confirmation, evicting any prior
/// active pairing for the same desktop and returning its cancelled request handles.
fn confirm_or_update_pairing(
    state: &mut MobileAppState,
    pairing_id: [u8; 16],
    allow_promote_pending: bool,
    now: u64,
    touch_used: bool,
) -> Result<(bool, Vec<String>, Vec<PendingImportHandle>), String> {
    if let Some(d) = state
        .persisted
        .paired_desktops
        .iter_mut()
        .find(|d| d.pairing_id == pairing_id)
    {
        if touch_used {
            d.last_used_at = Some(now);
        }
        return Ok((touch_used, Vec::new(), Vec::new()));
    }

    if !allow_promote_pending {
        return Err("pairing is not active".into());
    }

    let Some(pos) = state
        .persisted
        .pending_pairings
        .iter()
        .position(|p| p.pairing_id == pairing_id && now < p.expires_at)
    else {
        return Err("pairing expired or removed".into());
    };
    let promoted = state.persisted.pending_pairings.remove(pos);

    let mut removed_grants = Vec::new();
    let mut removed_invites = Vec::new();
    state.persisted.pending_pairings.retain(|p| {
        if now < p.expires_at && p.agent_id_pk != promoted.agent_id_pk {
            return true;
        }
        if let Some(wake) = &p.wake {
            removed_grants.push(wake.clone());
        }
        removed_invites.push((p.invitation_id, p.expires_at));
        false
    });

    // Evict any prior active pairing for this desktop only upon confirmation.
    let mut old_pids = Vec::new();
    state.persisted.paired_desktops.retain(|existing| {
        let same_agent = existing.agent_id_pk == promoted.agent_id_pk
            || existing.pairing_id == promoted.pairing_id;
        if same_agent {
            if let Some(wake) = &existing.wake {
                removed_grants.push(wake.clone());
            }
            removed_invites.push((
                existing.invitation_id,
                now.saturating_add(MAX_PAIRING_FUTURE_EXPIRES_SECS),
            ));
            old_pids.push(existing.pairing_id);
        }
        !same_agent
    });
    let mut cancelled_handles = Vec::new();
    let mut cancelled_imports = Vec::new();
    for pid in old_pids {
        cancelled_handles.extend(state.requests.cancel_for_pairing(pid));
        cancelled_imports.extend(state.requests.cancel_imports_for_pairing(pid));
    }

    let (label, transport) = if promoted.wake.is_some() {
        ("Relay", ArrivalTransport::Relay)
    } else {
        ("Bluetooth LE", ArrivalTransport::BluetoothLe)
    };
    let paired_hostname = sanitize_ui_display_str(&promoted.hostname, MAX_UI_DISPLAY_CHARS);
    // Insert the promoted pairing before retiring evicted grants so
    // `min_grant_epoch` never advances past the promoted grant's epoch.
    state
        .persisted
        .paired_desktops
        .push(PersistedPairedDesktop {
            pairing_id: promoted.pairing_id,
            pair_transcript_hash: promoted.pair_transcript_hash,
            hostname: paired_hostname.clone(),
            agent_id_pk: promoted.agent_id_pk,
            wake: promoted.wake,
            last_used_at: touch_used.then_some(now),
            psk: promoted.psk,
            invitation_id: promoted.invitation_id,
        });
    for (id, expires_at) in removed_invites {
        state.persisted.record_used_invitation(id, expires_at, now);
    }
    if !removed_grants.is_empty() {
        remote::retire_grants(&mut state.persisted, removed_grants, &state.phone_id, now);
    }
    state.record_activity(
        ActivityKind::ClientPaired,
        format!("Paired {}", display_hostname(&paired_hostname)),
        label.into(),
        Some(transport),
        None,
        None,
        None,
    );
    Ok((true, cancelled_handles, cancelled_imports))
}

/// Process-wide state shared by cold JNI background handlers and foreground Tauri startup.
static LIVE_STATE: OnceLock<SharedState> = OnceLock::new();
static LIVE_STATE_INIT_LOCK: Mutex<()> = Mutex::new(());

fn get_or_init_live_state(data_dir: &std::path::Path) -> Result<SharedState, String> {
    if let Some(existing) = LIVE_STATE.get() {
        return Ok(Arc::clone(existing));
    }
    let _init_guard = LIVE_STATE_INIT_LOCK.lock().unwrap();
    if let Some(existing) = LIVE_STATE.get() {
        return Ok(Arc::clone(existing));
    }
    let state_path = default_mobile_state_path(data_dir);
    #[cfg_attr(not(target_os = "android"), allow(unused_mut))]
    let mut loaded = MobileAppState::load_or_create(state_path).map_err(|e| format!("{e:#}"))?;
    #[cfg(target_os = "android")]
    {
        match storage::state_key_security_level() {
            Ok(Some(HardwareSecurityLevel::Software)) => {
                log_mobile_warn("Mobile state wrapping key is software-backed (no TEE/StrongBox)");
            }
            Ok(Some(level)) => {
                log_mobile(&format!("Mobile state wrapping key security level: {level:?}"));
            }
            Ok(None) => {
                log_mobile_warn("Mobile state wrapping key security level unavailable");
            }
            Err(err) => {
                log_mobile_warn(&format!(
                    "Could not inspect state wrapping key security level: {err}"
                ));
            }
        }
        key_import::recover_interrupted_installs(
            &mut loaded,
            storage::discard_interrupted_split_key,
            remote::android::delete_key,
        )?;
    }
    let shared: SharedState = Arc::new(Mutex::new(loaded));
    let _ = LIVE_STATE.set(Arc::clone(&shared));
    Ok(shared)
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
const MAX_BLE_REASSEMBLER_DEVICES: usize = 8;

pub struct MobileAppState {
    state_path: PathBuf,
    persisted: PersistedMobileState,
    phone_id: DeviceIdentityKeyPair,
    /// Parsed pairing URIs staged behind opaque single-use handles so raw
    /// pairing seeds never enter the WebView.
    staged_pairings: Vec<StagedPairing>,
    /// Confirmed pairing QR and local name waiting for `AgentPairHello` over BLE.
    pending_qr: Option<PendingBlePairing>,
    /// ACKs returned to the UI as pending while desktop fingerprint confirmation
    /// is still in progress (or within the brief post-completion grace window).
    retained_ble_pairings: HashMap<[u8; 16], PendingBlePairing>,
    ble_stopping: bool,
    /// Channel ID that currently owns temporary BLE pairing advertising (if any).
    active_ble_pairing_channel: Option<[u8; 16]>,
    /// Relay setup owns a lease while its ephemeral pairing TLS object is live.
    relay_pairing_channels: HashMap<[u8; 16], remote::RelayPairingSlot>,
    /// Most recent `(AgentPairHello, device_addr)` received over BLE before scanning the QR.
    pending_ble_hello: Option<(AgentPairHello, Option<String>)>,
    requests: PhoneRequestManager,
    channel: channel::Server,
    last_rejection_notify_unix: Option<u64>,
    last_rejection_notify_by_pairing: HashMap<[u8; 16], u64>,
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    ble_reassemblers: HashMap<String, BleReassembler>,
    #[cfg(target_os = "android")]
    relay_peers: remote::android::Peers,
}

impl MobileAppState {
    pub fn load_or_create(state_path: PathBuf) -> anyhow::Result<Self> {
        let mut persisted = PersistedMobileState::load_or_create(&state_path)?;
        let now = unix_now();
        let phone_id = persisted.phone_identity()?;
        let before_pending = persisted.pending_pairings.len();
        let before_used = persisted.used_invitations.len();
        persisted.prune_used_invitations(now);
        remote::retain_pending(&mut persisted, &phone_id, now, |p| now < p.expires_at);
        if persisted.pending_pairings.len() != before_pending
            || persisted.used_invitations.len() != before_used
        {
            persisted.save_atomic(&state_path)?;
        }
        let mut requests = PhoneRequestManager::with_known_hosts(persisted.known_hosts.clone());
        requests.tracker =
            passhkey_protocol::request_state::RequestTracker::restore(&persisted.request_counters);
        // Old notification descriptors cannot recover a TLS request after process death.
        persisted.remote.clear_sessions();
        Ok(Self {
            state_path,
            persisted,
            phone_id,
            staged_pairings: Vec::new(),
            pending_qr: None,
            retained_ble_pairings: HashMap::new(),
            active_ble_pairing_channel: None,
            ble_stopping: false,
            relay_pairing_channels: HashMap::new(),
            pending_ble_hello: None,
            requests,
            channel: channel::Server::default(),
            last_rejection_notify_unix: None,
            last_rejection_notify_by_pairing: HashMap::new(),
            ble_reassemblers: HashMap::new(),
            #[cfg(target_os = "android")]
            relay_peers: remote::android::Peers::default(),
        })
    }

    fn write_snapshot(
        path: &std::path::Path,
        state: &mut PersistedMobileState,
        requests: &mut PhoneRequestManager,
    ) -> Result<(), String> {
        let now = unix_now();
        requests.tracker.retain_pairings(|pairing| {
            state
                .paired_desktops
                .iter()
                .any(|p| p.pairing_id == pairing)
                || state
                    .pending_pairings
                    .iter()
                    .any(|p| p.pairing_id == pairing)
        });
        state.request_counters = requests.tracker.high_water_marks();
        state.prune_used_invitations(now);
        state.remote.prune(requests, &state.paired_desktops, now);
        state
            .save_atomic(path)
            .map_err(|e| format!("failed persisting mobile state: {e}"))
    }

    fn discard_cancelled_channels(&mut self) {
        for digest in self.requests.take_discarded_digests() {
            self.channel.discard(digest);
        }
    }

    fn abort_relay_pairings(&self) {
        for slot in self.relay_pairing_channels.values() {
            let _ = slot.cancel.send(true);
        }
    }

    fn abort_relay_pairing_for(&self, pairing_id: [u8; 16]) {
        for slot in self.relay_pairing_channels.values() {
            if slot.pairing_id == Some(pairing_id) {
                let _ = slot.cancel.send(true);
            }
        }
    }

    fn prune_staged_pairings(&mut self, now: u64) {
        self.staged_pairings.retain(|s| now < s.qr.expires_at);
    }

    fn stage_pairing_qr(&mut self, uri: &str, now: u64) -> Result<PairingPreview, String> {
        let qr = PairingQrUri::from_uri(uri).map_err(|e| sanitize_pairing_error(&e))?;
        qr.check_expiry(now)
            .map_err(|e| sanitize_pairing_error(&e))?;
        self.prune_staged_pairings(now);
        if self.staged_pairings.len() >= MAX_STAGED_PAIRINGS {
            self.staged_pairings.remove(0);
        }
        let handle = hex::encode(
            random_bytes::<16>().map_err(|_| "Could not stage pairing QR code".to_string())?,
        );
        let remote_available = qr
            .remote
            .as_ref()
            .is_none_or(|i| remote::matches_service(&self.persisted.settings, i.broker));
        let preview = PairingPreview {
            handle: handle.clone(),
            hostname: sanitize_ui_display_str(&qr.hostname, MAX_UI_DISPLAY_CHARS),
            short_fingerprint: qr.short_fingerprint(),
            phone_fingerprint: phone_identity_short_fp(&self.phone_id),
            expires_at: qr.expires_at,
            expired: false,
            remote: qr.remote.is_some(),
            remote_available,
            remote_enabled: self.persisted.settings.remote_enabled,
        };
        self.staged_pairings.push(StagedPairing { handle, qr });
        Ok(preview)
    }

    fn take_staged_pairing(&mut self, handle: &str, now: u64) -> Result<PairingQrUri, String> {
        self.prune_staged_pairings(now);
        let pos = self
            .staged_pairings
            .iter()
            .position(|s| s.handle == handle)
            .ok_or("Pairing preview expired or was already used")?;
        let qr = self.staged_pairings.remove(pos).qr;
        qr.check_expiry(now)
            .map_err(|e| sanitize_pairing_error(&e))?;
        Ok(qr)
    }

    fn discard_staged_pairing(&mut self, handle: &str) {
        self.staged_pairings.retain(|s| s.handle != handle);
    }

    fn allow_rejection_notification(&mut self, pairing: [u8; 16], now: u64) -> bool {
        if self
            .last_rejection_notify_unix
            .is_some_and(|t| now.saturating_sub(t) < REJECT_NOTIFY_GLOBAL_COOLDOWN_SECS)
        {
            return false;
        }
        self.last_rejection_notify_by_pairing
            .retain(|_, &mut t| now.saturating_sub(t) < REJECT_NOTIFY_PAIRING_COOLDOWN_SECS);
        if self.last_rejection_notify_by_pairing.contains_key(&pairing) {
            return false;
        }
        if self.last_rejection_notify_by_pairing.len() >= MAX_REJECT_NOTIFY_PAIRINGS
            && let Some(oldest) = self
                .last_rejection_notify_by_pairing
                .iter()
                .min_by_key(|&(_, &t)| t)
                .map(|(&k, _)| k)
        {
            self.last_rejection_notify_by_pairing.remove(&oldest);
        }
        self.last_rejection_notify_by_pairing.insert(pairing, now);
        self.last_rejection_notify_unix = Some(now);
        true
    }

    fn check_ble_enabled(&self) -> Result<(), String> {
        if self.persisted.settings.ble_server_enabled && !self.ble_stopping {
            Ok(())
        } else {
            Err("Bluetooth access disabled".into())
        }
    }

    fn check_transport(&self, transport: ArrivalTransport, pairing: [u8; 16]) -> Result<(), String> {
        match transport {
            ArrivalTransport::BluetoothLe => self.check_ble_enabled(),
            ArrivalTransport::Relay => remote::check_enabled(&self.persisted, pairing),
        }
    }

    fn prune_ble_pairings(&mut self, now: u64) {
        let persisted = &self.persisted;
        self.retained_ble_pairings.retain(|_, attempt| {
            persisted.settings.ble_server_enabled
                && attempt
                    .session
                    .as_ref()
                    .is_some_and(|p| p.check_live(persisted, now).is_ok())
        });
    }

    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    fn take_ble_pairing(&mut self, channel: [u8; 16]) -> Option<(PendingBlePairing, bool)> {
        if self
            .pending_qr
            .as_ref()
            .is_some_and(|p| p.qr.channel_id == channel)
        {
            self.pending_qr.take().map(|p| (p, true))
        } else {
            self.retained_ble_pairings
                .remove(&channel)
                .map(|p| (p, false))
        }
    }

    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    fn return_ble_pairing(&mut self, attempt: PendingBlePairing, foreground: bool) {
        if foreground {
            self.pending_qr = Some(attempt);
        } else {
            self.retained_ble_pairings
                .insert(attempt.qr.channel_id, attempt);
        }
    }

    fn retain_channels(&mut self, now: u64) {
        self.prune_ble_pairings(now);
        let persisted = &self.persisted;
        self.channel
            .retain(|id| snapshot_pairing_for_envelope(persisted, id, now).is_some());
    }

    fn save(&mut self) -> Result<(), String> {
        Self::write_snapshot(&self.state_path, &mut self.persisted, &mut self.requests)?;
        self.discard_cancelled_channels();
        self.retain_channels(unix_now());
        if let Some(pairing) = &self.pending_qr {
            pairing.changed.notify_one();
        }
        #[cfg(target_os = "android")]
        remote::android::saved(self);
        Ok(())
    }

    fn save_expiry(
        &mut self,
        now: u64,
        expired: &[ExpiredSignRequest],
    ) -> Result<PrunedPendingPairings, String> {
        if expired.is_empty()
            && self
                .persisted
                .pending_pairings
                .iter()
                .all(|p| now < p.expires_at)
        {
            return Ok(PrunedPendingPairings::default());
        }

        // Expired handles stay terminal even if the activity write fails.
        let prev_persisted = self.persisted.clone();
        let prev_requests = self.requests.clone();
        let pruned = prune_expired_pending_pairings(self, now);
        for item in expired {
            let (title, subtitle, message_hash, host_verified) =
                format_sign_activity_details(&item.view, None);
            self.record_activity(
                ActivityKind::SignExpired,
                title,
                subtitle,
                Some(item.view.transport),
                message_hash,
                host_verified,
                Some(item.protection_tier),
            );
        }
        if let Err(err) = self.save() {
            self.persisted = prev_persisted;
            self.requests = prev_requests;
            return Err(err);
        }
        Ok(pruned)
    }

    /// Only announce committed key-list changes, never routine state writes.
    fn save_keys(&mut self) -> Result<(), String> {
        let prev_revision = self.persisted.key_revision;
        self.persisted.key_revision = prev_revision
            .checked_add(1)
            .ok_or("key revision overflow")?;
        if let Err(err) = self.save() {
            self.persisted.key_revision = prev_revision;
            return Err(err);
        }
        #[cfg(target_os = "android")]
        self.relay_peers.keys_changed();
        Ok(())
    }

    fn save_certificate_change(
        &mut self,
        cancel_certs_for: Option<(&str, Option<&str>)>,
    ) -> Result<(Vec<String>, Vec<PendingImportHandle>), String> {
        let prev_requests = self.requests.clone();
        let prev_remote = self.persisted.remote.clone();
        let (dismissed, mut cancelled_imports) = self
            .requests
            .cancel_invalid_keys(&self.persisted.keys, unix_now());
        if let Some((key_id, except_handle)) = cancel_certs_for {
            cancelled_imports.extend(
                self.requests
                    .cancel_cert_imports_for_key(key_id, except_handle),
            );
        }
        if let Err(e) = self.save_keys() {
            self.requests = prev_requests;
            self.persisted.remote = prev_remote;
            return Err(e);
        }
        Ok((dismissed, cancelled_imports))
    }

    fn locate_certificate(
        &self,
        key_id: &str,
        fingerprint: &str,
    ) -> Result<(usize, usize), String> {
        let i = self
            .persisted
            .keys
            .iter()
            .position(|k| k.summary.key_id == key_id)
            .ok_or("key not found")?;
        let j = self.persisted.keys[i]
            .summary
            .certificates
            .iter()
            .position(|c| c.details().fingerprint == fingerprint)
            .ok_or("certificate no longer attached to this key")?;
        Ok((i, j))
    }

    fn remove_certificate(
        &mut self,
        key_id: &str,
        fingerprint: &str,
    ) -> Result<(Vec<String>, Vec<PendingImportHandle>), String> {
        let (i, j) = self.locate_certificate(key_id, fingerprint)?;
        let old_activity = self.persisted.activity.clone();
        let key_label = self.persisted.keys[i].summary.label.clone();
        let protection_tier = self.persisted.keys[i].summary.protection_tier;
        let removed = self.persisted.keys[i].summary.certificates.remove(j);
        let details = removed.details();
        self.record_activity(
            ActivityKind::CertificateDeleted,
            format!("Removed certificate from {key_label}"),
            format!("Serial {} • CA {}", details.serial, details.issuer),
            None,
            None,
            None,
            Some(protection_tier),
        );
        self.save_certificate_change(Some((key_id, None)))
            .inspect_err(|_| {
                self.persisted.keys[i]
                    .summary
                    .certificates
                    .insert(j, removed);
                self.persisted.activity = old_activity;
            })
    }

    fn key_summaries(&self) -> Vec<PublicKeySummary> {
        self.persisted
            .keys
            .iter()
            .map(|k| k.summary.clone())
            .collect()
    }

    fn touch_desktop_last_used(&mut self, pairing_id: [u8; 16], now: u64) {
        if let Some(d) = self
            .persisted
            .paired_desktops
            .iter_mut()
            .find(|d| d.pairing_id == pairing_id)
        {
            d.last_used_at = Some(now);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_activity(
        &mut self,
        kind: ActivityKind,
        title: String,
        subtitle: String,
        transport: Option<ArrivalTransport>,
        message_hash: Option<String>,
        host_verified: Option<bool>,
        protection_tier: Option<ProtectionTier>,
    ) {
        let now = unix_now();
        let id = random_bytes::<8>()
            .map(hex::encode)
            .unwrap_or_else(|_| now.to_string());
        let transport_str = transport.map(|t| match t {
            ArrivalTransport::BluetoothLe => "bluetooth_le".to_string(),
            ArrivalTransport::Relay => "relay".to_string(),
        });
        self.persisted.push_activity(ActivityEntry {
            id,
            timestamp: now,
            kind,
            title,
            subtitle,
            transport: transport_str,
            message_hash,
            host_verified,
            protection_tier,
        });
    }
}

fn format_sign_activity_details(
    view: &PendingApprovalView,
    chosen_server_name: Option<&str>,
) -> (String, String, Option<String>, Option<bool>) {
    let desktop = sanitize_ui_display_bounded(&view.paired_desktop_hostname, 48, 144);
    let key_label = sanitize_ui_display_bounded(&view.key_label, 48, 144);
    let subtitle = format!("from {desktop} • {key_label}");
    match &view.parsed_payload {
        ParsedSignPayload::UserAuth(ua) => {
            // Cap username and host before formatting so trailing `(unverified)`
            // qualifiers are never truncated by `push_activity`.
            let user = sanitize_ui_display_bounded(&ua.username, 40, 120);
            let (title, verified) = match &view.host_verification {
                HostVerificationSummary::KnownHostMatch { host, .. } => (
                    format!(
                        "SSH login to {user}@{}",
                        sanitize_ui_display_bounded(host, 64, 192)
                    ),
                    true,
                ),
                HostVerificationSummary::VerifiedNewHost {
                    default_name,
                    host_key_fingerprint,
                    ..
                } => {
                    let chosen = chosen_server_name
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let host = chosen
                        .or(default_name.as_deref())
                        .map(|h| sanitize_ui_display_bounded(h, 64, 192))
                        .unwrap_or_else(|| short_fingerprint_ellipsis(host_key_fingerprint));
                    (format!("SSH login to {user}@{host}"), true)
                }
                HostVerificationSummary::HostboundWithoutSessionProof {
                    known_host,
                    reported_host,
                    host_key_fingerprint,
                    ..
                } => {
                    let host = known_host
                        .as_deref()
                        .or(reported_host.as_deref())
                        .map(|h| sanitize_ui_display_bounded(h, 48, 144))
                        .unwrap_or_else(|| short_fingerprint_ellipsis(host_key_fingerprint));
                    (
                        format!("SSH login as {user} → {host} (unverified, no session proof)"),
                        false,
                    )
                }
                HostVerificationSummary::UnverifiedNonHostbound { reported_host, .. } => {
                    let title = match reported_host.as_deref() {
                        Some(h) => format!(
                            "SSH login as {user} → {} (unverified, not host-bound)",
                            sanitize_ui_display_bounded(h, 48, 144)
                        ),
                        None => format!("SSH login as {user} (unverified, not host-bound)"),
                    };
                    (title, false)
                }
                HostVerificationSummary::UnverifiedAbsentProof { reported_host } => {
                    let title = match reported_host.as_deref() {
                        Some(h) => format!(
                            "SSH login as {user} → {} (unverified)",
                            sanitize_ui_display_bounded(h, 48, 144)
                        ),
                        None => format!("SSH login as {user} (unverified)"),
                    };
                    (title, false)
                }
            };
            (title, subtitle, None, Some(verified))
        }
        ParsedSignPayload::SshSig(sig) => (
            format!(
                "SSH signature for {}",
                sanitize_ui_display_bounded(&sig.namespace, 64, 192)
            ),
            subtitle,
            Some(hex::encode(&sig.message_hash)),
            None,
        ),
    }
}

type SharedState = Arc<Mutex<MobileAppState>>;

struct AppStateSlot {
    state: Option<SharedState>,
    startup_error: Option<String>,
}

impl AppStateSlot {
    fn get(&self) -> Result<&SharedState, String> {
        self.state.as_ref().ok_or_else(|| {
            self.startup_error
                .clone()
                .unwrap_or_else(|| "Storage unavailable".into())
        })
    }
}

#[tauri::command]
fn get_startup_error(state: State<'_, AppStateSlot>) -> Option<String> {
    state.startup_error.clone()
}

#[tauri::command]
fn list_keys(state: State<'_, AppStateSlot>) -> Result<Vec<StoredMobileKeyView>, String> {
    Ok(state
        .get()?
        .lock()
        .unwrap()
        .persisted
        .keys
        .iter()
        .map(StoredMobileKeyView::from)
        .collect())
}

#[tauri::command]
async fn get_keystore_capabilities<R: Runtime>(
    app: AppHandle<R>,
) -> Result<KeystoreCapabilities, String> {
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<PasshkeyNative<R>>()
            .probe_keystore_capabilities()
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("keystore probe task failed: {e}"))?
}

#[tauri::command]
async fn probe_key_statuses<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
) -> Result<HashMap<String, KeystoreKeyStatus>, String> {
    let shared = state.get()?;
    let items: Vec<ProbeKeyItem> = {
        let s = shared.lock().unwrap();
        s.persisted
            .keys
            .iter()
            .map(|k| ProbeKeyItem {
                alias: k.summary.key_id.clone(),
                key_type: k.summary.algorithm,
                protection_tier: k.summary.protection_tier,
                has_sealed_seed: k.sealed_seed_b64.is_some(),
            })
            .collect()
    };
    if items.is_empty() {
        return Ok(HashMap::new());
    }
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<PasshkeyNative<R>>()
            .probe_key_statuses(items)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("key status probe task failed: {e}"))?
}

#[tauri::command]
fn list_activity(state: State<'_, AppStateSlot>) -> Result<Vec<ActivityEntry>, String> {
    Ok(state.get()?.lock().unwrap().persisted.activity.clone())
}

#[tauri::command]
async fn clear_activity<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
) -> Result<(), String> {
    let shared = Arc::clone(state.get()?);
    let count = shared.lock().unwrap().persisted.activity.len();
    if count == 0 {
        return Ok(());
    }
    let noun = if count == 1 { "entry" } else { "entries" };
    prompt_biometric(&app, "Clear activity log", Some(format!("{count} {noun}"))).await?;
    {
        let mut s = shared.lock().unwrap();
        let old_activity = std::mem::take(&mut s.persisted.activity);
        if let Err(err) = s.save() {
            s.persisted.activity = old_activity;
            return Err(err);
        }
    }
    let _ = app.emit("passhkey-activity-updated", ());
    Ok(())
}

#[tauri::command]
fn get_settings(state: State<'_, AppStateSlot>) -> Result<MobileSettings, String> {
    Ok(state.get()?.lock().unwrap().persisted.settings.clone())
}

#[tauri::command]
fn get_phone_fingerprint(state: State<'_, AppStateSlot>) -> Result<String, String> {
    let s = state.get()?.lock().unwrap();
    Ok(phone_identity_short_fp(&s.phone_id))
}

async fn prompt_biometric<R: Runtime>(
    app: &AppHandle<R>,
    title: &str,
    subtitle: Option<String>,
) -> Result<(), String> {
    let h = app.clone();
    let title = title.to_string();
    tauri::async_runtime::spawn_blocking(move || {
        h.state::<PasshkeyNative<R>>()
            .authenticate_biometric(title, subtitle)
    })
    .await
    .map_err(|e| format!("biometric task failed: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_invalidate_on_biometric_enrollment<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    enabled: bool,
) -> Result<MobileSettings, String> {
    let shared = state.get()?;
    if !enabled {
        prompt_biometric(
            &app,
            "Keep keys on new biometrics?",
            Some("New keys will stay usable after new biometrics are enrolled".into()),
        )
        .await?;
    }
    approval::change_policy(&app, shared, |settings, _| {
        settings.invalidate_on_biometric_enrollment = enabled;
        Ok(())
    })
}

#[tauri::command]
async fn set_allow_unverified_public_key<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    enabled: bool,
) -> Result<MobileSettings, String> {
    let shared = state.get()?;
    if enabled {
        prompt_biometric(&app, "Allow unverified SSH logins", None).await?;
    }
    approval::change_policy(&app, shared, |settings, _| {
        settings.allow_unverified_public_key = enabled;
        Ok(())
    })
}

#[tauri::command]
async fn set_allow_software_keys<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    enabled: bool,
) -> Result<MobileSettings, String> {
    let shared = state.get()?;
    if enabled {
        prompt_biometric(&app, "Allow software-only keys", None).await?;
    }
    approval::change_policy(&app, shared, |settings, _| {
        settings.allow_software_keys = enabled;
        Ok(())
    })
}

#[tauri::command]
async fn set_relay_url<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    wake_url: String,
) -> Result<MobileSettings, String> {
    let shared = state.get()?;
    let normalized = validate_relay_url(&wake_url)?;
    let host = relay_host_for_prompt(&normalized);
    prompt_biometric(&app, "Change relay URL", Some(host)).await?;
    remote::set_url(shared, &normalized)
        .await
        .map_err(|e| e.to_string())
}

fn hardware_generation_available(algorithm: SshKeyAlgorithm, caps: &KeystoreCapabilities) -> bool {
    use HardwareSecurityLevel::Software;
    match algorithm {
        // Ed25519 can fall back to a per-operation hardware-sealed seed.
        SshKeyAlgorithm::Ed25519 => {
            caps.ed25519_security_level != Software || caps.aes_gcm_security_level != Software
        }
        SshKeyAlgorithm::MlDsa44Ed25519 => caps.aes_gcm_security_level != Software,
        SshKeyAlgorithm::MlDsa87P384 => {
            caps.ec_p384_security_level != Software && caps.aes_gcm_security_level != Software
        }
        SshKeyAlgorithm::EcdsaP384 => caps.ec_p384_security_level != Software,
        SshKeyAlgorithm::Rsa3072 => caps.rsa3072_security_level != Software,
        SshKeyAlgorithm::Rsa4096 => caps.rsa4096_security_level != Software,
    }
}

#[tauri::command]
async fn generate_ssh_key<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    label: String,
    algorithm: SshKeyAlgorithm,
) -> Result<StoredMobileKeyView, String> {
    let shared = Arc::clone(state.get()?);
    let label = match label.trim() {
        "" => algorithm.ssh_name().to_string(),
        _ => validate_display_label(&label, "Key label")?,
    };
    tauri::async_runtime::spawn_blocking(move || {
        let (invalidate, allow_software) = {
            let s = shared.lock().unwrap();
            (
                s.persisted.settings.invalidate_on_biometric_enrollment,
                s.persisted.settings.allow_software_keys,
            )
        };
        let key_id = format!(
            "k_{}",
            hex::encode(random_bytes::<8>().map_err(|e| e.to_string())?)
        );

        // Software seeds are generated and sealed natively so plaintext seeds never cross the Tauri bridge.
        let native = app.state::<PasshkeyNative<R>>();
        const NO_HARDWARE: &str = "Hardware Keystore (StrongBox/TEE) is unavailable for this algorithm. Enable 'Allow software-only keys' in Settings to opt in.";
        if !allow_software {
            let caps = native
                .probe_keystore_capabilities()
                .map_err(|e| e.to_string())?;
            if !hardware_generation_available(algorithm, &caps) {
                return Err(NO_HARDWARE.into());
            }
        }
        let gen_res = native
            .generate_key(GenerateKeyRequest {
                alias: key_id.clone(),
                label: label.clone(),
                key_type: algorithm,
                invalidate_on_biometric_enrollment: invalidate,
                allow_software,
            })
            .map_err(|e| e.to_string())?;

        let finish = || -> Result<StoredMobileKeyView, String> {
            let decode_b64 = |field: Option<&str>, missing: &str| -> Result<Vec<u8>, String> {
                STANDARD
                    .decode(field.ok_or(missing)?)
                    .map_err(|e| e.to_string())
            };
            let ssh_pk = match algorithm {
                SshKeyAlgorithm::MlDsa44Ed25519
                | SshKeyAlgorithm::Ed25519
                | SshKeyAlgorithm::MlDsa87P384 => {
                    let blob = decode_b64(
                        gen_res.ssh_public_key_blob_b64.as_deref(),
                        "missing native SSH public key blob",
                    )?;
                    SshPublicKey::from_ssh_blob(&blob).map_err(|e| e.to_string())?
                }
                SshKeyAlgorithm::EcdsaP384 => SshPublicKey::EcdsaP384(decode_b64(
                    gen_res.hardware_public_key_b64.as_deref(),
                    "missing hardware P-384 public key",
                )?),
                SshKeyAlgorithm::Rsa3072 | SshKeyAlgorithm::Rsa4096 => {
                    let blob = decode_b64(
                        gen_res.hardware_public_key_b64.as_deref(),
                        "missing hardware RSA public key",
                    )?;
                    SshPublicKey::from_ssh_blob(&blob).map_err(|e| e.to_string())?
                }
            };

            let authorized_key_line = ssh_pk
                .to_authorized_key(Some(&label))
                .map_err(|e| e.to_string())?;
            let summary = PublicKeySummary {
                certificates: Vec::new(),
                key_id: key_id.clone(),
                label,
                algorithm,
                ssh_public_key_blob: ssh_pk.to_ssh_blob(),
                fingerprint_sha256: ssh_pk.fingerprint_sha256(),
                protection_tier: gen_res.protection_tier,
                security_level: gen_res.security_level,
                auth_policy: gen_res.auth_policy,
                invalidate_on_biometric_enrollment: gen_res.invalidate_on_biometric_enrollment,
            };

            let stored = StoredMobileKey {
                authorized_key_line,
                summary,
                sealed_seed_b64: gen_res.sealed_seed_b64,
            };
            let mut s = shared.lock().unwrap();
            if stored.summary.security_level == HardwareSecurityLevel::Software
                && (!allow_software || !s.persisted.settings.allow_software_keys)
            {
                return Err(NO_HARDWARE.into());
            }
            let mut keys = s.key_summaries();
            keys.push(stored.summary.clone());
            validate_key_list(&keys).map_err(|e| e.to_string())?;
            let old_activity = s.persisted.activity.clone();
            s.persisted.keys.push(stored.clone());
            s.record_activity(
                ActivityKind::KeyGenerated,
                format!("Generated key {}", stored.summary.label),
                format!("{:?}", stored.summary.security_level),
                None,
                None,
                None,
                Some(stored.summary.protection_tier),
            );
            if let Err(err) = s.save_keys() {
                s.persisted.keys.pop();
                s.persisted.activity = old_activity;
                return Err(err);
            }
            Ok(StoredMobileKeyView::from(&stored))
        };

        match finish() {
            Ok(view) => {
                let _ = app.emit("passhkey-keys-updated", ());
                let _ = app.emit("passhkey-activity-updated", ());
                Ok(view)
            }
            Err(err) => {
                if let Err(cleanup) = native.delete_key(key_id) {
                    return Err(format!("{err}; cleanup failed: {cleanup}"));
                }
                Err(err)
            }
        }
    })
    .await
    .map_err(|e| format!("key generation task failed: {e}"))?
}

#[tauri::command]
async fn delete_ssh_key<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    key_id: String,
) -> Result<(), String> {
    let shared = Arc::clone(state.get()?);
    let (key_label, key_fp) = {
        let s = shared.lock().unwrap();
        s.persisted
            .keys
            .iter()
            .find(|k| k.summary.key_id == key_id)
            .map(|k| (k.summary.label.clone(), k.summary.fingerprint_sha256.clone()))
            .ok_or_else(|| "key not found".to_string())?
    };

    prompt_biometric(&app, "Delete key", Some(format!("{key_fp}\n{key_label}"))).await?;

    let app_for_delete = app.clone();
    let alias = key_id.clone();
    tauri::async_runtime::spawn_blocking(move || {
        app_for_delete
            .state::<PasshkeyNative<R>>()
            .delete_key(alias)
            .map_err(|e| format!("Android Keystore could not delete the key: {e}"))
    })
    .await
    .map_err(|e| format!("key deletion task failed: {e}"))??;

    let mut s = shared.lock().unwrap();
    if let Some(idx) = s
        .persisted
        .keys
        .iter()
        .position(|k| k.summary.key_id == key_id)
    {
        let old_activity = s.persisted.activity.clone();
        let removed = s.persisted.keys.remove(idx);
        s.record_activity(
            ActivityKind::KeyDeleted,
            format!("Deleted key {}", removed.summary.label),
            removed.summary.fingerprint_sha256.clone(),
            None,
            None,
            None,
            Some(removed.summary.protection_tier),
        );
        // A failed metadata write cannot undo the Keystore deletion.
        let (dismissed, cancelled_imports) = s.requests.cancel_for_key(&key_id);
        let saved = s.save_keys().inspect_err(|_| {
            s.persisted.keys.insert(idx, removed);
            s.persisted.activity = old_activity;
        });
        s.discard_cancelled_channels();
        drop(s);
        #[cfg(target_os = "android")]
        approval::cancel_android_imports(&cancelled_imports);
        #[cfg(not(target_os = "android"))]
        let _ = cancelled_imports;
        approval::dismiss_stale(&app, dismissed);
        saved?;
    } else {
        drop(s);
    }
    let _ = app.emit("passhkey-keys-updated", ());
    let _ = app.emit("passhkey-activity-updated", ());
    Ok(())
}

#[tauri::command]
async fn delete_ssh_certificate<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    key_id: String,
    fingerprint: String,
) -> Result<(), String> {
    let shared = Arc::clone(state.get()?);
    let prompt = {
        let s = shared.lock().unwrap();
        let (i, j) = s.locate_certificate(&key_id, &fingerprint)?;
        let key = &s.persisted.keys[i].summary;
        let cert = key.certificates[j].details();
        let label = sanitize_ui_display_bounded(&key.label, 32, 96);
        format!(
            "{}\n{label} • Serial {}\nCA {}",
            cert.fingerprint, cert.serial, cert.issuer
        )
    };
    prompt_biometric(&app, "Remove SSH certificate?", Some(prompt)).await?;

    // Re-resolve the exact signed blob after prompting; never delete by list index or issuer.
    let (dismissed, cancelled_imports) = shared
        .lock()
        .unwrap()
        .remove_certificate(&key_id, &fingerprint)?;
    #[cfg(target_os = "android")]
    approval::cancel_android_imports(&cancelled_imports);
    #[cfg(not(target_os = "android"))]
    let _ = cancelled_imports;
    approval::dismiss_stale(&app, dismissed);
    let _ = app.emit("passhkey-keys-updated", ());
    let _ = app.emit("passhkey-activity-updated", ());
    Ok(())
}

#[tauri::command]
async fn rename_ssh_key<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    key_id: String,
    label: String,
) -> Result<StoredMobileKeyView, String> {
    let shared = Arc::clone(state.get()?);
    let trimmed = validate_display_label(&label, "Key label")?;
    let (old_label_prompt, fp_prompt) = {
        let s = shared.lock().unwrap();
        let k = s
            .persisted
            .keys
            .iter()
            .find(|k| k.summary.key_id == key_id)
            .ok_or_else(|| "key not found".to_string())?;
        if k.summary.label == trimmed {
            return Ok(StoredMobileKeyView::from(k));
        }
        (k.summary.label.clone(), k.summary.fingerprint_sha256.clone())
    };
    prompt_biometric(
        &app,
        "Rename key",
        Some(format!(
            "{}\n{old_label_prompt} → {trimmed}",
            short_fingerprint_ellipsis(&fp_prompt)
        )),
    )
    .await?;

    let (updated, cancelled_imports) = {
        let mut s = shared.lock().unwrap();
        let i = s
            .persisted
            .keys
            .iter()
            .position(|k| k.summary.key_id == key_id)
            .ok_or_else(|| "key not found".to_string())?;
        let mut keys = s.key_summaries();
        keys[i].label.clone_from(&trimmed);
        validate_key_list(&keys).map_err(|e| e.to_string())?;
        let k = &mut s.persisted.keys[i];
        let pk = SshPublicKey::from_ssh_blob(&k.summary.ssh_public_key_blob)
            .map_err(|e| e.to_string())?;
        let authorized_key_line = pk
            .to_authorized_key(Some(&trimmed))
            .map_err(|e| e.to_string())?;
        let fp = k.summary.fingerprint_sha256.clone();
        let protection_tier = k.summary.protection_tier;
        let old_label = std::mem::replace(&mut k.summary.label, trimmed.clone());
        let old_line = std::mem::replace(&mut k.authorized_key_line, authorized_key_line);
        let updated = StoredMobileKeyView::from(&*k);
        let old_activity = s.persisted.activity.clone();
        let prev_requests = s.requests.clone();
        s.record_activity(
            ActivityKind::KeyRenamed,
            format!("Renamed key {old_label} → {trimmed}"),
            fp,
            None,
            None,
            None,
            Some(protection_tier),
        );
        let cancelled_imports = s.requests.cancel_cert_imports_for_key(&key_id, None);
        if let Err(err) = s.save_keys() {
            let k = &mut s.persisted.keys[i];
            k.summary.label = old_label;
            k.authorized_key_line = old_line;
            s.persisted.activity = old_activity;
            s.requests = prev_requests;
            return Err(err);
        }
        (updated, cancelled_imports)
    };
    #[cfg(target_os = "android")]
    approval::cancel_android_imports(&cancelled_imports);
    #[cfg(not(target_os = "android"))]
    let _ = cancelled_imports;
    let _ = app.emit("passhkey-keys-updated", ());
    let _ = app.emit("passhkey-activity-updated", ());
    Ok(updated)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairingPreview {
    handle: String,
    hostname: String,
    short_fingerprint: String,
    phone_fingerprint: String,
    expires_at: u64,
    expired: bool,
    remote: bool,
    remote_available: bool,
    remote_enabled: bool,
}

/// Parse and stage a pairing URI behind an opaque single-use handle without network I/O.
#[tauri::command]
fn parse_pairing_qr(
    state: State<'_, AppStateSlot>,
    uri: String,
) -> Result<PairingPreview, String> {
    let uri = Zeroizing::new(uri);
    let shared = state.get()?;
    shared.lock().unwrap().stage_pairing_qr(&uri, unix_now())
}

#[tauri::command]
fn discard_pairing_preview(state: State<'_, AppStateSlot>, handle: String) {
    if let Ok(shared) = state.get() {
        shared.lock().unwrap().discard_staged_pairing(&handle);
    }
}

#[tauri::command]
async fn complete_pairing<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    handle: String,
) -> Result<PairedDesktopView, String> {
    let shared = Arc::clone(state.get()?);
    // Consume the staged handle immediately so it is strictly single-use, even on error.
    let qr = shared
        .lock()
        .unwrap()
        .take_staged_pairing(&handle, unix_now())?;

    {
        let s = shared.lock().unwrap();
        if !s.persisted.settings.remote_setup_complete {
            return Err("Finish connection setup first".into());
        }
        if qr.remote.is_none() && !s.persisted.settings.ble_server_enabled {
            return Err(
                "Turn on Bluetooth in Settings → Connectivity before pairing over Bluetooth".into(),
            );
        }
    }
    let h_auth = app.clone();
    let pair_host = display_hostname(&qr.hostname);
    let transport_label = if qr.remote.is_some() {
        "Relay"
    } else {
        "Bluetooth"
    };
    let pair_subtitle = format!("{pair_host} • {transport_label}\n{}", qr.short_fingerprint());
    let phone_name = tauri::async_runtime::spawn_blocking(move || {
        let native = h_auth.state::<PasshkeyNative<R>>();
        native
            .authenticate_biometric("Pair client".into(), Some(pair_subtitle))
            .map(|()| {
                let raw = native
                    .device_name()
                    .unwrap_or_else(|e| {
                        log_mobile(&format!("Could not read Android device name: {e}"));
                        None
                    })
                    .unwrap_or_default();
                pairing_ack::normalize_phone_name(&raw)
            })
    })
    .await
    .map_err(|e| format!("biometric task failed: {e}"))?
    .map_err(|e| e.to_string())?;

    qr.check_expiry(unix_now())
        .map_err(|e| sanitize_pairing_error(&e))?;

    if qr.remote.is_some() {
        return remote::pair(app, shared, qr, phone_name)
            .await
            .map_err(|e| e.to_string());
    }

    let channel_id = qr.channel_id;
    let qr_expires_at = qr.expires_at;
    let app_for_start = app.clone();
    let app_for_stop = app.clone();
    let mut ble_pairing = begin_ble_pairing_advertising(
        &shared,
        &qr,
        phone_name,
        |cfg| {
            app.state::<PasshkeyNative<R>>()
                .start_ble_server(cfg)
                .map_err(|e| e.to_string())
        },
        move |cfg| restore_ble_advertising(&app_for_start, cfg),
        move || {
            let _ = app_for_stop.state::<PasshkeyNative<R>>().stop_ble_server();
        },
    )?;
    drop(qr);

    // Process any `AgentPairHello` that arrived while the user was confirming the QR.
    let buffered_hello = {
        let mut s = shared.lock().unwrap();
        match s.pending_ble_hello.take() {
            Some((h, addr)) if h.channel_id == channel_id => Some((h, addr)),
            other => {
                s.pending_ble_hello = other;
                None
            }
        }
    };
    if let Some((hello, device_addr)) = buffered_hello
        && let Err(err) = complete_ble_pair_hello(&app, &shared, hello, device_addr)
    {
        log_mobile(&format!("Ignoring buffered BLE pairing hello: {err}"));
    }

    // A complete may arrive before the ACK send returns. Wait on state
    // transitions, with a short grace period before returning a pending view.
    let deadline = tokio::time::Instant::now()
        + Duration::from_secs(qr_expires_at.saturating_sub(unix_now()).min(60));
    loop {
        let mut next = deadline;
        {
            let s = shared.lock().unwrap();
            let attempt = s
                .pending_qr
                .as_ref()
                .filter(|p| p.qr.channel_id == channel_id)
                .ok_or("Bluetooth pairing aborted")?;
            if let Some(id) = attempt
                .session
                .as_ref()
                .and_then(pairing_ack::LivePairing::pairing_id)
            {
                if let Some(d) = s
                    .persisted
                    .paired_desktops
                    .iter()
                    .find(|d| d.pairing_id == id)
                {
                    ble_pairing.keep_live = true;
                    return Ok(paired_view(d));
                }
                if let Some(sent) = attempt.ack_sent_at
                    && let Some(p) = s
                        .persisted
                        .pending_pairings
                        .iter()
                        .find(|p| p.pairing_id == id && unix_now() < p.expires_at)
                {
                    let grace = sent + Duration::from_secs(3);
                    if tokio::time::Instant::now() >= grace {
                        ble_pairing.keep_live = true;
                        return Ok(pending_view(p));
                    }
                    next = next.min(grace);
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(
                "Timed out waiting for desktop over Bluetooth LE — ensure Bluetooth is on and `passhkey pair` is running"
                    .into(),
            );
        }
        let _ = tokio::time::timeout_at(next, ble_pairing.changed.notified()).await;
    }
}

#[tauri::command]
fn list_paired_desktops(state: State<'_, AppStateSlot>) -> Result<Vec<PairedDesktopView>, String> {
    let now = unix_now();
    let s = state.get()?.lock().unwrap();
    let mut views: Vec<PairedDesktopView> = s
        .persisted
        .paired_desktops
        .iter()
        .map(paired_view)
        .collect();
    views.extend(
        s.persisted
            .pending_pairings
            .iter()
            .filter(|p| now < p.expires_at)
            .map(pending_view),
    );
    Ok(views)
}

fn parse_pairing_id_hex(pairing_id_hex: &str) -> Result<[u8; 16], String> {
    hex::decode(pairing_id_hex)
        .map_err(|e| format!("invalid pairing id: {e}"))?
        .try_into()
        .map_err(|_| "pairing id must be 16 bytes".to_string())
}

fn remove_pairing_and_save(
    s: &mut MobileAppState,
    pid: [u8; 16],
    pairing_id_hex: &str,
    now: u64,
) -> Result<(Vec<String>, Vec<PendingImportHandle>, bool), String> {
    let prev_persisted = s.persisted.clone();
    let prev_requests = s.requests.clone();
    let had_live = has_live_pairing(&s.persisted, now);
    let cancelled_handles = s.requests.cancel_for_pairing(pid);
    let cancelled_imports = s.requests.cancel_imports_for_pairing(pid);
    let mut removed_grants = Vec::new();
    let mut removed_invites = Vec::new();
    let removed_paired = s
        .persisted
        .paired_desktops
        .iter()
        .position(|d| d.pairing_id == pid)
        .map(|idx| s.persisted.paired_desktops.remove(idx));
    let mut removed_name = removed_paired.map(|d| {
        if let Some(wake) = d.wake {
            removed_grants.push(wake);
        }
        removed_invites.push((
            d.invitation_id,
            now.saturating_add(MAX_PAIRING_FUTURE_EXPIRES_SECS),
        ));
        d.hostname
    });
    s.persisted.pending_pairings.retain(|p| {
        if p.pairing_id != pid {
            return true;
        }
        if removed_name.is_none() {
            removed_name = Some(p.hostname.clone());
        }
        if let Some(wake) = &p.wake {
            removed_grants.push(wake.clone());
        }
        removed_invites.push((p.invitation_id, p.expires_at));
        false
    });
    for (id, expires_at) in removed_invites {
        s.persisted.record_used_invitation(id, expires_at, now);
    }
    if !removed_grants.is_empty() {
        remote::retire_grants(&mut s.persisted, removed_grants, &s.phone_id, now);
    }
    if let Some(name) = removed_name {
        s.record_activity(
            ActivityKind::ClientUnpaired,
            format!("Unpaired {}", display_hostname(&name)),
            format!(
                "Pairing ID {}…",
                &pairing_id_hex[..pairing_id_hex.len().min(8)]
            ),
            None,
            None,
            None,
            None,
        );
    }
    let advertise_changed = had_live != has_live_pairing(&s.persisted, now);
    if let Err(err) = s.save() {
        s.persisted = prev_persisted;
        s.requests = prev_requests;
        return Err(err);
    }
    s.abort_relay_pairing_for(pid);
    Ok((cancelled_handles, cancelled_imports, advertise_changed))
}

#[tauri::command]
async fn unpair_desktop<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    pairing_id_hex: String,
) -> Result<(), String> {
    let shared = Arc::clone(state.get()?);
    let pid = parse_pairing_id_hex(&pairing_id_hex)?;
    let (desktop_name, short_hash, uses_remote, active) = {
        let now = unix_now();
        let s = shared.lock().unwrap();
        s.persisted
            .paired_desktops
            .iter()
            .find(|d| d.pairing_id == pid)
            .map(|d| {
                (
                    d.hostname.clone(),
                    desktop_short_hash(&d.agent_id_pk),
                    d.wake.is_some(),
                    true,
                )
            })
            .or_else(|| {
                s.persisted
                    .pending_pairings
                    .iter()
                    .find(|p| p.pairing_id == pid && now < p.expires_at)
                    .map(|p| {
                        (
                            p.hostname.clone(),
                            desktop_short_hash(&p.agent_id_pk),
                            p.wake.is_some(),
                            false,
                        )
                    })
            })
            .ok_or_else(|| "paired client not found".to_string())?
    };

    let transport = if uses_remote { "Relay" } else { "Bluetooth" };
    let status = if active { "" } else { " • Pending" };
    let subtitle = format!(
        "{} ({short_hash})\n{transport}{status}",
        display_hostname(&desktop_name)
    );
    prompt_biometric(&app, "Unpair client", Some(subtitle)).await?;

    let (cancelled_handles, cancelled_imports, advertise_changed) = {
        let mut guard = shared.lock().unwrap();
        remove_pairing_and_save(&mut guard, pid, &pairing_id_hex, unix_now())?
    };
    #[cfg(target_os = "android")]
    approval::cancel_android_imports(&cancelled_imports);
    #[cfg(not(target_os = "android"))]
    let _ = cancelled_imports;
    if advertise_changed {
        let _ = refresh_ble_advertising(app.clone(), Arc::clone(&shared)).await;
    }
    remote::flush_revocations(shared);
    approval::dismiss_stale(&app, cancelled_handles);
    let _ = app.emit("passhkey-pairing-updated", ());
    let _ = app.emit("passhkey-activity-updated", ());
    Ok(())
}

#[tauri::command]
async fn rename_desktop<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    pairing_id_hex: String,
    name: String,
) -> Result<PairedDesktopView, String> {
    let shared = Arc::clone(state.get()?);
    let trimmed = validate_display_label(&name, "Client name")?;
    let pid = parse_pairing_id_hex(&pairing_id_hex)?;
    let (old_name, short_hash) = {
        let now = unix_now();
        let s = shared.lock().unwrap();
        s.persisted
            .paired_desktops
            .iter()
            .find(|d| d.pairing_id == pid)
            .map(|d| (d.hostname.clone(), desktop_short_hash(&d.agent_id_pk)))
            .or_else(|| {
                s.persisted
                    .pending_pairings
                    .iter()
                    .find(|p| p.pairing_id == pid && now < p.expires_at)
                    .map(|p| (p.hostname.clone(), desktop_short_hash(&p.agent_id_pk)))
            })
            .ok_or_else(|| "paired client not found".to_string())?
    };
    prompt_biometric(
        &app,
        "Rename paired client",
        Some(format!(
            "{short_hash}\n{} → {trimmed}",
            display_hostname(&old_name)
        )),
    )
    .await?;
    let now = unix_now();
    let view = {
        let mut s = shared.lock().unwrap();
        let prev_persisted = s.persisted.clone();
        let view = if let Some(d) = s
            .persisted
            .paired_desktops
            .iter_mut()
            .find(|d| d.pairing_id == pid)
        {
            d.hostname = trimmed;
            paired_view(d)
        } else if let Some(p) = s
            .persisted
            .pending_pairings
            .iter_mut()
            .find(|p| p.pairing_id == pid && now < p.expires_at)
        {
            p.hostname = trimmed;
            pending_view(p)
        } else {
            return Err("paired client not found".into());
        };
        if let Err(err) = s.save() {
            s.persisted = prev_persisted;
            return Err(err);
        }
        view
    };
    let _ = app.emit("passhkey-pairing-updated", ());
    Ok(view)
}

#[tauri::command]
fn list_known_hosts(state: State<'_, AppStateSlot>) -> Result<Vec<KnownHostEntry>, String> {
    Ok(state.get()?.lock().unwrap().persisted.known_hosts.clone())
}

#[tauri::command]
async fn forget_known_host<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    host_key_fingerprint: String,
) -> Result<(), String> {
    let shared = Arc::clone(state.get()?);
    let (fp, host_subtitle) = {
        let s = shared.lock().unwrap();
        let entry = s
            .persisted
            .known_hosts
            .iter()
            .find(|h| h.host_key_fingerprint == host_key_fingerprint)
            .ok_or_else(|| "trusted server not found".to_string())?;
        (
            entry.host_key_fingerprint.clone(),
            format!("{}\n{}", entry.host_key_fingerprint, entry.host),
        )
    };
    prompt_biometric(&app, "Forget trusted server", Some(host_subtitle)).await?;

    approval::change_policy(&app, &shared, |_, requests| {
        requests.remove_known_host(&fp);
        Ok(())
    })?;
    Ok(())
}

#[tauri::command]
async fn pin_host_key<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    host_key_fingerprint: String,
    friendly_name: String,
    host_key_algorithm: Option<String>,
) -> Result<(), String> {
    let shared = Arc::clone(state.get()?);
    let name = validate_server_name(&friendly_name)?;
    let fingerprint = validate_host_key_fingerprint(&host_key_fingerprint)?;
    let _ = validate_host_key_algorithm(host_key_algorithm)?;
    let old_name = {
        let s = shared.lock().unwrap();
        let existing = s
            .persisted
            .known_hosts
            .iter()
            .find(|h| h.host_key_fingerprint == fingerprint)
            .ok_or_else(|| "trusted server not found".to_string())?;
        s.requests.validate_known_host_name(&name, &fingerprint)?;
        existing.host.clone()
    };
    prompt_biometric(
        &app,
        "Rename trusted server",
        Some(format!("{fingerprint}\n{old_name} → {name}")),
    )
    .await?;

    approval::change_policy(&app, &shared, |_, requests| {
        requests.rename_known_host(&fingerprint, &name)
    })?;
    Ok(())
}

#[tauri::command]
async fn approve_sign_request<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    request_handle: String,
    server_name: Option<String>,
) -> Result<(), String> {
    let _ = (app, state, request_handle, server_name);
    Err("WebView approval is disabled; use native approval popup".into())
}

#[tauri::command]
async fn deny_sign_request<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    request_handle: String,
) -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        let _ = (app, state, request_handle);
        Err("WebView denial is disabled on Android; use native approval popup".into())
    }
    #[cfg(not(target_os = "android"))]
    {
        let shared = state.get()?;
        // Cancel any open biometric prompt alongside the terminal denial.
        let _ = app
            .state::<PasshkeyNative<R>>()
            .cancel_biometric_prompt(Some(request_handle.clone()));
        let (pending, resp_env) = shared.lock().unwrap().deny_and_respond(&request_handle)?;

        ingress::send_ble(&app, pending.ble_device_addr.clone(), &resp_env)?;
        let _ = app
            .state::<PasshkeyNative<R>>()
            .dismiss_notification(pending.handle);
        let _ = app.emit("passhkey-activity-updated", ());
        Ok(())
    }
}

#[tauri::command]
async fn connection_permissions<R: Runtime>(
    app: AppHandle<R>,
    request: Option<String>,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<PasshkeyNative<R>>()
            .connection_permissions(request)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn open_setup_link<R: Runtime>(app: AppHandle<R>, page: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<PasshkeyNative<R>>()
            .open_setup_link(page)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn toggle_ble_server<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    enabled: bool,
) -> Result<bool, String> {
    let shared = Arc::clone(state.get()?);
    // Gate policy transitions with biometrics; restarting an already-enabled
    // service on resume (after granting permissions) does not change policy.
    let current = shared.lock().unwrap().persisted.settings.ble_server_enabled;
    if enabled != current {
        let title = if enabled {
            "Enable Bluetooth"
        } else {
            "Disable Bluetooth"
        };
        prompt_biometric(&app, title, None).await?;
    }
    tauri::async_runtime::spawn_blocking(move || {
        let _lifecycle = BLE_LIFECYCLE.lock().unwrap();
        let native = app.state::<PasshkeyNative<R>>();
        if !enabled {
            shared.lock().unwrap().ble_stopping = true;
            // Commit disable and cancel BLE prompts before calling Android so a
            // failing `stop_ble_server` cannot leave BLE active in policy.
            let saved = approval::change_policy(&app, &shared, |settings, _| {
                settings.ble_server_enabled = false;
                Ok(())
            });
            let result = saved
                .and_then(|_| native.stop_ble_server().map_err(|e| e.to_string()))
                .map(|()| false);
            shared.lock().unwrap().ble_stopping = false;
            return result;
        }
        let (previous, cfg) = {
            let s = shared.lock().unwrap();
            (
                s.persisted.settings.ble_server_enabled,
                ble_server_config(should_advertise_ble(&s, unix_now())),
            )
        };
        native.start_ble_server(cfg).map_err(|e| e.to_string())?;
        if let Err(err) = approval::change_policy(&app, &shared, |settings, _| {
            settings.ble_server_enabled = true;
            Ok(())
        }) {
            if !previous {
                native
                    .stop_ble_server()
                    .map_err(|e| format!("{err}; restoring Bluetooth failed: {e}"))?;
            }
            return Err(err);
        }
        Ok(true)
    })
    .await
    .map_err(|e| format!("BLE toggle task failed: {e}"))?
}

#[tauri::command]
async fn configure_relay<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppStateSlot>,
    enabled: bool,
    wake_url: String,
) -> Result<MobileSettings, String> {
    let shared = Arc::clone(state.get()?);
    if enabled {
        let normalized = validate_relay_url(&wake_url)?;
        let host = relay_host_for_prompt(&normalized);
        prompt_biometric(&app, "Enable remote relay", Some(host)).await?;
        return remote::configure(app, shared, true, normalized)
            .await
            .map_err(|e| e.to_string());
    }
    remote::configure(app, shared, false, wake_url)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn show_toast<R: Runtime>(
    app: AppHandle<R>,
    message: String,
    long_duration: Option<bool>,
) -> Result<(), String> {
    app.state::<PasshkeyNative<R>>()
        .show_toast(message, long_duration.unwrap_or(false))
        .map_err(|e| e.to_string())
}

fn send_ble_pairing_flight<R: Runtime>(
    app: &AppHandle<R>,
    addr: Option<String>,
    flight: &PairFlight,
    expires_at: u64,
) -> Result<(), String> {
    if unix_now() >= expires_at {
        return Err("pairing invitation expired".into());
    }
    ingress::send_ble_blob(app, addr, &flight.to_ble_bytes())
}

fn complete_ble_pair_hello<R: Runtime>(
    app: &AppHandle<R>,
    shared: &SharedState,
    hello: AgentPairHello,
    ble_device_addr: Option<String>,
) -> Result<(), String> {
    let (flight, expires_at) = {
        let mut s = shared.lock().unwrap();
        let now = unix_now();
        s.check_ble_enabled()?;
        s.prune_ble_pairings(now);
        let s = &mut *s;
        let Some(attempt) = s
            .pending_qr
            .as_mut()
            .filter(|p| p.qr.channel_id == hello.channel_id)
            .or_else(|| s.retained_ble_pairings.get_mut(&hello.channel_id))
        else {
            if now < hello.expires_at
                && hello.expires_at <= now.saturating_add(MAX_PAIRING_FUTURE_EXPIRES_SECS)
            {
                s.pending_ble_hello = Some((hello, ble_device_addr));
            }
            return Ok(());
        };
        if let Some(session) = &attempt.session {
            session
                .check_live(&s.persisted, now)
                .map_err(|e| e.to_string())?;
            let flight = session
                .repeat_hello(&hello.to_ble_bytes(), now)
                .map_err(|e| e.to_string())?;
            (flight, session.expires_at())
        } else {
            let (session, flight) =
                pairing_ack::LivePairing::start(&s.persisted, hello, &attempt.qr, now)
                    .map_err(|e| e.to_string())?;
            let expires_at = session.expires_at();
            attempt.session = Some(session);
            (flight, expires_at)
        }
    };
    send_ble_pairing_flight(app, ble_device_addr, &flight, expires_at)
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn continue_ble_pairing<R: Runtime>(
    app: &AppHandle<R>,
    shared: &SharedState,
    finished: PairFlight,
    addr: Option<String>,
) -> Result<(), String> {
    let challenge = {
        let mut s = shared.lock().unwrap();
        let now = unix_now();
        s.check_ble_enabled()?;
        s.prune_ble_pairings(now);
        let (mut attempt, foreground) = s
            .take_ble_pairing(finished.channel_id)
            .ok_or("no live Bluetooth pairing")?;
        let result = (|| -> anyhow::Result<_> {
            let session = attempt
                .session
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("no Bluetooth pairing Hello"))?;
            session.prepare_ack(&s, &finished, &attempt.qr, now)
        })();
        s.return_ble_pairing(attempt, foreground);
        result.map_err(|e| e.to_string())?
    };
    // Run Keystore attestation outside `SharedState` (BLE frames arrive on
    // Kotlin's dedicated blocking `rxExecutor`, not a Tokio worker thread).
    let attestation_chain = match challenge {
        Some(ch) => pairing_ack::attest_pairing(&ch).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    let (ack, expires_at, cancelled) = {
        let mut s = shared.lock().unwrap();
        let now = unix_now();
        s.check_ble_enabled()?;
        s.prune_ble_pairings(now);
        let (mut attempt, foreground) = s
            .take_ble_pairing(finished.channel_id)
            .ok_or("no live Bluetooth pairing")?;
        let result = (|| -> anyhow::Result<_> {
            let session = attempt
                .session
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("no Bluetooth pairing Hello"))?;
            let (ack, _, cancelled) = session.acknowledge(
                &mut s,
                &finished,
                &attempt.qr,
                &attempt.phone_name,
                attestation_chain,
                now,
            )?;
            Ok((ack, session.expires_at(), cancelled))
        })();
        s.return_ble_pairing(attempt, foreground);
        result.map_err(|e| e.to_string())?
    };
    #[cfg(target_os = "android")]
    approval::cancel_android_imports(&cancelled.imports);
    approval::dismiss_stale(app, cancelled.signs);
    remote::flush_revocations(shared.clone());
    send_ble_pairing_flight(app, addr, &ack, expires_at)?;
    {
        let mut s = shared.lock().unwrap();
        if let Some(attempt) = s
            .pending_qr
            .as_mut()
            .filter(|p| p.qr.channel_id == finished.channel_id)
        {
            attempt
                .ack_sent_at
                .get_or_insert_with(tokio::time::Instant::now);
            attempt.changed.notify_one();
        }
    }
    let _ = app.emit("passhkey-pairing-updated", ());
    Ok(())
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn complete_ble_pairing<R: Runtime>(
    app: &AppHandle<R>,
    shared: &SharedState,
    env: &PasshkeyEnvelope,
) -> Result<(), String> {
    let channel = env
        .header
        .encapsulation
        .as_slice()
        .try_into()
        .map_err(|_| "invalid PairComplete channel")?;
    let (dismissed, cancelled_imports) = {
        let mut s = shared.lock().unwrap();
        let now = unix_now();
        s.check_ble_enabled()?;
        s.prune_ble_pairings(now);
        let (mut attempt, foreground) = s
            .take_ble_pairing(channel)
            .ok_or("no live Bluetooth pairing")?;
        let result = attempt
            .session
            .as_mut()
            .ok_or_else(|| "no Bluetooth pairing Hello".to_string())
            .and_then(|session| {
                session
                    .complete(&mut s, env, now)
                    .map_err(|e| e.to_string())
            });
        if result.is_ok() {
            attempt.changed.notify_one();
        }
        s.return_ble_pairing(attempt, foreground);
        result?
    };
    #[cfg(target_os = "android")]
    approval::cancel_android_imports(&cancelled_imports);
    #[cfg(not(target_os = "android"))]
    let _ = cancelled_imports;
    approval::dismiss_stale(app, dismissed);
    let _ = app.emit("passhkey-pairing-updated", ());
    let _ = app.emit("passhkey-activity-updated", ());
    remote::flush_revocations(shared.clone());
    Ok(())
}

/// Write a diagnostic line to Android logcat (tag `PasshkeyMobile`) and stderr.
fn log_mobile_level(#[allow(unused_variables)] prio: std::ffi::c_int, msg: &str) {
    eprintln!("[passhkey-mobile] {msg}");
    #[cfg(target_os = "android")]
    {
        use std::ffi::CString;
        unsafe extern "C" {
            fn __android_log_write(
                prio: std::ffi::c_int,
                tag: *const std::ffi::c_char,
                text: *const std::ffi::c_char,
            ) -> std::ffi::c_int;
        }
        if let (Ok(tag), Ok(text)) = (CString::new("PasshkeyMobile"), CString::new(msg)) {
            unsafe {
                __android_log_write(prio, tag.as_ptr(), text.as_ptr());
            }
        }
    }
}

fn log_mobile(msg: &str) {
    log_mobile_level(4 /* ANDROID_LOG_INFO */, msg);
}

pub(crate) fn log_mobile_warn(msg: &str) {
    log_mobile_level(5 /* ANDROID_LOG_WARN */, msg);
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn process_ble_frame<R: Runtime>(
    app: &AppHandle<R>,
    shared: &SharedState,
    frame_b64: &str,
    device_addr: Option<String>,
) -> Result<Option<PendingApprovalView>, String> {
    let raw = STANDARD.decode(frame_b64).map_err(|e| e.to_string())?;
    let addr_key = device_addr.clone().unwrap_or_else(|| "default".to_string());
    let full_payload = {
        let now_inst = std::time::Instant::now();
        let mut s = shared.lock().unwrap();
        s.check_ble_enabled()?;
        // Expire stale partial transfers before enforcing the peer cap so abandoned transfers
        // cannot permanently occupy the peer slots.
        if !s.ble_reassemblers.contains_key(&addr_key)
            && s.ble_reassemblers.len() >= MAX_BLE_REASSEMBLER_DEVICES
        {
            for reasm in s.ble_reassemblers.values_mut() {
                reasm.evict_stale(now_inst);
            }
            s.ble_reassemblers.retain(|_, r| r.in_flight_count() > 0);
            if s.ble_reassemblers.len() >= MAX_BLE_REASSEMBLER_DEVICES {
                return Err("too many concurrent BLE reassembly peers".into());
            }
        }
        let reasm = s.ble_reassemblers.entry(addr_key).or_default();
        match reasm
            .push_frame_at(&raw, now_inst)
            .map_err(|e| e.to_string())?
        {
            Some((_, payload)) => payload,
            None => return Ok(None),
        }
    };

    let (kind, body) = untag_ble_message(&full_payload).map_err(|e| e.to_string())?;
    log_mobile(&format!(
        "reassembled BLE message kind={kind:?} bytes={}",
        body.len(),
    ));
    match kind {
        BleWireKind::PairingHello => {
            let hello = AgentPairHello::from_ble_bytes(body).map_err(|e| e.to_string())?;
            complete_ble_pair_hello(app, shared, hello, device_addr)?;
            Ok(None)
        }
        BleWireKind::PairingContinue => {
            let finished = PairFlight::from_ble_bytes(body).map_err(|e| e.to_string())?;
            continue_ble_pairing(app, shared, finished, device_addr)?;
            Ok(None)
        }
        BleWireKind::EncryptedBlob => {
            let env = PasshkeyEnvelope::from_bytes(body).map_err(|e| e.to_string())?;
            if env.header.is(EnvelopeKind::PairComplete) {
                complete_ble_pairing(app, shared, &env)?;
                return Ok(None);
            }
            ingress::ble(app, shared, &env, device_addr)
        }
    }
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn assemble_ssh_signature(
    key: &PublicKeySummary,
    raw_ssh_data: &[u8],
    sign_flags: u32,
    hw_der_b64: Option<&str>,
    ssh_sig_blob_b64: Option<&str>,
) -> Result<Vec<u8>, String> {
    validate_sign_flags(key.algorithm, sign_flags).map_err(|e| e.to_string())?;
    // Native sealed-file signing returns a complete SSH signature for every algorithm.
    if let Some(blob) = ssh_sig_blob_b64 {
        let signature = STANDARD.decode(blob).map_err(|e| e.to_string())?;
        if matches!(
            key.algorithm,
            SshKeyAlgorithm::MlDsa44Ed25519 | SshKeyAlgorithm::MlDsa87P384
        ) {
            // Verify both composite components on-device for both imported
            // (`split_`) and locally generated (`k_`) hybrid keys.
            SshPublicKey::from_ssh_blob(&key.ssh_public_key_blob)
                .and_then(|pk| pk.verify_ssh_signature(raw_ssh_data, &signature))
                .map_err(|e| format!("hybrid signature does not match approved key: {e}"))?;
        }
        return Ok(signature);
    }
    match key.algorithm {
        SshKeyAlgorithm::MlDsa44Ed25519 | SshKeyAlgorithm::MlDsa87P384 => {
            Err("missing native SSH signature blob".into())
        }
        SshKeyAlgorithm::Ed25519 => {
            let raw_sig = STANDARD
                .decode(hw_der_b64.ok_or("missing hardware Ed25519 signature")?)
                .map_err(|e| e.to_string())?;
            assemble_ed25519_ssh_signature(&raw_sig).map_err(|e| e.to_string())
        }
        SshKeyAlgorithm::EcdsaP384 => {
            let der = STANDARD
                .decode(hw_der_b64.ok_or("missing hardware P-384 signature")?)
                .map_err(|e| e.to_string())?;
            assemble_ecdsa_p384_ssh_signature_from_der(&der).map_err(|e| e.to_string())
        }
        SshKeyAlgorithm::Rsa3072 | SshKeyAlgorithm::Rsa4096 => {
            let raw_sig = STANDARD
                .decode(hw_der_b64.ok_or("missing hardware RSA signature")?)
                .map_err(|e| e.to_string())?;
            assemble_rsa_ssh_signature(sign_flags, &raw_sig).map_err(|e| e.to_string())
        }
    }
}

#[tauri::command]
async fn scan_pairing_qr(
    app: AppHandle,
    state: State<'_, AppStateSlot>,
) -> Result<Option<PairingPreview>, String> {
    let shared = Arc::clone(state.get()?);
    let res = tauri::async_runtime::spawn_blocking(move || {
        let native = app.state::<PasshkeyNative<tauri::Wry>>();
        native.scan_qr_code()
    })
    .await
    .map_err(|e| format!("QR scanner task failed: {e}"))?
    .map_err(|e| e.to_string())?;
    if res.cancelled {
        return Ok(None);
    }
    let Some(content) = res.content else {
        return Ok(None);
    };
    let uri = Zeroizing::new(content);
    shared
        .lock()
        .unwrap()
        .stage_pairing_qr(&uri, unix_now())
        .map(Some)
}

#[tauri::command]
fn get_pending_approval(
    state: State<'_, AppStateSlot>,
) -> Result<Option<PendingApprovalView>, String> {
    #[cfg(target_os = "android")]
    {
        let _ = state;
        Ok(None)
    }
    #[cfg(not(target_os = "android"))]
    {
        Ok(state
            .get()?
            .lock()
            .unwrap()
            .requests
            .latest_pending_view(unix_now()))
    }
}

#[tauri::command]
fn take_pending_pairing_preview(
    app: AppHandle,
    state: State<'_, AppStateSlot>,
) -> Result<Option<PairingPreview>, String> {
    let shared = state.get()?;
    let Some(content) = app
        .state::<PasshkeyNative<tauri::Wry>>()
        .take_pending_pairing_uri()
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let uri = Zeroizing::new(content);
    shared
        .lock()
        .unwrap()
        .stage_pairing_qr(&uri, unix_now())
        .map(Some)
}

#[cfg(target_os = "android")]
fn jni_optional_string(env: &mut JNIEnv<'_>, value: &JString<'_>) -> Option<String> {
    if value.is_null() {
        return None;
    }
    match env.get_string(value) {
        Ok(s) => Some(String::from(s)),
        Err(_) => {
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
            None
        }
    }
}

#[cfg(target_os = "android")]
fn software_key_pair_from_seed(alg: &str, seed_bytes: &[u8]) -> Result<SoftwareKeyPair, String> {
    match alg {
        "ml_dsa44_ed25519" => {
            if seed_bytes.len() != 64 {
                return Err("invalid mldsa44-ed25519 seed length".into());
            }
            // Populate fields directly inside the ZeroizeOnDrop enum to avoid an unzeroized stack copy.
            let mut kp = SoftwareKeyPair::MlDsa44Ed25519 {
                mldsa44_seed: [0u8; 32],
                ed25519_seed: [0u8; 32],
            };
            if let SoftwareKeyPair::MlDsa44Ed25519 {
                mldsa44_seed,
                ed25519_seed,
            } = &mut kp
            {
                mldsa44_seed.copy_from_slice(&seed_bytes[..32]);
                ed25519_seed.copy_from_slice(&seed_bytes[32..]);
            }
            Ok(kp)
        }
        "ed25519" => {
            if seed_bytes.len() != 32 {
                return Err("invalid ed25519 seed length".into());
            }
            let mut kp = SoftwareKeyPair::Ed25519 {
                ed25519_seed: [0u8; 32],
            };
            if let SoftwareKeyPair::Ed25519 { ed25519_seed } = &mut kp {
                ed25519_seed.copy_from_slice(seed_bytes);
            }
            Ok(kp)
        }
        other => Err(format!("unsupported software seed key type: {other}")),
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_passhkey_plugin_KeystoreManager_nativeRegisterKeystoreClass<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    keystore_cls: JClass<'local>,
) -> jboolean {
    match storage::register_android_keystore_class(&env, keystore_cls) {
        Ok(()) => JNI_TRUE,
        Err(e) => {
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
            log_mobile(&format!("nativeRegisterKeystoreClass failed: {e}"));
            JNI_FALSE
        }
    }
}

#[cfg(target_os = "android")]
/// Derive the SSH public key inside `KeystoreManager.generateKey` so software seeds never cross
/// the Tauri JSON bridge.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_passhkey_plugin_KeystoreManager_nativeDerivePublicKeyFromSeed<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    key_type: JString<'local>,
    seed: JByteArray<'local>,
    hw_pub_key: JByteArray<'local>,
) -> JByteArray<'local> {
    use zeroize::Zeroizing;

    let res = (|| -> Result<Vec<u8>, String> {
        let alg_str: String = env
            .get_string(&key_type)
            .map_err(|e| format!("jni key_type: {e}"))?
            .into();
        let seed_bytes = Zeroizing::new(
            env.convert_byte_array(&seed)
                .map_err(|e| format!("jni seed: {e}"))?,
        );

        match alg_str.as_str() {
            "ml_dsa44_ed25519" if !hw_pub_key.is_null() => {
                let ed_pub_vec = env
                    .convert_byte_array(&hw_pub_key)
                    .map_err(|e| format!("jni hw_pub_key: {e}"))?;
                let ed25519_pk: [u8; 32] = ed_pub_vec
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid hardware Ed25519 public key length".to_string())?;
                let ml_seed: &[u8; 32] = seed_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-44 seed length".to_string())?;
                let pk = SshPublicKey::MlDsa44Ed25519 {
                    mldsa44_pk: mldsa44_public_key_from_seed(ml_seed),
                    ed25519_pk,
                };
                Ok(pk.to_ssh_blob())
            }
            "ml_dsa44_ed25519" | "ed25519" => {
                let kp = software_key_pair_from_seed(&alg_str, &seed_bytes)?;
                Ok(kp.public_key().map_err(|e| e.to_string())?.to_ssh_blob())
            }
            "ml_dsa87_p384" => {
                if hw_pub_key.is_null() {
                    return Err("missing hardware P-384 public key".into());
                }
                let p384_q = env
                    .convert_byte_array(&hw_pub_key)
                    .map_err(|e| format!("jni hw_pub_key: {e}"))?;
                let ml_seed: &[u8; 32] = seed_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-87 seed length".to_string())?;
                let pk = SshPublicKey::MlDsa87P384 {
                    mldsa87_pk: mldsa87_public_key_from_seed(ml_seed),
                    p384_q,
                };
                Ok(pk.to_ssh_blob())
            }
            other => Err(format!("unsupported seed keygen type: {other}")),
        }
    })();

    match res {
        Ok(blob) => env
            .byte_array_from_slice(&blob)
            .unwrap_or_else(|_| JObject::null().into()),
        Err(e) => {
            log_mobile(&format!("nativeDerivePublicKeyFromSeed failed: {e}"));
            JObject::null().into()
        }
    }
}

#[cfg(target_os = "android")]
/// One-shot SSH signer invoked inside `KeystoreManager.signApproved` so unwrapped software seeds
/// stay in zeroized native buffers and never convert to Java Strings or cross the Tauri bridge.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_passhkey_plugin_KeystoreManager_nativeSignWithSeed<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    key_type: JString<'local>,
    raw_ssh_data: JByteArray<'local>,
    seed: JByteArray<'local>,
    hw_sig_der: JByteArray<'local>,
) -> JByteArray<'local> {
    use zeroize::Zeroizing;

    let res = (|| -> Result<Vec<u8>, String> {
        let alg_str: String = env
            .get_string(&key_type)
            .map_err(|e| format!("jni key_type: {e}"))?
            .into();
        let ssh_data = env
            .convert_byte_array(&raw_ssh_data)
            .map_err(|e| format!("jni raw_ssh_data: {e}"))?;
        let seed_bytes = Zeroizing::new(
            env.convert_byte_array(&seed)
                .map_err(|e| format!("jni seed: {e}"))?,
        );

        match alg_str.as_str() {
            "ml_dsa44_ed25519" if !hw_sig_der.is_null() => {
                let ed_raw_sig = env
                    .convert_byte_array(&hw_sig_der)
                    .map_err(|e| format!("jni hw_sig_der: {e}"))?;
                let ml_seed: &[u8; 32] = seed_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-44 seed length".to_string())?;
                assemble_mldsa44_ed25519_ssh_signature_from_hw_ed25519(
                    ml_seed,
                    &ssh_data,
                    &ed_raw_sig,
                )
                .map_err(|e| e.to_string())
            }
            "ml_dsa44_ed25519" | "ed25519" => {
                let kp = software_key_pair_from_seed(&alg_str, &seed_bytes)?;
                kp.sign_ssh(&ssh_data).map_err(|e| e.to_string())
            }
            "ml_dsa87_p384" => {
                if hw_sig_der.is_null() {
                    return Err("missing hardware P-384 DER signature".into());
                }
                let der = env
                    .convert_byte_array(&hw_sig_der)
                    .map_err(|e| format!("jni hw_sig_der: {e}"))?;
                let ml_seed: &[u8; 32] = seed_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-87 seed length".to_string())?;
                assemble_mldsa87_p384_ssh_signature_from_der(ml_seed, &ssh_data, &der)
                    .map_err(|e| e.to_string())
            }
            other => Err(format!("unsupported native seed signing key type: {other}")),
        }
    })();

    match res {
        Ok(sig) => env
            .byte_array_from_slice(&sig)
            .unwrap_or_else(|_| JObject::null().into()),
        Err(e) => {
            log_mobile(&format!("nativeSignWithSeed failed: {e}"));
            JObject::null().into()
        }
    }
}

#[cfg(target_os = "android")]
fn with_authoritative_mobile_state<T, F>(data_dir: &str, f: F) -> Result<T, String>
where
    F: FnOnce(&mut MobileAppState) -> Result<T, String>,
{
    let shared = get_or_init_live_state(std::path::Path::new(data_dir))?;
    let mut s = shared.lock().unwrap();
    f(&mut s)
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_passhkey_plugin_SignApprovalActivity_nativeBeginSignApproval<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    data_dir: JString<'local>,
    request_handle: JString<'local>,
    server_name: JString<'local>,
) -> JString<'local> {
    let Ok(dir_str) = env.get_string(&data_dir).map(String::from) else {
        return JObject::null().into();
    };
    let Ok(handle_str) = env.get_string(&request_handle).map(String::from) else {
        return JObject::null().into();
    };
    let server_name_opt = jni_optional_string(&mut env, &server_name)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let run = || -> Result<String, String> {
        remote::android::preflight(&dir_str, &handle_str)?;
        let now = unix_now();
        let (auth_snap, stored_key, payload_for_hw) =
            with_authoritative_mobile_state(&dir_str, |st| {
                // Pre-validate user-typed server name before prompting biometrics.
                if let Some(raw_name) = &server_name_opt {
                    if let Some(view) = st.requests.peek_view_by_handle(&handle_str)
                        && let HostVerificationSummary::VerifiedNewHost {
                            host_key_fingerprint,
                            ..
                        } = &view.host_verification
                    {
                        st.requests
                            .validate_known_host_name(raw_name, host_key_fingerprint)?;
                    } else {
                        validate_server_name(raw_name)?;
                    }
                }

                st.begin_sign_approval(&handle_str, now)
            })?;

        Ok(serde_json::json!({
            "alias": stored_key.summary.key_id,
            "keyType": stored_key.summary.algorithm,
            "securityLevel": stored_key.summary.security_level,
            "payloadB64": STANDARD.encode(&payload_for_hw),
            "rawSshDataB64": STANDARD.encode(&auth_snap.raw_ssh_data),
            "signFlags": auth_snap.flags,
            "sealedSeedB64": stored_key.sealed_seed_b64,
            "invalidateOnBiometricEnrollment": stored_key.summary.invalidate_on_biometric_enrollment,
            "promptTitle": auth_snap.view.derived_prompt_title,
            "promptSubtitle": auth_snap.view.derived_prompt_subtitle,
        })
        .to_string())
    };

    let out = match run() {
        Ok(json) => json,
        Err(e) => serde_json::json!({ "error": e }).to_string(),
    };
    env.new_string(out)
        .unwrap_or_else(|_| JObject::null().into())
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_passhkey_plugin_SignApprovalActivity_nativeRevertSignApproval<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    data_dir: JString<'local>,
    request_handle: JString<'local>,
) {
    let Ok(dir_str) = env.get_string(&data_dir).map(String::from) else {
        return;
    };
    let Ok(handle_str) = env.get_string(&request_handle).map(String::from) else {
        return;
    };
    let _ = with_authoritative_mobile_state(&dir_str, |st| {
        st.fail_authorization(&handle_str, "Biometric signing failed or cancelled")
    });
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_passhkey_plugin_SignApprovalActivity_nativeCommitSignApproval<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    data_dir: JString<'local>,
    request_handle: JString<'local>,
    server_name: JString<'local>,
    hw_der_b64: JString<'local>,
    ssh_sig_blob_b64: JString<'local>,
) -> JString<'local> {
    let Ok(dir_str) = env.get_string(&data_dir).map(String::from) else {
        return JObject::null().into();
    };
    let Ok(handle_str) = env.get_string(&request_handle).map(String::from) else {
        return JObject::null().into();
    };
    let server_name_opt = jni_optional_string(&mut env, &server_name);
    let hw_der_opt = jni_optional_string(&mut env, &hw_der_b64);
    let ssh_sig_opt = jni_optional_string(&mut env, &ssh_sig_blob_b64);

    let run = || -> Result<String, String> {
        let link = match remote::android::acquire(&dir_str, &handle_str) {
            Ok(link) => link,
            Err(e) => {
                with_authoritative_mobile_state(&dir_str, |st| {
                    st.fail_authorization(&handle_str, &e)
                })?;
                return Err(e);
            }
        };
        let (committed, resp_env, cancelled) =
            with_authoritative_mobile_state(&dir_str, |st| {
                st.approve_and_respond(
                    &handle_str,
                    hw_der_opt.as_deref(),
                    ssh_sig_opt.as_deref(),
                    server_name_opt.as_deref(),
                )
            })?;
        approval::cancel_android_imports(&cancelled.imports);

        remote::android::dispatch(link, &committed, &resp_env, cancelled.signs)
    };

    let out = match run() {
        Ok(json) => json,
        Err(e) => serde_json::json!({ "error": e }).to_string(),
    };
    env.new_string(out)
        .unwrap_or_else(|_| JObject::null().into())
}

static NATIVE_APP_HANDLE: OnceLock<tauri::AppHandle> = OnceLock::new();
static EXPIRY_WORKER: Once = Once::new();

async fn run_expiry_maintenance(shared: &SharedState, app: Option<&tauri::AppHandle>) {
    let st = Arc::clone(shared);
    let Ok((expired, result, has_revocations)) = tauri::async_runtime::spawn_blocking(move || {
        let now = unix_now();
        let mut s = st.lock().unwrap();
        let expired = s.requests.expire_stale_with_views(now);
        s.prune_ble_pairings(now);
        s.prune_staged_pairings(now);
        s.discard_cancelled_channels();
        let result = s.save_expiry(now, &expired.signs);
        let has_revocations =
            remote::is_enabled(&s.persisted) && !s.persisted.remote.revoked.is_empty();
        (expired, result, has_revocations)
    })
    .await
    else {
        return;
    };
    #[cfg(target_os = "android")]
    approval::cancel_android_imports(&expired.imports);
    let saved = result.is_ok();
    let pruned = result.unwrap_or_else(|e| {
        log_mobile(&format!("periodic expiry save failed: {e}"));
        PrunedPendingPairings::default()
    });
    if pruned.advertise_changed
        && let Some(handle) = app
    {
        let _ = refresh_ble_advertising(handle.clone(), shared.clone()).await;
    }
    if pruned.pruned || (has_revocations && !remote::registration_in_flight()) {
        remote::flush_revocations(shared.clone());
    }
    if pruned.pruned
        && let Some(handle) = app
    {
        let _ = handle.emit("passhkey-pairing-updated", ());
    }
    if !expired.signs.is_empty() {
        if let Some(handle) = app {
            if saved {
                let _ = handle.emit("passhkey-activity-updated", ());
            }
            let native = handle.state::<PasshkeyNative<tauri::Wry>>();
            for item in expired.signs {
                let req_handle = item.view.request_handle;
                let _ = native.cancel_biometric_prompt(Some(req_handle.clone()));
                let _ = native.dismiss_notification(req_handle.clone());
                let _ = handle.emit("passhkey-approval-dismiss", &req_handle);
            }
        } else {
            #[cfg(target_os = "android")]
            for item in expired.signs {
                let req_handle = item.view.request_handle;
                let _ = remote::android::service_command(
                    "cancelBiometricPrompt",
                    &serde_json::json!({ "scopeTag": req_handle }).to_string(),
                );
                remote::android::action(serde_json::json!({
                    "action": "dismiss",
                    "requestHandle": req_handle,
                }));
            }
        }
    }
}

fn start_expiry_worker(shared: &SharedState) {
    EXPIRY_WORKER.call_once(|| {
        let st = Arc::clone(shared);
        tauri::async_runtime::spawn(async move {
            let mut interval = tokio::time::interval_at(
                tokio::time::Instant::now() + Duration::from_secs(1),
                Duration::from_secs(1),
            );
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                run_expiry_maintenance(&st, NATIVE_APP_HANDLE.get()).await;
            }
        });
    });
}

#[cfg(target_os = "android")]
fn should_prevent_exit() -> bool {
    if remote::android::ble_running()
        || remote::revocations_in_flight()
        || remote::android::has_active_work()
    {
        return true;
    }
    let Some(shared) = LIVE_STATE.get() else {
        return false;
    };
    let now = unix_now();
    let s = shared.lock().unwrap();
    s.requests.has_pending_work()
        || !s.relay_pairing_channels.is_empty()
        || s.persisted.remote.has_active_enrollment(now)
        || (remote::is_enabled(&s.persisted)
            && (!s.persisted.remote.revoked.is_empty()
                || !s.relay_peers.is_empty()
                || s.persisted.remote.has_sessions()))
}

#[cfg(target_os = "android")]
/// Rust-only JNI ingress for BLE GATT frames (not exposed on the WebView event bus).
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_passhkey_plugin_PasshkeyPlugin_nativeOnBleFrame<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    frame_b64: JString<'local>,
    device_addr: JString<'local>,
) {
    let Some(app) = NATIVE_APP_HANDLE.get().cloned() else {
        return;
    };
    let Some(shared) = LIVE_STATE.get().cloned() else {
        return;
    };
    let Ok(frame_str) = env.get_string(&frame_b64).map(String::from) else {
        return;
    };
    let addr_opt = jni_optional_string(&mut env, &device_addr);
    if let Err(e) = process_ble_frame(&app, &shared, &frame_str, addr_opt) {
        log_mobile(&format!("nativeOnBleFrame error: {e}"));
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_passhkey_plugin_PasshkeyPlugin_nativeOnBleDisconnected<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    device_addr: JString<'local>,
) {
    let Some(shared) = LIVE_STATE.get() else {
        return;
    };
    if let Ok(addr) = env.get_string(&device_addr).map(String::from) {
        shared.lock().unwrap().ble_reassemblers.remove(&addr);
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_passhkey_plugin_PasshkeyPlugin_nativeOnStateChanged<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    if let Some(app) = NATIVE_APP_HANDLE.get() {
        let _ = app.emit("passhkey-pairing-updated", ());
        let _ = app.emit("passhkey-activity-updated", ());
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(
            tauri::plugin::Builder::<tauri::Wry, ()>::new("navigation-guard")
                .on_navigation(|_, url| is_allowed_navigation(url))
                .build(),
        )
        .plugin(tauri_plugin_passhkey::init())
        .setup(|app| {
            let _ = NATIVE_APP_HANDLE.set(app.handle().clone());
            #[cfg(target_os = "android")]
            app.manage(tauri_plugin_passhkey::AndroidServiceBridge(
                remote::android::service_command,
            ));

            let Some(shared) = app.state::<AppStateSlot>().state.clone() else {
                // Storage failed to load; leave persisted data untouched and let
                // the frontend display the `get_startup_error` screen.
                return Ok(());
            };

            #[cfg(target_os = "android")]
            {
                let native = app.state::<PasshkeyNative<tauri::Wry>>();
                let _ = native.flush_pending_notification_actions();
                remote::android::start(&shared);
            }

            // Stage native `passhkey://pair?...` deep links in Rust and emit
            // only opaque previews (or sanitized errors) to the frontend UI.
            {
                let handle = app.handle().clone();
                let st = Arc::clone(&shared);
                app.state::<PasshkeyNative<tauri::Wry>>()
                    .set_pairing_uri_handler(move |uri| {
                        let staged = st.lock().unwrap().stage_pairing_qr(&uri, unix_now());
                        match staged {
                            Ok(preview) => {
                                let _ = handle.emit("passhkey-pairing-preview", &preview);
                            }
                            Err(err) => {
                                let _ = handle.emit("passhkey-pairing-error", &err);
                            }
                        }
                    });
            }

            // Warm up Android Keystore hardware capability probe in background so Generate Key opens instantly.
            {
                let handle = app.handle().clone();
                tauri::async_runtime::spawn_blocking(move || {
                    let _ = handle
                        .state::<PasshkeyNative<tauri::Wry>>()
                        .probe_keystore_capabilities();
                });
            }

            refresh_ble_advertising(app.handle().clone(), Arc::clone(&shared));

            remote::refresh(app.handle().clone(), Arc::clone(&shared));
            start_expiry_worker(&shared);

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_startup_error,
            list_keys,
            probe_key_statuses,
            get_keystore_capabilities,
            list_activity,
            clear_activity,
            get_settings,
            get_phone_fingerprint,
            set_invalidate_on_biometric_enrollment,
            set_allow_unverified_public_key,
            set_allow_software_keys,
            set_relay_url,
            generate_ssh_key,
            rename_ssh_key,
            delete_ssh_key,
            delete_ssh_certificate,
            parse_pairing_qr,
            scan_pairing_qr,
            take_pending_pairing_preview,
            discard_pairing_preview,
            complete_pairing,
            list_paired_desktops,
            unpair_desktop,
            rename_desktop,
            list_known_hosts,
            forget_known_host,
            pin_host_key,
            approve_sign_request,
            deny_sign_request,
            get_pending_approval,
            connection_permissions,
            open_setup_link,
            toggle_ble_server,
            configure_relay,
            show_toast,
        ])
        .build(tauri::generate_context!())
        .expect("error building Passhkey mobile application");

    // `build()` initializes plugins (including Keystore/WakeBridge JNI registration)
    // before returning, while `app.run()` creates `tauri.conf.json` windows and then
    // invokes `.setup()`. Manage `AppStateSlot` here without panicking on load error.
    #[cfg(target_os = "android")]
    let data_dir = remote::android::state_dir()
        .or_else(|_| {
            app.state::<PasshkeyNative<tauri::Wry>>()
                .state_dir()
                .map_err(|e| e.to_string())
        })
        .map(PathBuf::from);
    #[cfg(not(target_os = "android"))]
    let data_dir = app.path().app_data_dir().map_err(|e| e.to_string());

    let slot = match data_dir.and_then(|dir| get_or_init_live_state(&dir)) {
        Ok(shared) => AppStateSlot {
            state: Some(shared),
            startup_error: None,
        },
        Err(err) => {
            log_mobile_warn(&format!("Mobile state startup failed: {err}"));
            AppStateSlot {
                state: None,
                startup_error: Some(sanitize_startup_error(&err)),
            }
        }
    };
    app.manage(slot);

    #[cfg(target_os = "android")]
    app.run(|app, event| match event {
        // Tauri otherwise exits the process when the last Activity is destroyed.
        tauri::RunEvent::ExitRequested {
            code: None, api, ..
        } if should_prevent_exit() => {
            api.prevent_exit();
        }
        tauri::RunEvent::ActivityRequested { activity_id, .. } => {
            let config = &app.config().app.windows[0];
            if let Err(e) = tauri::WebviewWindowBuilder::from_config(app, config).and_then(|b| {
                b.activity_id(activity_id)
                    .on_navigation(is_allowed_navigation)
                    .build()
            }) {
                log_mobile(&format!("Could not restore Android window: {e}"));
            }
        }
        _ => {}
    });
    #[cfg(not(target_os = "android"))]
    app.run(|_, _| {});
}

#[cfg(test)]
mod persistence_tests {
    use super::*;

    #[test]
    fn generation_preflight_accounts_for_hardware_sealed_fallbacks() {
        use HardwareSecurityLevel::{Software, StrongBox, Tee};
        use SshKeyAlgorithm::*;

        let mut caps = KeystoreCapabilities {
            aes_gcm_security_level: StrongBox,
            ed25519_security_level: Software,
            ec_p384_security_level: Software,
            rsa3072_security_level: Tee,
            rsa4096_security_level: Software,
        };
        assert!(hardware_generation_available(Ed25519, &caps));
        assert!(hardware_generation_available(MlDsa44Ed25519, &caps));
        assert!(!hardware_generation_available(MlDsa87P384, &caps));
        assert!(hardware_generation_available(Rsa3072, &caps));
        assert!(!hardware_generation_available(Rsa4096, &caps));
        caps.ec_p384_security_level = Tee;
        assert!(hardware_generation_available(MlDsa87P384, &caps));
        caps.aes_gcm_security_level = Software;
        assert!(!hardware_generation_available(Ed25519, &caps));
        caps.ed25519_security_level = Tee;
        assert!(hardware_generation_available(Ed25519, &caps));
        assert!(hardware_generation_available(EcdsaP384, &caps));
        assert!(!hardware_generation_available(MlDsa44Ed25519, &caps));
        assert!(!hardware_generation_available(MlDsa87P384, &caps));
    }

    #[test]
    fn hybrid_signature_must_match_both_approved_components_and_request() {
        use passhkey_crypto::keys::SoftwareKeyPair;
        for algorithm in [
            SshKeyAlgorithm::MlDsa44Ed25519,
            SshKeyAlgorithm::MlDsa87P384,
        ] {
            let signer = SoftwareKeyPair::generate(algorithm).unwrap();
            let pk = signer.public_key().unwrap();
            let (protection_tier, auth_policy) =
                passhkey_protocol::key_import::expected_import_protection(true);
            let sig = signer.sign_ssh(b"approved").unwrap();
            let encoded = STANDARD.encode(&sig);
            let mut wrong_seed = signer.clone();
            match &mut wrong_seed {
                SoftwareKeyPair::MlDsa44Ed25519 { mldsa44_seed, .. } => mldsa44_seed[0] ^= 1,
                SoftwareKeyPair::MlDsa87P384 { mldsa87_seed, .. } => mldsa87_seed[0] ^= 1,
                _ => unreachable!(),
            }
            let wrong = STANDARD.encode(wrong_seed.sign_ssh(b"approved").unwrap());
            for key_id in ["split_test", "k_generated"] {
                let key = PublicKeySummary {
                    key_id: key_id.into(),
                    label: "test".into(),
                    algorithm,
                    ssh_public_key_blob: pk.to_ssh_blob(),
                    fingerprint_sha256: pk.fingerprint_sha256(),
                    certificates: vec![],
                    protection_tier,
                    auth_policy,
                    security_level: HardwareSecurityLevel::Tee,
                    invalidate_on_biometric_enrollment: false,
                };
                assert_eq!(
                    assemble_ssh_signature(&key, b"approved", 0, None, Some(&encoded)).unwrap(),
                    sig
                );
                assert!(assemble_ssh_signature(&key, b"other", 0, None, Some(&encoded)).is_err());
                assert!(assemble_ssh_signature(&key, b"approved", 0, None, Some(&wrong)).is_err());
                // Non-zero RSA sign flags must be rejected for non-RSA keys.
                assert!(
                    assemble_ssh_signature(&key, b"approved", 0x02, None, Some(&encoded)).is_err()
                );
            }
        }
    }

    #[test]
    fn certificate_details_and_removal_are_per_certificate_and_persisted() {
        use passhkey_crypto::{keys::*, openssh::UserCertificate};
        use ssh_key::{PrivateKey, certificate::Builder, private::Ed25519Keypair};

        let subject = PrivateKey::new(Ed25519Keypair::from_seed(&[1; 32]).into(), "").unwrap();
        let ca = PrivateKey::new(Ed25519Keypair::from_seed(&[2; 32]).into(), "").unwrap();
        // Same name, serial, subject and CA; only the signed nonce differs.
        let issue = |nonce| {
            let mut b = Builder::new(
                vec![nonce; 32],
                subject.public_key().key_data().clone(),
                1,
                u64::MAX,
            )
            .unwrap();
            b.key_id("work")
                .unwrap()
                .serial(u64::MAX)
                .unwrap()
                .valid_principal("alice")
                .unwrap();
            UserCertificate::parse(&b.sign(&ca).unwrap().to_openssh().unwrap()).unwrap()
        };
        let a = issue(1);
        let b = issue(2);
        let fp = a.details().fingerprint.clone();
        let blob = a.subject().to_vec();
        let pk = SshPublicKey::from_ssh_blob(&blob).unwrap();
        let dir = std::env::temp_dir().join(format!("passhkey_cert_remove_{}", std::process::id()));
        let path = default_mobile_state_path(&dir);
        let mut st = MobileAppState::load_or_create(path.clone()).unwrap();
        st.persisted.keys = vec![StoredMobileKey {
            summary: PublicKeySummary {
                key_id: "k1".into(),
                label: "primary".into(),
                algorithm: SshKeyAlgorithm::Ed25519,
                fingerprint_sha256: pk.fingerprint_sha256(),
                ssh_public_key_blob: blob.clone(),
                certificates: vec![a, b.clone()],
                protection_tier: ProtectionTier::HardwareSealedSoftwareKey,
                security_level: HardwareSecurityLevel::Tee,
                auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
                invalidate_on_biometric_enrollment: false,
            },
            sealed_seed_b64: Some("unchanged".into()),
            authorized_key_line: pk.to_authorized_key(None).unwrap(),
        }];
        let view = serde_json::to_value(StoredMobileKeyView::from(&st.persisted.keys[0])).unwrap();
        let first = &view["certificateDetails"][0];
        assert_eq!(first["fingerprint"], fp);
        assert_eq!(first["issuer"], b.issuer());
        assert_eq!(first["principals"][0], "alice");
        assert_eq!(first["keyId"], "work");
        assert_eq!(first["serial"], u64::MAX.to_string());
        assert_eq!(first["validBefore"], u64::MAX.to_string());
        assert!(st.remove_certificate("wrong-key", &fp).is_err());
        assert_eq!(st.persisted.key_revision, 1);
        // Failed save must roll back certificate removal, key_revision, and activity log.
        st.state_path = path.join("not-a-directory");
        assert!(st.remove_certificate("k1", &fp).is_err());
        assert_eq!(st.persisted.keys[0].summary.certificates.len(), 2);
        assert_eq!(st.persisted.key_revision, 1);
        assert!(st.persisted.activity.is_empty());
        st.state_path = path.clone();

        st.remove_certificate("k1", &fp).unwrap();
        assert_eq!(st.persisted.key_revision, 2);
        assert_eq!(
            st.persisted.activity.first().map(|a| &a.kind),
            Some(&ActivityKind::CertificateDeleted)
        );
        assert!(st.remove_certificate("k1", &fp).is_err());
        let mut reloaded = MobileAppState::load_or_create(path).unwrap();
        assert_eq!(
            reloaded.key_summaries()[0].certificates,
            std::slice::from_ref(&b)
        );
        reloaded
            .remove_certificate("k1", &b.details().fingerprint)
            .unwrap();
        assert_eq!(reloaded.persisted.key_revision, 3);
        let key = &reloaded.persisted.keys[0];
        assert!(key.summary.certificates.is_empty());
        assert_eq!(key.summary.ssh_public_key_blob, blob);
        assert_eq!(key.sealed_seed_b64.as_deref(), Some("unchanged"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_policy_write_changes_neither_live_trust_nor_the_next_save() {
        let dir = std::env::temp_dir().join(format!("passhkey_policy_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = default_mobile_state_path(&dir);
        let mut s = MobileAppState::load_or_create(file.clone()).unwrap();
        let pin = |next: &mut PersistedMobileState, requests: &mut PhoneRequestManager| {
            next.settings.allow_unverified_public_key = true;
            next.settings.allow_software_keys = true;
            next.settings.invalidate_on_biometric_enrollment = true;
            requests.upsert_known_host(KnownHostEntry {
                host: "server".into(),
                host_key_fingerprint: "SHA256:pin".into(),
                host_key_algorithm: "ssh-ed25519".into(),
                first_seen_at: 100,
            })
        };
        s.state_path = file.join("not-a-directory");
        assert!(s.commit_policy(pin).is_err());
        assert!(!s.persisted.settings.allow_unverified_public_key);
        assert!(!s.persisted.settings.allow_software_keys);
        assert!(!s.persisted.settings.invalidate_on_biometric_enrollment);
        assert!(s.requests.known_hosts().is_empty());
        assert!(s.persisted.known_hosts.is_empty());
        s.state_path = file.clone();
        s.save().unwrap();
        let mut s = MobileAppState::load_or_create(file.clone()).unwrap();
        assert!(s.requests.known_hosts().is_empty());
        assert!(!s.persisted.settings.allow_unverified_public_key);

        s.commit_policy(pin).unwrap();
        let mut s = MobileAppState::load_or_create(file.clone()).unwrap();
        assert!(s.persisted.settings.allow_software_keys);
        assert_eq!(s.requests.known_hosts()[0].host, "server");
        s.state_path = file.join("not-a-directory");
        assert!(
            s.commit_policy(|_, requests| {
                requests.remove_known_host("SHA256:pin");
                Ok(())
            })
            .is_err()
        );
        assert_eq!(s.requests.known_hosts(), s.persisted.known_hosts);
        assert_eq!(s.requests.known_hosts().len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mobile_state_survives_process_restart_without_repairing() {
        let dir = std::env::temp_dir().join(format!("passhkey_mob_persist_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = default_mobile_state_path(&dir);

        let orig_psk = PairingPsk::from_bytes([1; 48]);
        let orig_id_pk = {
            let mut st = MobileAppState::load_or_create(path.clone()).unwrap();
            let id_pk = st.phone_id.public_key().unwrap();
            let agent_pk = DeviceIdentityKeyPair::generate()
                .unwrap()
                .public_key()
                .unwrap();
            st.persisted.paired_desktops.push(PersistedPairedDesktop {
                pairing_id: [0xaa; 16],
                pair_transcript_hash: vec![0xbb; 64],
                hostname: "atlas".into(),
                agent_id_pk: agent_pk,
                wake: None,
                last_used_at: None,
                psk: orig_psk.clone(),
                invitation_id: [7; 16],
            });
            st.persisted.known_hosts.push(KnownHostEntry {
                host: "prod".into(),
                host_key_fingerprint: "SHA256:abc".into(),
                host_key_algorithm: "ssh-ed25519".into(),
                first_seen_at: 1,
            });
            st.save().unwrap();
            id_pk
        };

        // Simulate app kill + fresh restart from disk!
        let reloaded = MobileAppState::load_or_create(path).unwrap();
        assert_eq!(reloaded.phone_id.public_key().unwrap(), orig_id_pk);
        let paired = reloaded.persisted.paired_desktops.first().unwrap();
        assert_eq!(paired.hostname, "atlas");
        assert_eq!(paired.pairing_id, [0xaa; 16]);
        assert_eq!(paired.psk, orig_psk);
        assert!(
            reloaded
                .requests
                .known_hosts()
                .iter()
                .any(|e| e.host == "prod" && e.host_key_fingerprint == "SHA256:abc")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_pairing_preserves_old_active_until_confirmed_and_expires_cleanly() {
        let dir = std::env::temp_dir().join(format!("passhkey_mob_pending_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = default_mobile_state_path(&dir);
        let mut st = MobileAppState::load_or_create(path).unwrap();

        let desktop_id = DeviceIdentityKeyPair::generate().unwrap();
        let desktop_pk = desktop_id.public_key().unwrap();
        let old_pid = [0x11; 16];
        st.persisted.paired_desktops.push(PersistedPairedDesktop {
            pairing_id: old_pid,
            pair_transcript_hash: vec![0x01; 64],
            hostname: "workstation".into(),
            agent_id_pk: desktop_pk.clone(),
            wake: None,
            last_used_at: Some(100),
            psk: PairingPsk::from_bytes([2; 48]),
            invitation_id: [7; 16],
        });

        // 1. Re-pairing the same desktop adds a pending record WITHOUT evicting the old active one.
        let expired_pid = [0x22; 16];
        upsert_pending_pairing(
            &mut st.persisted,
            &st.phone_id,
            PersistedPendingPairing {
                pairing_id: expired_pid,
                pair_transcript_hash: vec![0x02; 64],
                hostname: "workstation".into(),
                agent_id_pk: desktop_pk.clone(),
                wake: None,
                expires_at: 200,
                psk: PairingPsk::from_bytes([3; 48]),
                invitation_id: [7; 16],
            },
            150,
        )
        .unwrap();
        assert_eq!(st.persisted.paired_desktops.len(), 1);
        assert_eq!(st.persisted.paired_desktops[0].pairing_id, old_pid);
        assert_eq!(st.persisted.pending_pairings.len(), 1);

        // 2. At `expires_at` (t = 200), the unconfirmed pending pairing cannot service requests
        //    and is pruned while the original active pairing remains completely intact!
        assert!(snapshot_pairing_for_envelope(&st.persisted, expired_pid, 199).is_some());
        assert!(
            snapshot_pairing_for_envelope(&st.persisted, expired_pid, 200).is_none(),
            "expired pending pairing must not resolve for incoming envelopes"
        );
        assert!(
            snapshot_pairing_for_envelope(&st.persisted, old_pid, 200).is_some(),
            "original active pairing must remain valid when re-pair is aborted/expired"
        );
        let pruned = prune_expired_pending_pairings(&mut st, 200);
        assert!(pruned.pruned);
        assert!(!pruned.advertise_changed);
        assert!(st.persisted.pending_pairings.is_empty());
        assert_eq!(st.persisted.paired_desktops[0].pairing_id, old_pid);

        // 3. A fresh unexpired pending pairing promoted before `expires_at` atomically replaces `old_pid`.
        let new_pid = [0x33; 16];
        upsert_pending_pairing(
            &mut st.persisted,
            &st.phone_id,
            PersistedPendingPairing {
                pairing_id: new_pid,
                pair_transcript_hash: vec![0x03; 64],
                hostname: "workstation-new".into(),
                agent_id_pk: desktop_pk,
                wake: None,
                expires_at: 500,
                psk: PairingPsk::from_bytes([4; 48]),
                invitation_id: [7; 16],
            },
            300,
        )
        .unwrap();
        // CancelRequest MUST NOT promote an unconfirmed pending pairing.
        assert!(confirm_or_update_pairing(&mut st, new_pid, false, 310, false).is_err());
        assert_eq!(st.persisted.paired_desktops[0].pairing_id, old_pid);

        // PairComplete / authenticated request before `expires_at` promotes `new_pid` and replaces `old_pid`.
        let (changed, _, _) = confirm_or_update_pairing(&mut st, new_pid, true, 310, true).unwrap();
        assert!(changed);
        assert!(st.persisted.pending_pairings.is_empty());
        assert_eq!(st.persisted.paired_desktops.len(), 1);
        assert_eq!(st.persisted.paired_desktops[0].pairing_id, new_pid);
        assert_eq!(st.persisted.paired_desktops[0].hostname, "workstation-new");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cold_and_foreground_callers_share_single_live_state_instance() {
        let dir =
            std::env::temp_dir().join(format!("passhkey_mob_handover_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cold = get_or_init_live_state(&dir).unwrap();
        let fg = get_or_init_live_state(&dir).unwrap();
        assert!(
            Arc::ptr_eq(&cold, &fg),
            "cold JNI handler and foreground startup must share the exact same SharedState Arc"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn key_sync_does_not_change_pairing_metadata() {
        let dir = std::env::temp_dir().join(format!("passhkey_mob_sync_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state_path = default_mobile_state_path(&dir);
        let mut st = MobileAppState::load_or_create(state_path).unwrap();
        let ble_pid = [0x11; 16];
        let agent_a = DeviceIdentityKeyPair::generate()
            .unwrap()
            .public_key()
            .unwrap();

        st.persisted.paired_desktops.push(PersistedPairedDesktop {
            pairing_id: ble_pid,
            pair_transcript_hash: vec![0xaa; 64],
            hostname: "ble-laptop".into(),
            agent_id_pk: agent_a,
            wake: None,
            last_used_at: None,
            psk: PairingPsk::from_bytes([5; 48]),
            invitation_id: [7; 16],
        });
        let previous = st.persisted.paired_desktops[0].clone();
        let (changed, _, _) =
            confirm_or_update_pairing(&mut st, ble_pid, true, 1_800_000_000, false).unwrap();
        assert!(!changed);
        assert_eq!(st.persisted.paired_desktops[0], previous);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_a04_ble_pairing_restores_advertising_or_stops_service_on_every_exit() {
        #[derive(Default)]
        struct FakeBleService {
            running: bool,
            advertise: bool,
        }

        let dir = std::env::temp_dir().join(format!(
            "passhkey_mob_a04_ble_restore_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state_path = default_mobile_state_path(&dir);
        let state: SharedState = Arc::new(Mutex::new(
            MobileAppState::load_or_create(state_path).unwrap(),
        ));

        let make_qr = || {
            PairingQrUri::new([0x33; 32], unix_now() + 300, "atlas".into(), None).unwrap()
        };

        for (remain_enabled, simulate_success) in
            [(true, true), (true, false), (false, true), (false, false)]
        {
            state.lock().unwrap().persisted.settings.ble_server_enabled = true;
            let svc = Arc::new(Mutex::new(FakeBleService {
                running: true,
                advertise: false,
            }));

            let qr = make_qr();
            let svc_start = Arc::clone(&svc);
            let svc_restore = Arc::clone(&svc);
            let svc_stop = Arc::clone(&svc);

            {
                let _guard = begin_ble_pairing_advertising(
                    &state,
                    &qr,
                    "My Pixel".into(),
                    move |cfg| {
                        let mut s = svc_start.lock().unwrap();
                        s.running = true;
                        s.advertise = cfg.advertise;
                        Ok(())
                    },
                    move |cfg| {
                        let mut s = svc_restore.lock().unwrap();
                        s.running = true;
                        s.advertise = cfg.advertise;
                    },
                    move || {
                        let mut s = svc_stop.lock().unwrap();
                        s.running = false;
                        s.advertise = false;
                    },
                )
                .unwrap();

                {
                    let s = svc.lock().unwrap();
                    assert!(s.running && s.advertise);
                }

                let mut st = state.lock().unwrap();
                st.persisted.settings.ble_server_enabled = remain_enabled;
                assert_eq!(st.pending_qr.as_ref().unwrap().phone_name, "My Pixel");
                if simulate_success {
                    st.pending_qr = None;
                }
            }

            {
                let st = state.lock().unwrap();
                assert!(st.pending_qr.is_none());
                assert!(st.active_ble_pairing_channel.is_none());
            }

            let s = svc.lock().unwrap();
            assert_eq!(s.running, remain_enabled);
            // No active or pending pairings exist, so steady-state must not advertise.
            assert!(!s.advertise);
        }

        let qr = make_qr();
        assert!(
            begin_ble_pairing_advertising(
                &state,
                &qr,
                "phone".into(),
                |_| panic!("disabled"),
                |_| {},
                || {}
            )
            .is_err()
        );
        state.lock().unwrap().persisted.settings.ble_server_enabled = true;
        let mut restored = None;
        let result = begin_ble_pairing_advertising(
            &state,
            &qr,
            "phone".into(),
            |cfg| {
                assert!(cfg.advertise);
                assert!(BLE_LIFECYCLE.try_lock().is_err());
                Err("failed to advertise".into())
            },
            |cfg| {
                assert!(BLE_LIFECYCLE.try_lock().is_err());
                restored = Some(cfg.advertise);
            },
            || panic!("BLE still enabled"),
        );
        assert!(result.is_err());
        drop(result);
        assert_eq!(restored, Some(false));
        {
            let s = state.lock().unwrap();
            assert!(s.pending_qr.is_none() && s.active_ble_pairing_channel.is_none());
        }

        // A panic inside `start_now` must restore cleanly without self-deadlocking
        // or poisoning `BLE_LIFECYCLE`.
        let mut panic_restored = None;
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = begin_ble_pairing_advertising(
                &state,
                &qr,
                "phone".into(),
                |_| panic!("boom"),
                |cfg| {
                    panic_restored = Some(cfg.advertise);
                },
                || panic!("BLE still enabled"),
            );
        }));
        assert!(panicked.is_err());
        assert_eq!(panic_restored, Some(false));
        assert!(BLE_LIFECYCLE.lock().is_ok());
        let s = state.lock().unwrap();
        assert!(s.pending_qr.is_none() && s.active_ble_pairing_channel.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_sr04_ble_advertising_tracks_live_pairings_and_caps_pending() {
        let dir = std::env::temp_dir().join(format!(
            "passhkey_mob_sr04_ble_adv_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state_path = default_mobile_state_path(&dir);
        let mut st = MobileAppState::load_or_create(state_path).unwrap();
        st.persisted.settings.ble_server_enabled = true;
        assert!(!should_advertise_ble(&st, 1000));

        let desktop_a = DeviceIdentityKeyPair::generate()
            .unwrap()
            .public_key()
            .unwrap();
        let desktop_b = DeviceIdentityKeyPair::generate()
            .unwrap()
            .public_key()
            .unwrap();
        let pid_a = [0x11; 16];
        let pid_b = [0x22; 16];
        let make_paired = |pid: [u8; 16], name: &str, pk: DeviceIdentityPublicKey| {
            PersistedPairedDesktop {
                pairing_id: pid,
                pair_transcript_hash: vec![0xaa; 64],
                hostname: name.into(),
                agent_id_pk: pk,
                wake: None,
                last_used_at: None,
                psk: PairingPsk::from_bytes([7; 48]),
                invitation_id: pid,
            }
        };
        st.persisted
            .paired_desktops
            .push(make_paired(pid_a, "desktop-a", desktop_a.clone()));
        st.persisted
            .paired_desktops
            .push(make_paired(pid_b, "desktop-b", desktop_b.clone()));
        assert!(should_advertise_ble(&st, 1000));

        let (_, _, changed) =
            remove_pairing_and_save(&mut st, pid_a, &hex::encode(pid_a), 1000).unwrap();
        assert!(!changed);
        assert!(should_advertise_ble(&st, 1000));

        let (_, _, changed) =
            remove_pairing_and_save(&mut st, pid_b, &hex::encode(pid_b), 1000).unwrap();
        assert!(changed);
        assert!(!should_advertise_ble(&st, 1000));

        upsert_pending_pairing(
            &mut st.persisted,
            &st.phone_id,
            PersistedPendingPairing {
                pairing_id: [0x33; 16],
                pair_transcript_hash: vec![0xbb; 64],
                hostname: "unconfirmed-laptop".into(),
                agent_id_pk: desktop_a,
                wake: None,
                expires_at: 2000,
                psk: PairingPsk::from_bytes([8; 48]),
                invitation_id: [0x33; 16],
            },
            1500,
        )
        .unwrap();
        assert!(should_advertise_ble(&st, 1999));
        let before_expiry = prune_expired_pending_pairings(&mut st, 1999);
        assert!(!before_expiry.pruned && !before_expiry.advertise_changed);

        let at_expiry = prune_expired_pending_pairings(&mut st, 2000);
        assert!(at_expiry.pruned && at_expiry.advertise_changed);
        assert!(!should_advertise_ble(&st, 2000));

        st.active_ble_pairing_channel = Some([0x99; 16]);
        assert!(should_advertise_ble(&st, 2000));
        st.active_ble_pairing_channel = None;

        // Pending pairings are capped at MAX_PENDING_PAIRINGS (8).
        for i in 0..MAX_PENDING_PAIRINGS {
            let pk = DeviceIdentityKeyPair::generate()
                .unwrap()
                .public_key()
                .unwrap();
            upsert_pending_pairing(
                &mut st.persisted,
                &st.phone_id,
                PersistedPendingPairing {
                    pairing_id: [0x50 + i as u8; 16],
                    pair_transcript_hash: vec![0xcc; 64],
                    hostname: format!("p-{i}"),
                    agent_id_pk: pk,
                    wake: None,
                    expires_at: 3000 + i as u64,
                    psk: PairingPsk::from_bytes([9; 48]),
                    invitation_id: [0x50 + i as u8; 16],
                },
                2500,
            )
            .unwrap();
        }
        let extra = PersistedPendingPairing {
            pairing_id: [0x90; 16],
            pair_transcript_hash: vec![0xdd; 64],
            hostname: "extra".into(),
            agent_id_pk: desktop_b,
            wake: None,
            expires_at: 3500,
            psk: PairingPsk::from_bytes([10; 48]),
            invitation_id: [0x90; 16],
        };
        assert!(upsert_pending_pairing(&mut st.persisted, &st.phone_id, extra.clone(), 2500).is_err());
        // Once the earliest expires at t=3000, inserting succeeds.
        upsert_pending_pairing(&mut st.persisted, &st.phone_id, extra, 3000).unwrap();
        assert_eq!(st.persisted.pending_pairings.len(), MAX_PENDING_PAIRINGS);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn relay_host_for_prompt_and_navigation_guard() {
        assert_eq!(
            relay_host_for_prompt("https://relay.example:8443/custom/wake"),
            "relay.example:8443/custom/wake"
        );
        assert_eq!(
            relay_host_for_prompt("https://[2001:db8::1]:8443/wake"),
            "[2001:db8::1]:8443/wake"
        );
        let spoof = format!("https://passhkey.dev.{}.evil.test:8443/api", "a".repeat(120));
        let shown = relay_host_for_prompt(&spoof);
        assert!(shown.starts_with('…'));
        assert!(shown.ends_with(".evil.test:8443/api"));
        assert!(!shown.contains("passhkey.dev"));

        let long_path = format!("https://relay.example/start/{}/end", "p".repeat(120));
        let shown_path = relay_host_for_prompt(&long_path);
        assert!(shown_path.starts_with("relay.example/start/"));
        assert!(shown_path.contains('…'));
        assert!(shown_path.ends_with("/end"));

        assert!(validate_relay_url(&format!("https://relay.example/{}", "x".repeat(300))).is_err());

        for allowed in [
            "tauri://localhost/",
            "tauri://localhost/index.html",
            "http://tauri.localhost/",
            "https://tauri.localhost/settings",
        ] {
            assert!(is_allowed_navigation(&tauri::Url::parse(allowed).unwrap()));
        }
        assert_eq!(
            is_allowed_navigation(&tauri::Url::parse("http://localhost:1420/").unwrap()),
            cfg!(debug_assertions)
        );
        for blocked in [
            "https://evil.example/",
            "http://tauri.localhost.evil.example/",
            "http://tauri.localhost:8080/",
            "http://user@tauri.localhost/",
            "http://localhost:1421/",
            "https://localhost:1420/",
            "javascript:alert(1)",
        ] {
            assert!(
                !is_allowed_navigation(&tauri::Url::parse(blocked).unwrap()),
                "must block {blocked}"
            );
        }
    }

    #[test]
    fn staged_pairing_handles_are_bounded_single_use_and_expiry_checked() {
        let dir = std::env::temp_dir().join(format!(
            "passhkey_mob_staged_{}",
            hex::encode(random_bytes::<8>().unwrap())
        ));
        let mut st = MobileAppState::load_or_create(default_mobile_state_path(&dir)).unwrap();
        let now = 1_800_000_000u64;
        let make_uri = |ch: u8, expires_at: u64| {
            PairingQrUri::new([ch; 32], expires_at, "atlas".into(), None)
                .unwrap()
                .to_uri()
                .unwrap()
        };

        assert!(st.stage_pairing_qr(&make_uri(1, now), now).is_err());
        assert!(
            st.stage_pairing_qr(&make_uri(2, now + MAX_PAIRING_FUTURE_EXPIRES_SECS + 1), now)
                .is_err()
        );
        let err = st
            .stage_pairing_qr("passhkey://pair?secret=SUPERSECRETTOKEN", now)
            .unwrap_err();
        assert!(!err.contains("SUPERSECRETTOKEN"));

        let mut handles = Vec::new();
        for i in 0..=MAX_STAGED_PAIRINGS {
            let preview = st
                .stage_pairing_qr(&make_uri(10 + i as u8, now + 60), now)
                .unwrap();
            assert_eq!(preview.handle.len(), 32);
            assert!(!preview.expired);
            handles.push(preview.handle);
        }
        assert_eq!(st.staged_pairings.len(), MAX_STAGED_PAIRINGS);
        // Oldest handle was evicted.
        assert!(st.take_staged_pairing(&handles[0], now).is_err());
        // Single-use consume.
        let qr = st.take_staged_pairing(&handles[1], now).unwrap();
        assert_eq!(qr.agent_pk_hash, [11; 32]);
        assert!(st.take_staged_pairing(&handles[1], now).is_err());
        // Idempotent discard.
        st.discard_staged_pairing(&handles[2]);
        st.discard_staged_pairing(&handles[2]);
        assert!(st.take_staged_pairing(&handles[2], now).is_err());
        // Expired at `expires_at`.
        assert!(st.take_staged_pairing(&handles[3], now + 60).is_err());

        let msg = sanitize_startup_error(
            "opening mobile state lock /data/user/0/dev.passhkey/no_backup/secret",
        );
        assert!(!msg.contains("/data/user"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_or_create_persists_pruned_pending_revocation_when_other_pairing_remains() {
        use passhkey_protocol::wake::{Credentials, Invite, PhoneBearer, Target};

        let dir = std::env::temp_dir().join(format!(
            "passhkey_mob_prune_save_{}",
            hex::encode(random_bytes::<8>().unwrap())
        ));
        let path = default_mobile_state_path(&dir);
        let now = unix_now();
        let broker = passhkey_protocol::wake::service_id("https://relay.example");
        let invite = Invite {
            broker,
            target: Target {
                channel: [1; 32],
                key: [2; 32],
            },
        };
        let mut st = MobileAppState::load_or_create(path.clone()).unwrap();
        let agent_a = DeviceIdentityKeyPair::generate().unwrap().public_key().unwrap();
        let agent_b = DeviceIdentityKeyPair::generate().unwrap().public_key().unwrap();
        let cred_expired = Credentials::issue(&st.phone_id, &agent_a, &invite, 1, now).unwrap();
        let cred_active = Credentials::issue(&st.phone_id, &agent_b, &invite, 2, now).unwrap();
        st.persisted.next_grant_epoch = 3;
        st.persisted.pending_pairings.push(PersistedPendingPairing {
            pairing_id: [1; 16],
            pair_transcript_hash: vec![0; 64],
            hostname: "expired".into(),
            agent_id_pk: agent_a,
            wake: Some(cred_expired.for_phone(PhoneBearer::from_bytes([3; 32]))),
            expires_at: now.saturating_sub(1),
            psk: PairingPsk::from_bytes([1; 48]),
            invitation_id: [1; 16],
        });
        st.persisted.paired_desktops.push(PersistedPairedDesktop {
            pairing_id: [2; 16],
            pair_transcript_hash: vec![0; 64],
            hostname: "active".into(),
            agent_id_pk: agent_b,
            wake: Some(cred_active.for_phone(PhoneBearer::from_bytes([4; 32]))),
            last_used_at: None,
            psk: PairingPsk::from_bytes([2; 48]),
            invitation_id: [2; 16],
        });
        st.persisted.save_atomic(&path).unwrap();
        drop(st);

        let loaded = MobileAppState::load_or_create(path.clone()).unwrap();
        assert!(loaded.persisted.pending_pairings.is_empty());
        assert_eq!(loaded.persisted.remote.revoked.len(), 1);
        assert_eq!(loaded.persisted.min_grant_epoch, 2);
        drop(loaded);

        // Verify the revocation and advanced min_grant_epoch were written to disk.
        let raw = PersistedMobileState::load_or_create(&path).unwrap();
        assert!(raw.pending_pairings.is_empty());
        assert_eq!(raw.remote.revoked.len(), 1);
        assert_eq!(raw.min_grant_epoch, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn activity_details_phone_fingerprint_and_phone_name_formatting() {
        use passhkey_crypto::ssh_request::{SshSigPayload, UserAuthPayload};

        let phone = DeviceIdentityKeyPair::generate().unwrap();
        let fp = phone_identity_short_fp(&phone);
        assert_eq!(
            fp,
            passhkey_protocol::pairing::identity_fingerprint(&phone.public_key().unwrap())
        );
        assert_eq!(fp.split('-').count(), 8);

        assert_eq!(pairing_ack::normalize_phone_name("   "), "Android Phone");
        let long_name = pairing_ack::normalize_phone_name(&"é".repeat(200));
        assert!(long_name.chars().count() <= passhkey_protocol::pairing::MAX_DEVICE_NAME_CHARS);
        assert!(long_name.len() <= passhkey_protocol::pairing::MAX_DEVICE_NAME_BYTES);
        assert!(!pairing_ack::normalize_phone_name("Pixel\n9").contains('\n'));
        assert_eq!(display_hostname("  "), "(unnamed)");

        let make_view = |payload, host_verification| PendingApprovalView {
            request_handle: "req_1".into(),
            request_id_hex: "01".into(),
            transport: ArrivalTransport::Relay,
            expires_at: 100,
            paired_desktop_hostname: "atlas".into(),
            paired_desktop_short_hash: "0011223344556677".into(),
            key_id: "k1".into(),
            key_label: "work".into(),
            key_algorithm: "ssh-ed25519".into(),
            key_fingerprint: "SHA256:abc".into(),
            certificate_ca_fingerprint: None,
            parsed_payload: payload,
            host_verification,
            unverified_desktop_context: Default::default(),
            via_forwarded_agent: false,
            forwarded_via_hosts: Vec::new(),
            derived_prompt_title: String::new(),
            derived_prompt_subtitle: String::new(),
            notification_title: String::new(),
            notification_body: String::new(),
            allow_quick_approve: false,
        };
        let ua = || {
            ParsedSignPayload::UserAuth(UserAuthPayload {
                session_id: vec![1],
                username: "u".repeat(200),
                service: "ssh-connection".into(),
                method: "publickey".into(),
                algorithm: "ssh-ed25519".into(),
                public_key_blob: vec![],
                hostbound_server_key_blob: None,
            })
        };
        let (t_known, _, _, v_known) = format_sign_activity_details(
            &make_view(
                ua(),
                HostVerificationSummary::KnownHostMatch {
                    host: "prod".into(),
                    host_key_fingerprint: "SHA256:x".into(),
                    host_key_algorithm: "ssh-ed25519".into(),
                    is_forwarding_reported_by_client: false,
                },
            ),
            None,
        );
        assert_eq!(v_known, Some(true));
        assert!(t_known.ends_with("@prod"));

        for hv in [
            HostVerificationSummary::HostboundWithoutSessionProof {
                known_host: Some("prod".into()),
                reported_host: None,
                host_key_fingerprint: "SHA256:x".into(),
                host_key_algorithm: "ssh-ed25519".into(),
            },
            HostVerificationSummary::UnverifiedNonHostbound {
                reported_host: Some("h".repeat(100)),
                session_bind_host_key_fingerprint: "SHA256:x".into(),
                session_bind_host_key_algorithm: "ssh-ed25519".into(),
            },
            HostVerificationSummary::UnverifiedAbsentProof {
                reported_host: Some("spoof".into()),
            },
        ] {
            let (title, _, _, verified) =
                format_sign_activity_details(&make_view(ua(), hv), Some("override"));
            assert_eq!(verified, Some(false));
            assert!(title.contains("(unverified"));
            assert!(!title.contains("override"));
            assert!(title.chars().count() <= 160);
        }

        let (_, _, hash, v_sig) = format_sign_activity_details(
            &make_view(
                ParsedSignPayload::SshSig(SshSigPayload {
                    namespace: "git".into(),
                    hash_algorithm: "sha256".into(),
                    message_hash: vec![0xab; 32],
                }),
                HostVerificationSummary::UnverifiedAbsentProof {
                    reported_host: None,
                },
            ),
            None,
        );
        assert_eq!(v_sig, None);
        assert_eq!(hash.unwrap().len(), 64);
    }
}
