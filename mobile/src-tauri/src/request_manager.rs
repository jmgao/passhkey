//! Trusted SSH sign-request validation and cancellable `Authorizing` request tracking.
//!
//! Parses exact signed SSH bytes (`SSH_MSG_USERAUTH_REQUEST` and `SSHSIG`, failing closed on
//! unknown payloads), verifies `session-bind@openssh.com` proofs against `session_id` and
//! hostbound server keys, and keeps requests cancellable while biometrics are open.

use std::collections::HashMap;

use anyhow::{Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use passhkey_crypto::keys::{
    ProtectionTier, SshKeyAlgorithm, SshPublicKey, rsa_signature_algorithm_for_flags,
};
use passhkey_crypto::ssh_request::{
    ParsedSignPayload, VerifiedSessionBind, parse_sign_payload, verify_session_bind,
};
use passhkey_protocol::request_state::{
    CancelArrivalAction, KeySyncArrivalAction, RequestLifecycle, RequestTracker, SignArrivalAction,
};
use passhkey_protocol::types::{
    CancelRequestPayload, InnerEnvelope, PublicKeySummary, SignRequestPayload,
    UnverifiedDesktopContext,
};
use serde::{Deserialize, Serialize};

use crate::storage::{KnownHostEntry, StoredMobileKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArrivalTransport {
    BluetoothLe,
    Relay,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HostVerificationSummary {
    /// Hostbound key + valid `session-bind` proof matching a locally named host key.
    /// The client's reported hostname is ignored once the server key is named locally.
    KnownHostMatch {
        host: String,
        host_key_fingerprint: String,
        host_key_algorithm: String,
        /// Client-reported only (not covered by OpenSSH host signature over `session_id`).
        is_forwarding_reported_by_client: bool,
    },
    /// Hostbound key + valid `session-bind` proof for an unseen host key.
    /// `existing_fingerprint_for_default_name` warns when another pinned key already owns
    /// `default_name` (e.g. key rotation or MITM).
    VerifiedNewHost {
        default_name: Option<String>,
        existing_fingerprint_for_default_name: Option<String>,
        host_key_fingerprint: String,
        host_key_algorithm: String,
        is_forwarding_reported_by_client: bool,
    },
    /// Hostbound userauth without a `session-bind@openssh.com` proof: gated by
    /// `allow_unverified_public_key`, never treated as a verified session,
    /// never TOFU-saved, and never eligible for quick approve.
    HostboundWithoutSessionProof {
        known_host: Option<String>,
        reported_host: Option<String>,
        host_key_fingerprint: String,
        host_key_algorithm: String,
    },
    /// Non-hostbound `"publickey"` with a `session-bind` proof: gated by
    /// `allow_unverified_public_key`, rejected when forwarded, and never quick-approved.
    UnverifiedNonHostbound {
        reported_host: Option<String>,
        session_bind_host_key_fingerprint: String,
        session_bind_host_key_algorithm: String,
    },
    /// No `session-bind@openssh.com` or hostbound proof.
    UnverifiedAbsentProof { reported_host: Option<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingApprovalView {
    pub request_handle: String,
    pub request_id_hex: String,
    pub transport: ArrivalTransport,
    pub expires_at: u64,
    pub paired_desktop_hostname: String,
    pub paired_desktop_short_hash: String,
    pub key_id: String,
    pub key_label: String,
    pub key_algorithm: String,
    pub key_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_ca_fingerprint: Option<String>,
    pub parsed_payload: ParsedSignPayload,
    pub host_verification: HostVerificationSummary,
    pub unverified_desktop_context: UnverifiedDesktopContext,
    pub via_forwarded_agent: bool,
    pub forwarded_via_hosts: Vec<String>,
    pub derived_prompt_title: String,
    pub derived_prompt_subtitle: String,
    pub notification_title: String,
    pub notification_body: String,
    pub allow_quick_approve: bool,
}

#[derive(Debug, Clone)]
pub struct ImmutablePendingRequest {
    pub handle: String,
    pub pairing_id: [u8; 16],
    pub request_id: [u8; 16],
    pub req_digest: [u8; 64],
    pub expires_at: u64,
    pub transport: ArrivalTransport,
    pub ble_device_addr: Option<String>,
    pub key_id: String,
    pub protection_tier: ProtectionTier,
    pub required_certificate: Option<String>,
    pub raw_ssh_data: Vec<u8>,
    pub flags: u32,
    pub view: PendingApprovalView,
    forwarding_keys: Vec<String>,
}

impl ImmutablePendingRequest {
    pub(super) fn signing_key<'a>(
        &self,
        keys: &'a [StoredMobileKey],
        now: u64,
    ) -> Result<&'a StoredMobileKey> {
        let key = keys
            .iter()
            .find(|key| {
                key.summary.key_id == self.key_id
                    && key.summary.fingerprint_sha256 == self.view.key_fingerprint
            })
            .ok_or_else(|| anyhow::anyhow!("key no longer exists"))?;
        if let Some(fp) = &self.required_certificate
            && !key
                .summary
                .active_certificates(now)
                .any(|c| c.details().fingerprint == *fp)
        {
            bail!("certificate removed or expired");
        }
        Ok(key)
    }
}

/// Authenticated `SignRequest` with its SSH payload parsed and host evidence verified.
pub struct PreparedSignRequest {
    pub pairing_id: [u8; 16],
    pub request_id: [u8; 16],
    pub req_digest: [u8; 64],
    pub expires_at: u64,
    pub transport: ArrivalTransport,
    pub ble_device_addr: Option<String>,
    pub matched_key: PublicKeySummary,
    pub required_certificate: Option<String>,
    pub parsed: ParsedSignPayload,
    pub host_verification: HostVerificationSummary,
    pub via_forwarded_agent: bool,
    pub forwarded_via_hosts: Vec<String>,
    forwarding_keys: Vec<String>,
    pub raw_ssh_data: Vec<u8>,
    pub flags: u32,
    pub unverified_context: UnverifiedDesktopContext,
    pub paired_desktop_hostname: String,
    pub paired_desktop_short_hash: String,
}

const MAX_FORWARDING_BINDS: usize = 4;

fn is_forwarded_request(req: &SignRequestPayload) -> bool {
    !req.forwarding_binds.is_empty()
        || req
            .session_bind
            .as_ref()
            .is_some_and(|b| b.is_forwarding_reported)
}

fn known_host_by_fp<'a>(known_hosts: &'a [KnownHostEntry], fp: &str) -> Option<&'a str> {
    known_hosts
        .iter()
        .find(|e| e.host_key_fingerprint == fp)
        .map(|e| e.host.as_str())
}

fn fingerprint_for_host_name<'a>(known_hosts: &'a [KnownHostEntry], name: &str) -> Option<&'a str> {
    let norm = normalize_host(name);
    if norm.is_empty() {
        return None;
    }
    known_hosts
        .iter()
        .find(|e| normalize_host(&e.host) == norm)
        .map(|e| e.host_key_fingerprint.as_str())
}

pub(crate) fn short_fingerprint(fp: &str) -> String {
    fp.chars().take(18).collect()
}

pub(crate) fn short_fingerprint_ellipsis(fp: &str) -> String {
    if fp.chars().count() > 18 {
        format!("{}…", short_fingerprint(fp))
    } else {
        fp.to_owned()
    }
}

fn jump_host_labels(fingerprints: &[String], known_hosts: &[KnownHostEntry]) -> Vec<String> {
    let mut labels = Vec::new();
    for fp in fingerprints {
        let label = known_host_by_fp(known_hosts, fp)
            .map(str::to_owned)
            .unwrap_or_else(|| short_fingerprint(fp));
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    labels
}

/// Recheck only the policy-dependent parts of the verified, immutable request.
/// Never silently change what an already displayed approval authorizes.
fn approval_is_current(
    parsed: &ParsedSignPayload,
    host: &HostVerificationSummary,
    forwarding_keys: &[String],
    displayed_hops: &[String],
    known_hosts: &[KnownHostEntry],
    allow_legacy: bool,
) -> bool {
    if jump_host_labels(forwarding_keys, known_hosts) != displayed_hops {
        return false;
    }
    match host {
        HostVerificationSummary::KnownHostMatch {
            host,
            host_key_fingerprint,
            ..
        } => known_host_by_fp(known_hosts, host_key_fingerprint) == Some(host.as_str()),
        HostVerificationSummary::HostboundWithoutSessionProof {
            known_host,
            host_key_fingerprint,
            ..
        } => {
            allow_legacy
                && known_host_by_fp(known_hosts, host_key_fingerprint) == known_host.as_deref()
        }
        HostVerificationSummary::VerifiedNewHost {
            host_key_fingerprint,
            default_name,
            existing_fingerprint_for_default_name,
            ..
        } => {
            known_host_by_fp(known_hosts, host_key_fingerprint).is_none()
                && default_name
                    .as_deref()
                    .and_then(|name| fingerprint_for_host_name(known_hosts, name))
                    == existing_fingerprint_for_default_name.as_deref()
        }
        HostVerificationSummary::UnverifiedNonHostbound { .. }
        | HostVerificationSummary::UnverifiedAbsentProof { .. } => {
            allow_legacy || matches!(parsed, ParsedSignPayload::SshSig(_))
        }
    }
}

fn verify_forwarding_binds(req: &SignRequestPayload) -> Result<(bool, Vec<String>)> {
    if req.forwarding_binds.len() > MAX_FORWARDING_BINDS {
        bail!("too many forwarding session-bind proofs");
    }
    let jump_hosts = req
        .forwarding_binds
        .iter()
        .map(|fb| Ok(verify_session_bind(fb, &fb.session_id, None)?.host_key_fingerprint))
        .collect::<Result<Vec<_>>>()?;
    Ok((is_forwarded_request(req), jump_hosts))
}

pub fn validate_sign_flags(algorithm: SshKeyAlgorithm, flags: u32) -> Result<()> {
    match algorithm {
        SshKeyAlgorithm::Rsa3072 | SshKeyAlgorithm::Rsa4096 => {
            rsa_signature_algorithm_for_flags(flags)?;
            Ok(())
        }
        _ => {
            if flags != 0 {
                bail!(
                    "unexpected sign flags 0x{flags:x} for {}",
                    algorithm.ssh_name()
                );
            }
            Ok(())
        }
    }
}

/// Pure, lock-free SSH parsing & host-key verification of an already-opened `SignRequest` inner envelope.
#[allow(clippy::too_many_arguments)]
pub fn prepare_sign_request_from_inner(
    inner: &InnerEnvelope,
    req: SignRequestPayload,
    req_digest: [u8; 64],
    transport: ArrivalTransport,
    ble_device_addr: Option<String>,
    paired_desktop_hostname: &str,
    paired_desktop_short_hash: &str,
    local_keys: &[PublicKeySummary],
    known_hosts: &[KnownHostEntry],
    allow_unverified_public_key: bool,
) -> Result<PreparedSignRequest> {
    let matched_key = local_keys
        .iter()
        .find(|k| k.matches_identity(&req.key_blob, passhkey_protocol::unix_now()))
        .ok_or_else(|| anyhow::anyhow!("requested key not found on this phone"))?
        .clone();

    validate_sign_flags(matched_key.algorithm, req.flags)?;
    let parsed = parse_sign_payload(&req.ssh_data)?;
    if matches!(
        matched_key.algorithm,
        SshKeyAlgorithm::Rsa3072 | SshKeyAlgorithm::Rsa4096
    ) && let ParsedSignPayload::UserAuth(ua) = &parsed
    {
        let expected_rsa = rsa_signature_algorithm_for_flags(req.flags)?;
        let expected_cert = format!("{expected_rsa}-cert-v01@openssh.com");
        if ua.algorithm != expected_rsa && ua.algorithm != expected_cert {
            bail!(
                "SSH_MSG_USERAUTH_REQUEST algorithm {} does not match RSA sign flags 0x{:x}",
                sanitize_ui_display_bounded(&ua.algorithm, 64, 128),
                req.flags
            );
        }
    }
    let host_verification = verify_host_for_payload(
        &parsed,
        &req,
        &matched_key,
        known_hosts,
        allow_unverified_public_key,
    )?;
    let (via_forwarded_agent, forwarding_keys) = verify_forwarding_binds(&req)?;
    let forwarded_via_hosts = jump_host_labels(&forwarding_keys, known_hosts);

    // OpenSSH may request the raw identity when signing userauth with a certificate.
    let identity = match &parsed {
        ParsedSignPayload::UserAuth(ua) => &ua.public_key_blob,
        ParsedSignPayload::SshSig(_) => &req.key_blob,
    };
    let required_certificate = (identity != &matched_key.ssh_public_key_blob)
        .then(|| passhkey_crypto::ssh_wire::ssh_fingerprint_sha256(identity));
    Ok(PreparedSignRequest {
        required_certificate,
        pairing_id: inner.pairing_id,
        request_id: inner.request_id,
        req_digest,
        expires_at: inner.expires_at,
        transport,
        ble_device_addr,
        matched_key,
        parsed,
        host_verification,
        via_forwarded_agent,
        forwarded_via_hosts,
        forwarding_keys,
        raw_ssh_data: req.ssh_data,
        flags: req.flags,
        unverified_context: req.unverified_context,
        paired_desktop_hostname: paired_desktop_hostname.to_string(),
        paired_desktop_short_hash: paired_desktop_short_hash.to_string(),
    })
}

pub fn make_request_handle(pairing_id: [u8; 16], request_id: [u8; 16]) -> String {
    format!(
        "req_{}_{}",
        hex::encode(pairing_id),
        hex::encode(request_id)
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingImportKind {
    Certificate,
    PrivateKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingImportHandle {
    pub handle: String,
    pub kind: PendingImportKind,
    pub alias: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ExpiredSignRequest {
    pub view: PendingApprovalView,
    pub protection_tier: ProtectionTier,
}

#[derive(Debug, Clone, Default)]
pub struct ExpiredRequests {
    pub signs: Vec<ExpiredSignRequest>,
    pub imports: Vec<PendingImportHandle>,
}

#[derive(Debug, Clone)]
struct PendingImportEntry {
    pairing_id: [u8; 16],
    request_id: [u8; 16],
    req_digest: [u8; 64],
    transport: ArrivalTransport,
    kind: PendingImportKind,
    expires_at: u64,
    key_id: Option<String>,
    alias: Option<String>,
    grant: Option<WrappingGrant>,
}

impl PendingImportEntry {
    fn into_handle(self, handle: String) -> PendingImportHandle {
        PendingImportHandle {
            handle,
            kind: self.kind,
            alias: self.grant.map(|g| g.alias).or(self.alias),
        }
    }
}

#[derive(Debug, Clone)]
struct WrappingGrant {
    alias: String,
    public_blob: Vec<u8>,
    invalidate_on_biometric_enrollment: bool,
    expires_at: u64,
    installing: bool,
}

#[derive(Debug, Default, Clone)]
pub struct PhoneRequestManager {
    pub(super) tracker: RequestTracker,
    pending_by_handle: HashMap<String, ImmutablePendingRequest>,
    handle_by_key: HashMap<([u8; 16], [u8; 16]), String>,
    pending_imports: HashMap<String, PendingImportEntry>,
    known_hosts: Vec<KnownHostEntry>,
    /// Unanswered request digests removed locally; drained into `channel::Server::discard`.
    discarded_digests: Vec<[u8; 64]>,
}

impl PhoneRequestManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_known_hosts(known_hosts: Vec<KnownHostEntry>) -> Self {
        Self {
            known_hosts,
            ..Self::default()
        }
    }

    pub fn is_terminal(&self, pairing: [u8; 16], id: &[u8; 16]) -> bool {
        self.tracker.seen(pairing, *id) && self.tracker.state(pairing, id).is_none()
    }

    pub fn import_claim_valid(&self, pairing: [u8; 16], request: &[u8; 16]) -> bool {
        self.tracker.state(pairing, request) == Some(RequestLifecycle::ImportPending)
    }

    pub fn consume_import(
        &mut self,
        inner: &passhkey_protocol::types::InnerEnvelope,
        now: u64,
    ) -> bool {
        self.tracker
            .consume_import(inner.pairing_id, inner.request_id, inner.expires_at, now)
    }

    pub(super) fn take_discarded_digests(&mut self) -> Vec<[u8; 64]> {
        std::mem::take(&mut self.discarded_digests)
    }

    pub fn has_pending_work(&self) -> bool {
        !self.pending_by_handle.is_empty() || !self.pending_imports.is_empty()
    }

    pub(super) fn has_pending_flight(&self, digest: [u8; 64]) -> bool {
        self.pending_by_handle
            .values()
            .any(|p| p.req_digest == digest)
            || self
                .pending_imports
                .values()
                .any(|p| p.req_digest == digest)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_pending_import(
        &mut self,
        pairing_id: [u8; 16],
        request_id: [u8; 16],
        req_digest: [u8; 64],
        transport: ArrivalTransport,
        kind: PendingImportKind,
        expires_at: u64,
        key_id: Option<String>,
    ) -> String {
        let handle = make_request_handle(pairing_id, request_id);
        self.pending_imports.insert(
            handle.clone(),
            PendingImportEntry {
                pairing_id,
                request_id,
                req_digest,
                transport,
                kind,
                expires_at,
                key_id,
                alias: None,
                grant: None,
            },
        );
        handle
    }

    pub(super) fn set_pending_import_alias(
        &mut self,
        handle: &str,
        alias: String,
    ) -> std::result::Result<(), String> {
        let entry = self
            .pending_imports
            .get_mut(handle)
            .ok_or("import cancelled")?;
        entry.alias = Some(alias);
        Ok(())
    }

    pub fn finish_pending_import(&mut self, pairing_id: [u8; 16], request_id: [u8; 16]) {
        let handle = make_request_handle(pairing_id, request_id);
        // A completed PrepareImport no longer needs a replay slot, but its
        // wrapping key remains cancellable until the second leg consumes it.
        if self
            .pending_imports
            .get(&handle)
            .is_some_and(|e| e.grant.is_none())
        {
            self.pending_imports.remove(&handle);
        }
        self.tracker.finish_request(pairing_id, request_id);
    }

    pub(super) fn retain_wrapping_grant(
        &mut self,
        handle: &str,
        alias: String,
        public_blob: Vec<u8>,
        invalidate_on_biometric_enrollment: bool,
        expires_at: u64,
    ) -> std::result::Result<(), String> {
        let entry = self
            .pending_imports
            .get_mut(handle)
            .ok_or("import cancelled")?;
        entry.alias = Some(alias.clone());
        entry.expires_at = expires_at;
        entry.grant = Some(WrappingGrant {
            alias,
            public_blob,
            invalidate_on_biometric_enrollment,
            expires_at,
            installing: false,
        });
        Ok(())
    }

    pub(super) fn begin_wrapped_install(
        &mut self,
        pairing: [u8; 16],
        alias: &str,
        now: u64,
    ) -> std::result::Result<(String, Vec<u8>, bool), String> {
        for (handle, entry) in &mut self.pending_imports {
            if entry.pairing_id == pairing
                && let Some(grant) = &mut entry.grant
                && grant.alias == alias
                && now < grant.expires_at
                && !grant.installing
            {
                grant.installing = true;
                return Ok((
                    handle.clone(),
                    grant.public_blob.clone(),
                    grant.invalidate_on_biometric_enrollment,
                ));
            }
        }
        Err("no matching hardware import grant".into())
    }

    pub(super) fn finish_wrapped_install(&mut self, handle: &str) -> bool {
        self.pending_imports.remove(handle).is_some()
    }

    pub fn cancel_digest_matches(
        &self,
        pairing_id: [u8; 16],
        request_id: &[u8; 16],
        target_digest: &[u8; 64],
    ) -> bool {
        if let Some(req) = self
            .handle_by_key
            .get(&(pairing_id, *request_id))
            .and_then(|h| self.pending_by_handle.get(h))
            && req.req_digest != *target_digest
        {
            return false;
        }
        let handle = make_request_handle(pairing_id, *request_id);
        if let Some(entry) = self.pending_imports.get(&handle)
            && entry.req_digest != *target_digest
        {
            return false;
        }
        true
    }

    pub fn take_pending_import_by_key(
        &mut self,
        pairing_id: [u8; 16],
        request_id: &[u8; 16],
        target_digest: &[u8; 64],
    ) -> Option<PendingImportHandle> {
        let handle = make_request_handle(pairing_id, *request_id);
        if self
            .pending_imports
            .get(&handle)
            .is_some_and(|entry| entry.req_digest != *target_digest)
        {
            return None;
        }
        self.pending_imports.remove(&handle).map(|entry| {
            self.discarded_digests.push(entry.req_digest);
            entry.into_handle(handle)
        })
    }

    pub fn cancel_imports_for_pairing(&mut self, pairing_id: [u8; 16]) -> Vec<PendingImportHandle> {
        self.cancel_imports_matching(|_, entry| entry.pairing_id == pairing_id)
    }

    pub fn cancel_transport_imports(
        &mut self,
        transport: ArrivalTransport,
    ) -> Vec<PendingImportHandle> {
        self.cancel_imports_matching(|_, entry| entry.transport == transport)
    }

    pub fn cancel_cert_imports_for_key(
        &mut self,
        key_id: &str,
        except_handle: Option<&str>,
    ) -> Vec<PendingImportHandle> {
        self.cancel_imports_matching(|handle, entry| {
            entry.kind == PendingImportKind::Certificate
                && entry.key_id.as_deref() == Some(key_id)
                && except_handle != Some(handle)
        })
    }

    fn cancel_imports_matching(
        &mut self,
        matches: impl Fn(&str, &PendingImportEntry) -> bool,
    ) -> Vec<PendingImportHandle> {
        let handles: Vec<String> = self
            .pending_imports
            .iter()
            .filter(|(handle, entry)| matches(handle, entry))
            .map(|(handle, _)| handle.clone())
            .collect();
        let mut cancelled = Vec::with_capacity(handles.len());
        for handle in handles {
            if let Some(entry) = self.pending_imports.remove(&handle) {
                self.tracker
                    .finish_request(entry.pairing_id, entry.request_id);
                self.discarded_digests.push(entry.req_digest);
                cancelled.push(entry.into_handle(handle));
            }
        }
        cancelled
    }

    pub fn on_key_sync_request(
        &mut self,
        pairing_id: [u8; 16],
        request_id: [u8; 16],
        expires_at: u64,
        now_unix: u64,
    ) -> KeySyncArrivalAction {
        self.tracker
            .on_key_sync_request(pairing_id, request_id, expires_at, now_unix)
    }

    pub fn known_hosts(&self) -> &[KnownHostEntry] {
        &self.known_hosts
    }

    pub fn validate_known_host_name(
        &self,
        raw_name: &str,
        host_key_fingerprint: &str,
    ) -> std::result::Result<String, String> {
        let validated = validate_server_name(raw_name)?;
        let norm = normalize_host(&validated);
        if let Some(conflict) = self.known_hosts.iter().find(|e| {
            e.host_key_fingerprint != host_key_fingerprint && normalize_host(&e.host) == norm
        }) {
            return Err(format!(
                "Server name \"{validated}\" is already assigned to a different host key ({})",
                conflict.host_key_fingerprint
            ));
        }
        Ok(validated)
    }

    /// Save or rename a verified host key, enforcing printable ASCII and uniqueness across keys.
    pub fn upsert_known_host(
        &mut self,
        mut entry: KnownHostEntry,
    ) -> std::result::Result<(), String> {
        entry.host = self.validate_known_host_name(&entry.host, &entry.host_key_fingerprint)?;
        if let Some(existing) = self
            .known_hosts
            .iter_mut()
            .find(|e| e.host_key_fingerprint == entry.host_key_fingerprint)
        {
            existing.host = entry.host;
            if !entry.host_key_algorithm.is_empty() {
                existing.host_key_algorithm = entry.host_key_algorithm;
            }
        } else {
            self.known_hosts.push(entry);
        }
        Ok(())
    }

    /// Rename an already-pinned host key without allowing new unverified pins or
    /// altering its recorded host key algorithm.
    pub fn rename_known_host(
        &mut self,
        host_key_fingerprint: &str,
        raw_name: &str,
    ) -> std::result::Result<(), String> {
        if !self
            .known_hosts
            .iter()
            .any(|e| e.host_key_fingerprint == host_key_fingerprint)
        {
            return Err("trusted server not found".into());
        }
        let validated = self.validate_known_host_name(raw_name, host_key_fingerprint)?;
        let existing = self
            .known_hosts
            .iter_mut()
            .find(|e| e.host_key_fingerprint == host_key_fingerprint)
            .expect("checked above");
        existing.host = validated;
        Ok(())
    }

    pub fn remove_known_host(&mut self, host_key_fingerprint: &str) {
        self.known_hosts
            .retain(|e| e.host_key_fingerprint != host_key_fingerprint);
    }

    pub fn pending_view_by_handle(
        &self,
        handle: &str,
        now_unix: u64,
    ) -> Option<PendingApprovalView> {
        self.pending_by_handle(handle, now_unix)
            .map(|r| r.view.clone())
    }

    pub(super) fn pending_by_handle(
        &self,
        handle: &str,
        now_unix: u64,
    ) -> Option<&ImmutablePendingRequest> {
        self.pending_by_handle
            .get(handle)
            .filter(|r| now_unix <= r.expires_at)
    }

    pub fn latest_pending_view(&self, now_unix: u64) -> Option<PendingApprovalView> {
        self.pending_by_handle
            .values()
            .filter(|r| now_unix <= r.expires_at)
            .max_by_key(|r| r.expires_at)
            .map(|r| r.view.clone())
    }

    /// Peek a tracked pending view even if expired.
    pub fn peek_view_by_handle(&self, handle: &str) -> Option<PendingApprovalView> {
        self.pending_by_handle.get(handle).map(|r| r.view.clone())
    }

    pub fn peek_view_by_key(
        &self,
        pairing_id: [u8; 16],
        request_id: &[u8; 16],
    ) -> Option<PendingApprovalView> {
        self.handle_by_key
            .get(&(pairing_id, *request_id))
            .and_then(|h| self.pending_by_handle.get(h))
            .map(|r| r.view.clone())
    }

    pub fn peek_sign_meta_by_handle(
        &self,
        handle: &str,
    ) -> Option<(PendingApprovalView, ProtectionTier)> {
        self.pending_by_handle
            .get(handle)
            .map(|r| (r.view.clone(), r.protection_tier))
    }

    pub fn peek_sign_meta_by_key(
        &self,
        pairing_id: [u8; 16],
        request_id: &[u8; 16],
    ) -> Option<(PendingApprovalView, ProtectionTier)> {
        self.handle_by_key
            .get(&(pairing_id, *request_id))
            .and_then(|h| self.pending_by_handle.get(h))
            .map(|r| (r.view.clone(), r.protection_tier))
    }

    fn prune_expired_pending(&mut self, now_unix: u64) {
        let expired_handles: Vec<String> = self
            .pending_by_handle
            .values()
            .filter(|r| now_unix > r.expires_at)
            .map(|r| r.handle.clone())
            .collect();
        for h in expired_handles {
            if let Some(req) = self.pending_by_handle.remove(&h) {
                self.handle_by_key.remove(&(req.pairing_id, req.request_id));
                self.tracker.finish_request(req.pairing_id, req.request_id);
                self.discarded_digests.push(req.req_digest);
            }
        }
    }

    pub fn commit_prepared_sign_request(
        &mut self,
        prepared: PreparedSignRequest,
        now_unix: u64,
        allow_legacy: bool,
    ) -> Result<Option<PendingApprovalView>> {
        self.prune_expired_pending(now_unix);
        let certificate = prepared.required_certificate.as_ref().and_then(|fp| {
            prepared
                .matched_key
                .active_certificates(now_unix)
                .find(|cert| cert.details().fingerprint == *fp)
        });
        // Android counts down to the exclusive certificate boundary. Both
        // request trackers use the last inclusive second for their deadline.
        let valid_before = certificate.map_or(u64::MAX, |c| c.details().valid_before);
        let expires_at = prepared.expires_at.min(valid_before.saturating_sub(1));
        match self.tracker.on_sign_request(
            prepared.pairing_id,
            prepared.request_id,
            expires_at,
            now_unix,
        ) {
            SignArrivalAction::ShowPrompt => {}
            SignArrivalAction::IgnoreDuplicate => return Ok(None),
            SignArrivalAction::RejectLimitExceeded => {
                bail!("sign request rejected: lifetime or pending request cap exceeded");
            }
        }

        if prepared.required_certificate.is_some() && certificate.is_none() {
            self.tracker
                .finish_request(prepared.pairing_id, prepared.request_id);
            bail!("certificate removed or expired");
        }

        // Recheck the prepared evidence against the policy at commit.
        if !approval_is_current(
            &prepared.parsed,
            &prepared.host_verification,
            &prepared.forwarding_keys,
            &prepared.forwarded_via_hosts,
            &self.known_hosts,
            allow_legacy,
        ) {
            self.tracker
                .finish_request(prepared.pairing_id, prepared.request_id);
            bail!("SSH trust settings changed during verification; retry");
        }

        let safe_desktop =
            sanitize_ui_display_str(&prepared.paired_desktop_hostname, MAX_UI_DISPLAY_CHARS);
        let safe_key_label =
            sanitize_ui_display_str(&prepared.matched_key.label, MAX_UI_DISPLAY_CHARS);
        let safe_forwarded_via: Vec<String> = prepared
            .forwarded_via_hosts
            .iter()
            .map(|h| sanitize_ui_display_str(h, MAX_UI_DISPLAY_CHARS))
            .collect();
        let username_quick_ok = match &prepared.parsed {
            ParsedSignPayload::UserAuth(ua) => username_allows_quick_approve(&ua.username),
            ParsedSignPayload::SshSig(_) => false,
        };
        let safe_parsed = format_parsed_payload_for_display(prepared.parsed);
        let safe_unverified_context = UnverifiedDesktopContext {
            peer_process_name: prepared
                .unverified_context
                .peer_process_name
                .as_deref()
                .map(|s| sanitize_ui_display_str(s, MAX_UI_DISPLAY_CHARS)),
            peer_pid: prepared.unverified_context.peer_pid,
            target_host: prepared
                .unverified_context
                .target_host
                .as_deref()
                .map(|s| sanitize_ui_display_str(s, MAX_UI_DISPLAY_CHARS)),
        };

        let (prompt_title, prompt_subtitle_base) = derive_biometric_prompt(
            &safe_parsed,
            &prepared.host_verification,
            &safe_desktop,
            prepared.via_forwarded_agent,
            &safe_forwarded_via,
        );
        let (notification_title, notification_body_base, base_quick_approve) =
            derive_notification_text(
                &safe_parsed,
                &prepared.host_verification,
                &safe_desktop,
                prepared.via_forwarded_agent,
                &safe_forwarded_via,
            );
        let allow_quick_approve = base_quick_approve && username_quick_ok;

        let compact_key_label = sanitize_ui_display_bounded(&prepared.matched_key.label, 32, 128);
        let mut suffix_tags = format!(
            " • Key: {compact_key_label} ({})",
            short_fingerprint_ellipsis(&prepared.matched_key.fingerprint_sha256)
        );
        let certificate_ca_fingerprint = certificate.map(|cert| cert.issuer().to_owned());
        if let Some(ref ca_fp) = certificate_ca_fingerprint {
            suffix_tags.push_str(&format!(" • CA {}", short_fingerprint_ellipsis(ca_fp)));
        }
        // Bound base text before appending key/CA tags so long peer fields
        // cannot push key or issuer identifiers past the display cap.
        let suffix_chars = suffix_tags.chars().count();
        let max_base_chars = MAX_PROMPT_BODY_CHARS.saturating_sub(suffix_chars);
        let max_base_bytes = MAX_PROMPT_BODY_BYTES.saturating_sub(suffix_tags.len());
        let mut prompt_subtitle =
            sanitize_ui_display_bounded(&prompt_subtitle_base, max_base_chars, max_base_bytes);
        prompt_subtitle.push_str(&suffix_tags);
        let mut notification_body =
            sanitize_ui_display_bounded(&notification_body_base, max_base_chars, max_base_bytes);
        notification_body.push_str(&suffix_tags);
        let prompt_title = sanitize_ui_display_bounded(
            &prompt_title,
            MAX_PROMPT_TITLE_CHARS,
            MAX_PROMPT_TITLE_BYTES,
        );
        let notification_title = sanitize_ui_display_bounded(
            &notification_title,
            MAX_PROMPT_TITLE_CHARS,
            MAX_PROMPT_TITLE_BYTES,
        );
        let safe_desktop_short_hash =
            sanitize_ui_display_bounded(&prepared.paired_desktop_short_hash, 32, 32);
        let handle = make_request_handle(prepared.pairing_id, prepared.request_id);
        let view = PendingApprovalView {
            request_handle: handle.clone(),
            request_id_hex: hex::encode(prepared.request_id),
            transport: prepared.transport,
            expires_at: prepared.expires_at.min(valid_before),
            paired_desktop_hostname: safe_desktop,
            paired_desktop_short_hash: safe_desktop_short_hash,
            key_id: prepared.matched_key.key_id.clone(),
            key_label: safe_key_label,
            key_algorithm: prepared.matched_key.algorithm.ssh_name().to_string(),
            key_fingerprint: prepared.matched_key.fingerprint_sha256.clone(),
            certificate_ca_fingerprint,
            parsed_payload: safe_parsed,
            host_verification: prepared.host_verification,
            unverified_desktop_context: safe_unverified_context,
            via_forwarded_agent: prepared.via_forwarded_agent,
            forwarded_via_hosts: safe_forwarded_via,
            derived_prompt_title: prompt_title,
            derived_prompt_subtitle: prompt_subtitle,
            notification_title,
            notification_body,
            allow_quick_approve,
        };

        let record = ImmutablePendingRequest {
            handle: handle.clone(),
            pairing_id: prepared.pairing_id,
            request_id: prepared.request_id,
            req_digest: prepared.req_digest,
            expires_at,
            transport: prepared.transport,
            ble_device_addr: prepared.ble_device_addr,
            key_id: prepared.matched_key.key_id,
            protection_tier: prepared.matched_key.protection_tier,
            required_certificate: prepared.required_certificate,
            raw_ssh_data: prepared.raw_ssh_data,
            flags: prepared.flags,
            view: view.clone(),
            forwarding_keys: prepared.forwarding_keys,
        };

        self.handle_by_key
            .insert((prepared.pairing_id, prepared.request_id), handle.clone());
        self.pending_by_handle.insert(handle, record);
        Ok(Some(view))
    }

    #[cfg(test)]
    fn ingest_sign_request(
        &mut self,
        inner: &InnerEnvelope,
        expected_pairing_id: [u8; 16],
        local_keys: &[PublicKeySummary],
        allow_unverified_public_key: bool,
        now_unix: u64,
    ) -> Result<Option<PendingApprovalView>> {
        use passhkey_protocol::types::InnerPayload;
        let InnerPayload::SignRequest(req) = &inner.payload else {
            bail!("not a sign request");
        };
        if inner.pairing_id != expected_pairing_id {
            bail!("wrong pairing");
        }
        let prepared = prepare_sign_request_from_inner(
            inner,
            req.clone(),
            [0; 64],
            ArrivalTransport::BluetoothLe,
            None,
            "atlas",
            "0011223344556677",
            local_keys,
            &self.known_hosts,
            allow_unverified_public_key,
        )?;
        self.commit_prepared_sign_request(prepared, now_unix, allow_unverified_public_key)
    }

    /// Commit a pre-verified `CancelRequest` scoped to `pairing_id` and `target_digest`,
    /// returning `(dismissed_handle, changed)`.
    pub fn commit_cancel_request(
        &mut self,
        pairing_id: [u8; 16],
        cancel: &CancelRequestPayload,
        target_digest: &[u8; 64],
    ) -> (Option<String>, bool) {
        if !self.cancel_digest_matches(pairing_id, &cancel.target_request_id, target_digest) {
            return (None, false);
        }
        match self
            .tracker
            .on_cancel_request(pairing_id, cancel.target_request_id)
        {
            CancelArrivalAction::DismissActivePrompt => {
                let dismissed = self
                    .handle_by_key
                    .remove(&(pairing_id, cancel.target_request_id))
                    .inspect(|handle| {
                        if let Some(req) = self.pending_by_handle.remove(handle) {
                            self.discarded_digests.push(req.req_digest);
                        }
                    });
                (dismissed, true)
            }
            CancelArrivalAction::RecordedPreemptiveCancel => (None, true),
            CancelArrivalAction::NoOp => (None, false),
        }
    }

    /// Transition `Pending -> Authorizing` while keeping the handle tracked so cancellation,
    /// expiry, or pairing removal during biometrics still aborts commit.
    pub fn begin_authorizing(
        &mut self,
        handle: &str,
        valid_pairing_ids: &[[u8; 16]],
        now_unix: u64,
    ) -> Result<ImmutablePendingRequest> {
        let req = self
            .pending_by_handle
            .get(handle)
            .ok_or_else(|| anyhow::anyhow!("request handle not found or already resolved"))?
            .clone();
        if !valid_pairing_ids.contains(&req.pairing_id) {
            bail!("pairing removed before authorization");
        }
        if now_unix > req.expires_at {
            self.pending_by_handle.remove(handle);
            self.handle_by_key.remove(&(req.pairing_id, req.request_id));
            self.tracker.finish_request(req.pairing_id, req.request_id);
            self.discarded_digests.push(req.req_digest);
            bail!("sign request expired locally");
        }
        if !self
            .tracker
            .begin_authorizing(req.pairing_id, req.request_id, now_unix)
        {
            bail!("request is no longer pending");
        }
        Ok(req)
    }

    pub(super) fn authorizing(&self, handle: &str) -> Option<&ImmutablePendingRequest> {
        self.pending_by_handle.get(handle).filter(|r| {
            self.tracker.state(r.pairing_id, &r.request_id) == Some(RequestLifecycle::Authorizing)
        })
    }

    /// Revert `Authorizing -> Pending` after a transient biometric failure.
    pub fn revert_authorizing(&mut self, handle: &str) -> bool {
        self.pending_by_handle.get(handle).is_some_and(|req| {
            self.tracker
                .revert_authorizing_to_pending(req.pairing_id, req.request_id)
        })
    }

    /// Commit `Authorizing -> Approved` only if pairing, certificate, deadline, and cancellation
    /// checks all still hold after biometrics.
    pub fn commit_authorizing(
        &mut self,
        handle: &str,
        valid_pairing_ids: &[[u8; 16]],
        live_keys: &[StoredMobileKey],
        now_unix: u64,
    ) -> Result<ImmutablePendingRequest> {
        // A late callback after leaving the popup must not consume a retryable request.
        if self.authorizing(handle).is_none() {
            bail!("request is no longer authorizing — discarding signature");
        }
        let req = self
            .pending_by_handle
            .remove(handle)
            .expect("checked above");
        self.handle_by_key.remove(&(req.pairing_id, req.request_id));

        if !valid_pairing_ids.contains(&req.pairing_id) {
            self.tracker.finish_request(req.pairing_id, req.request_id);
            self.discarded_digests.push(req.req_digest);
            bail!("pairing replaced or removed during biometrics — discarding signature");
        }
        if let Err(reason) = req.signing_key(live_keys, now_unix) {
            self.tracker.finish_request(req.pairing_id, req.request_id);
            self.discarded_digests.push(req.req_digest);
            bail!("{reason} during authorization — discarding signature");
        }
        if now_unix > req.expires_at {
            self.tracker.finish_request(req.pairing_id, req.request_id);
            self.discarded_digests.push(req.req_digest);
            bail!("sign request expired during biometrics — discarding signature");
        }
        if !self
            .tracker
            .complete_authorizing(req.pairing_id, req.request_id)
        {
            self.discarded_digests.push(req.req_digest);
            bail!("sign request was cancelled during biometrics — discarding signature");
        }
        Ok(req)
    }

    /// Consume a pending or authorizing request as `Denied`.
    pub fn deny_pending(&mut self, handle: &str, now_unix: u64) -> Result<ImmutablePendingRequest> {
        let req = self
            .pending_by_handle
            .remove(handle)
            .ok_or_else(|| anyhow::anyhow!("request handle not found or already resolved"))?;
        self.handle_by_key.remove(&(req.pairing_id, req.request_id));

        if now_unix > req.expires_at {
            self.tracker.finish_request(req.pairing_id, req.request_id);
            self.discarded_digests.push(req.req_digest);
            bail!("sign request expired locally");
        }
        if !self.tracker.finish_request(req.pairing_id, req.request_id) {
            self.discarded_digests.push(req.req_digest);
            bail!("sign request was already resolved");
        }
        Ok(req)
    }

    pub fn cancel_for_key(&mut self, key_id: &str) -> (Vec<String>, Vec<PendingImportHandle>) {
        let signs = self.cancel_matching(|req, _| req.key_id == key_id);
        let imports = self.cancel_cert_imports_for_key(key_id, None);
        (signs, imports)
    }

    pub fn cancel_invalid_keys(
        &mut self,
        keys: &[StoredMobileKey],
        now: u64,
    ) -> (Vec<String>, Vec<PendingImportHandle>) {
        let signs = self.cancel_matching(|req, _| req.signing_key(keys, now).is_err());
        let imports = self.cancel_imports_matching(|_, entry| {
            entry.kind == PendingImportKind::Certificate
                && entry
                    .key_id
                    .as_deref()
                    .is_some_and(|kid| !keys.iter().any(|k| k.summary.key_id == kid))
        });
        (signs, imports)
    }

    pub fn cancel_stale_approvals(&mut self, allow_legacy: bool) -> Vec<String> {
        self.cancel_matching(|req, hosts| {
            let view = &req.view;
            !approval_is_current(
                &view.parsed_payload,
                &view.host_verification,
                &req.forwarding_keys,
                &view.forwarded_via_hosts,
                hosts,
                allow_legacy,
            )
        })
    }

    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    pub(super) fn cancel_handle(&mut self, handle: &str) {
        self.cancel_matching(|r, _| r.handle == handle);
    }

    pub fn cancel_transport(&mut self, transport: ArrivalTransport) -> Vec<String> {
        self.cancel_matching(|r, _| r.transport == transport)
    }

    pub fn cancel_for_pairing(&mut self, pairing_id: [u8; 16]) -> Vec<String> {
        self.cancel_matching(|r, _| r.pairing_id == pairing_id)
    }

    fn cancel_matching(
        &mut self,
        matches: impl Fn(&ImmutablePendingRequest, &[KnownHostEntry]) -> bool,
    ) -> Vec<String> {
        let handles: Vec<_> = self
            .pending_by_handle
            .values()
            .filter(|r| matches(r, &self.known_hosts))
            .map(|r| r.handle.clone())
            .collect();
        for h in &handles {
            if let Some(req) = self.pending_by_handle.remove(h) {
                self.handle_by_key.remove(&(req.pairing_id, req.request_id));
                self.tracker.finish_request(req.pairing_id, req.request_id);
                self.discarded_digests.push(req.req_digest);
            }
        }
        handles
    }

    pub fn expire_stale_with_views(&mut self, now_unix: u64) -> ExpiredRequests {
        let handles: Vec<String> = self
            .pending_by_handle
            .values()
            .filter(|r| now_unix > r.expires_at)
            .map(|r| r.handle.clone())
            .collect();
        let signs = handles
            .into_iter()
            .filter_map(|h| {
                let req = self.pending_by_handle.remove(&h)?;
                self.handle_by_key.remove(&(req.pairing_id, req.request_id));
                self.tracker.finish_request(req.pairing_id, req.request_id);
                self.discarded_digests.push(req.req_digest);
                Some(ExpiredSignRequest {
                    view: req.view,
                    protection_tier: req.protection_tier,
                })
            })
            .collect();
        let imports = self.cancel_imports_matching(|_, entry| match &entry.grant {
            Some(g) => now_unix >= g.expires_at,
            None => now_unix >= entry.expires_at,
        });
        self.tracker.prune_expired(now_unix);
        ExpiredRequests { signs, imports }
    }
}

pub const MAX_UI_DISPLAY_CHARS: usize = 64;
pub const MAX_QUICK_APPROVE_USERNAME_CHARS: usize = 32;
pub const MAX_FORMATTED_AUTH_FIELD_BYTES: usize = 2048;
pub const MAX_PROMPT_TITLE_CHARS: usize = 160;
pub const MAX_PROMPT_TITLE_BYTES: usize = 512;
pub const MAX_PROMPT_BODY_CHARS: usize = 384;
pub const MAX_PROMPT_BODY_BYTES: usize = 1024;
pub const MAX_REJECTION_REASON_CHARS: usize = 200;
pub const MAX_REJECTION_REASON_BYTES: usize = 512;

pub fn is_dangerous_display_char(ch: char) -> bool {
    use icu_properties::props::{DefaultIgnorableCodePoint, GeneralCategory};
    use icu_properties::{CodePointMapData, CodePointSetData};

    if ch == '\u{2800}' {
        return true;
    }
    let cat = CodePointMapData::<GeneralCategory>::new().get(ch);
    matches!(
        cat,
        GeneralCategory::Control
            | GeneralCategory::Format
            | GeneralCategory::LineSeparator
            | GeneralCategory::ParagraphSeparator
    ) || (ch != ' ' && cat == GeneralCategory::SpaceSeparator)
        || CodePointSetData::new::<DefaultIgnorableCodePoint>().contains(ch)
}

/// Lossless, injective display formatter for security-sensitive authorization fields
/// (`username`, `namespace`, `hash_algorithm`, certificate `principals`, `cert_key_id`,
/// `critical_options`, `extensions`).
///
/// Escapes `\` as `\\` and every control/invisible/BiDi/non-ASCII-space character as
/// `\u{XXXX}` (uppercase hex). Inputs whose escaped form exceeds
/// `MAX_FORMATTED_AUTH_FIELD_BYTES` are capped with a SHA-256 tag of the raw input so
/// distinct oversized values stay bounded and distinguishable.
pub fn format_auth_field_lossless(s: &str) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;

    let mut out = String::with_capacity(s.len().min(MAX_FORMATTED_AUTH_FIELD_BYTES));
    let mut esc = String::new();
    let mut overflowed = false;
    for ch in s.chars() {
        let mut buf = [0u8; 4];
        let piece: &str = if ch == '\\' {
            "\\\\"
        } else if is_dangerous_display_char(ch) {
            esc.clear();
            let _ = write!(esc, "\\u{{{:04X}}}", ch as u32);
            &esc
        } else {
            ch.encode_utf8(&mut buf)
        };
        if out.len() + piece.len() > MAX_FORMATTED_AUTH_FIELD_BYTES {
            overflowed = true;
            break;
        }
        out.push_str(piece);
    }
    if overflowed {
        let digest = Sha256::digest(s.as_bytes());
        let suffix = format!("… [truncated, sha256:{}]", hex::encode(&digest[..8]));
        let limit = MAX_FORMATTED_AUTH_FIELD_BYTES.saturating_sub(suffix.len());
        let mut cut = out.len().min(limit);
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        out.push_str(&suffix);
    }
    out
}

fn username_allows_quick_approve(raw_username: &str) -> bool {
    (1..=MAX_QUICK_APPROVE_USERNAME_CHARS).contains(&raw_username.len())
        && raw_username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Sanitize peer-supplied strings before displaying them in approval UI, Android notifications,
/// `BiometricPrompt`, or pairing previews.
///
/// Replaces control characters (`\r`, `\n`, `\t`, C0/C1, DEL), zero-width characters, and
/// Unicode BiDi override/isolate controls with `\u{FFFD}`, and truncates past `max_chars` with `…`
/// so attackers cannot spoof `user@host`, inject fake lines, or push security warnings off-screen.
pub fn sanitize_ui_display_str(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_chars.saturating_mul(4)));
    let mut truncated = false;
    for (count, ch) in s.chars().enumerate() {
        if count >= max_chars {
            truncated = true;
            break;
        }
        if is_dangerous_display_char(ch) {
            out.push('\u{FFFD}');
        } else {
            out.push(ch);
        }
    }
    if truncated {
        out.push('…');
    }
    out
}

/// Sanitize and strictly cap a display string to both `max_chars` and `max_bytes`,
/// including the trailing `…` when truncated.
pub fn sanitize_ui_display_bounded(s: &str, max_chars: usize, max_bytes: usize) -> String {
    if max_chars == 0 || max_bytes == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(s.len().min(max_bytes));
    let mut chars = 0usize;
    let mut truncated = false;
    for ch in s.chars() {
        let mapped = if is_dangerous_display_char(ch) {
            '\u{FFFD}'
        } else {
            ch
        };
        if chars >= max_chars || out.len() + mapped.len_utf8() > max_bytes {
            truncated = true;
            break;
        }
        out.push(mapped);
        chars += 1;
    }
    if truncated && max_bytes >= '…'.len_utf8() {
        while chars + 1 > max_chars || out.len() + '…'.len_utf8() > max_bytes {
            if out.pop().is_none() {
                break;
            }
            chars -= 1;
        }
        out.push('…');
    }
    out
}

pub fn validate_display_label(
    raw: &str,
    field_name: &str,
) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{field_name} cannot be empty"));
    }
    if trimmed.chars().count() > MAX_UI_DISPLAY_CHARS {
        return Err(format!(
            "{field_name} must be {MAX_UI_DISPLAY_CHARS} characters or fewer"
        ));
    }
    if trimmed.chars().any(is_dangerous_display_char) {
        return Err(format!(
            "{field_name} must not contain control or invisible formatting characters"
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_host_key_fingerprint(fp: &str) -> std::result::Result<String, String> {
    let trimmed = fp.trim();
    let Some(b64) = trimmed.strip_prefix("SHA256:") else {
        return Err("Host key fingerprint must start with SHA256:".into());
    };
    if b64.len() != 43 {
        return Err("Host key fingerprint has invalid length".into());
    }
    let decoded = STANDARD_NO_PAD
        .decode(b64)
        .map_err(|_| "Host key fingerprint is not valid base64".to_string())?;
    if decoded.len() != 32 || STANDARD_NO_PAD.encode(&decoded) != b64 {
        return Err("Host key fingerprint must be a canonical 32-byte SHA-256 digest".into());
    }
    Ok(trimmed.to_string())
}

pub fn validate_host_key_algorithm(alg: Option<String>) -> std::result::Result<String, String> {
    let Some(raw) = alg else {
        return Ok(String::new());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'@' | b'_'))
    {
        return Err("Host key algorithm contains invalid characters".into());
    }
    Ok(trimmed.to_string())
}

fn format_parsed_payload_for_display(parsed: ParsedSignPayload) -> ParsedSignPayload {
    match parsed {
        ParsedSignPayload::UserAuth(mut ua) => {
            ua.username = format_auth_field_lossless(&ua.username);
            ParsedSignPayload::UserAuth(ua)
        }
        ParsedSignPayload::SshSig(mut s) => {
            s.namespace = format_auth_field_lossless(&s.namespace);
            s.hash_algorithm = format_auth_field_lossless(&s.hash_algorithm);
            ParsedSignPayload::SshSig(s)
        }
    }
}

pub fn normalize_host(host: &str) -> String {
    let mut s = host.trim();
    loop {
        let next = s.trim_end_matches('.').trim();
        if next.len() == s.len() {
            break;
        }
        s = next;
    }
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

/// Restrict server names to printable ASCII (1..=64 chars) to block Unicode homoglyphs,
/// zero-width characters, bidirectional overrides, and control sequences.
pub fn validate_server_name(raw: &str) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || normalize_host(trimmed).is_empty() {
        return Err("Server name cannot be empty".to_string());
    }
    if trimmed.len() > 64 {
        return Err("Server name must be 64 characters or fewer".to_string());
    }
    if !trimmed.chars().all(|c| (' '..='~').contains(&c)) {
        return Err("Server name must use printable ASCII characters only".to_string());
    }
    Ok(trimmed.to_string())
}

/// Verify the server host key against `known_hosts` (keyed by `host_key_fingerprint`).
///
/// Requires both hostbound userauth and a matching `session-bind@openssh.com` proof for
/// `KnownHostMatch` / `VerifiedNewHost`. Non-hostbound `"publickey"` is rejected on forwarded
/// agent requests (a compromised jump host could otherwise sign a victim `session_id` via
/// `session-bind`) and gated by `allow_unverified_public_key` on direct connections.
pub fn verify_host_for_payload(
    parsed: &ParsedSignPayload,
    req: &SignRequestPayload,
    key: &PublicKeySummary,
    known_hosts: &[KnownHostEntry],
    allow_unverified_public_key: bool,
) -> Result<HostVerificationSummary> {
    let reported_host = req
        .unverified_context
        .target_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_ui_display_str(s, MAX_UI_DISPLAY_CHARS));

    match parsed {
        ParsedSignPayload::UserAuth(ua) => {
            if !key.matches_userauth(
                &req.key_blob,
                &ua.public_key_blob,
                &ua.algorithm,
                passhkey_protocol::unix_now(),
            ) {
                bail!("SSH_MSG_USERAUTH_REQUEST embedded public key does not match requested key");
            }

            let Some(ref hb_blob) = ua.hostbound_server_key_blob else {
                // Always validate any attached session_bind proof so forged proofs fail closed.
                let verified_sb = req
                    .session_bind
                    .as_ref()
                    .map(|proof| verify_session_bind(proof, &ua.session_id, None))
                    .transpose()?;

                if is_forwarded_request(req) {
                    bail!(
                        "rejected forwarded-agent SSH login without host-bound publickey authentication (publickey-hostbound-v00@openssh.com required over ssh -A)"
                    );
                }

                if !allow_unverified_public_key {
                    bail!(
                        "rejected legacy SSH login without host-bound publickey authentication (enable in Settings to allow)"
                    );
                }

                return Ok(match verified_sb {
                    Some(v) => HostVerificationSummary::UnverifiedNonHostbound {
                        reported_host,
                        session_bind_host_key_fingerprint: v.host_key_fingerprint,
                        session_bind_host_key_algorithm: v.host_key_algorithm,
                    },
                    None => HostVerificationSummary::UnverifiedAbsentProof { reported_host },
                });
            };

            let Some(ref proof) = req.session_bind else {
                let pk = SshPublicKey::from_ssh_blob(hb_blob)?;
                if !allow_unverified_public_key {
                    bail!(
                        "rejected SSH login without session-bind proof (enable unverified SSH logins in Settings to allow)"
                    );
                }
                let host_key_fingerprint = pk.fingerprint_sha256();
                let host_key_algorithm = pk.algorithm_name().to_string();
                let known_host =
                    known_host_by_fp(known_hosts, &host_key_fingerprint).map(str::to_owned);
                return Ok(HostVerificationSummary::HostboundWithoutSessionProof {
                    known_host,
                    reported_host,
                    host_key_fingerprint,
                    host_key_algorithm,
                });
            };

            let VerifiedSessionBind {
                host_key_fingerprint,
                host_key_algorithm,
                is_forwarding_reported_by_client,
                ..
            } = verify_session_bind(proof, &ua.session_id, Some(hb_blob.as_slice()))?;

            if let Some(host) = known_host_by_fp(known_hosts, &host_key_fingerprint) {
                return Ok(HostVerificationSummary::KnownHostMatch {
                    host: host.to_owned(),
                    host_key_fingerprint,
                    host_key_algorithm,
                    is_forwarding_reported_by_client,
                });
            }

            let default_name = req
                .unverified_context
                .target_host
                .as_deref()
                .and_then(|s| validate_server_name(s).ok());
            let existing_fingerprint_for_default_name = default_name
                .as_deref()
                .and_then(|name| fingerprint_for_host_name(known_hosts, name))
                .map(str::to_owned);

            Ok(HostVerificationSummary::VerifiedNewHost {
                default_name,
                existing_fingerprint_for_default_name,
                host_key_fingerprint,
                host_key_algorithm,
                is_forwarding_reported_by_client,
            })
        }
        ParsedSignPayload::SshSig(_) => {
            Ok(HostVerificationSummary::UnverifiedAbsentProof { reported_host })
        }
    }
}

/// Derive `(title, body, allow_quick_approve)` for Android notifications.
/// Callers must pass already-sanitized display fields (`commit_prepared_sign_request`).
/// `allow_quick_approve` is ALWAYS `false` for unknown/new hosts, unverified legacy `publickey`
/// requests, `SSHSIG` requests, and any request arriving through a forwarded agent (`ssh -A`).
fn derive_notification_text(
    parsed: &ParsedSignPayload,
    host: &HostVerificationSummary,
    safe_desktop: &str,
    via_forwarded_agent: bool,
    safe_fwd_hosts: &[String],
) -> (String, String, bool) {
    let compact_desktop = sanitize_ui_display_bounded(safe_desktop, 40, 120);
    let fwd_suffix = if via_forwarded_agent {
        if safe_fwd_hosts.is_empty() {
            " via forwarded agent".to_string()
        } else {
            let hops = sanitize_ui_display_bounded(&safe_fwd_hosts.join(" → "), 48, 144);
            format!(" via forwarded agent ({hops})")
        }
    } else {
        String::new()
    };

    let (title, body, base_quick_approve) = match parsed {
        ParsedSignPayload::UserAuth(ua) => {
            let safe_user = sanitize_ui_display_bounded(&ua.username, 64, 192);
            match host {
                HostVerificationSummary::KnownHostMatch { host, .. } => (
                    format!("ssh from {compact_desktop}{fwd_suffix}"),
                    format!("to {safe_user}@{host}"),
                    true,
                ),
                HostVerificationSummary::VerifiedNewHost {
                    default_name,
                    existing_fingerprint_for_default_name,
                    host_key_fingerprint,
                    ..
                } => {
                    if let (Some(name), Some(_)) =
                        (default_name, existing_fingerprint_for_default_name)
                    {
                        let title_name = sanitize_ui_display_bounded(name, 32, 64);
                        (
                            format!(
                                "NEW KEY for {title_name} (ssh from {compact_desktop}{fwd_suffix})"
                            ),
                            format!(
                                "to {safe_user}@{name} — unknown host key! Tap to inspect & name"
                            ),
                            false,
                        )
                    } else {
                        let target = match default_name {
                            Some(h) => format!("{safe_user}@{h}"),
                            None => {
                                format!("{safe_user}@{}", short_fingerprint(host_key_fingerprint))
                            }
                        };
                        (
                            format!("ssh from {compact_desktop}{fwd_suffix} (new server)"),
                            format!("to {target} — tap to name & approve"),
                            false,
                        )
                    }
                }
                HostVerificationSummary::HostboundWithoutSessionProof {
                    known_host,
                    host_key_fingerprint,
                    ..
                } => {
                    let target = match known_host {
                        Some(name) => format!("{safe_user}@{name}"),
                        None => format!("{safe_user}@{}", short_fingerprint(host_key_fingerprint)),
                    };
                    (
                        format!("ssh from {compact_desktop}{fwd_suffix} (no session proof)"),
                        format!("bound to {target} — no session proof! Tap to review"),
                        false,
                    )
                }
                HostVerificationSummary::UnverifiedNonHostbound { .. } => (
                    format!("ssh from {compact_desktop}{fwd_suffix} (not host-bound)"),
                    format!(
                        "to {safe_user} — signature is NOT bound to destination host! Tap to review"
                    ),
                    false,
                ),
                HostVerificationSummary::UnverifiedAbsentProof { .. } => (
                    format!("ssh from {compact_desktop}{fwd_suffix} (unverified)"),
                    format!("to {safe_user} — no server host key! Tap to review"),
                    false,
                ),
            }
        }
        ParsedSignPayload::SshSig(s) => {
            let ns = sanitize_ui_display_bounded(&s.namespace, 64, 192);
            let hash_alg = sanitize_ui_display_bounded(&s.hash_algorithm, 32, 64);
            (
                format!("sshsig from {compact_desktop}{fwd_suffix}"),
                format!("sign {ns} ({hash_alg}) — tap to review"),
                false,
            )
        }
    };

    (title, body, base_quick_approve && !via_forwarded_agent)
}

fn derive_biometric_prompt(
    parsed: &ParsedSignPayload,
    host: &HostVerificationSummary,
    safe_desktop: &str,
    via_forwarded_agent: bool,
    safe_fwd_hosts: &[String],
) -> (String, String) {
    let compact_desktop = sanitize_ui_display_bounded(safe_desktop, 40, 120);
    let fwd = if via_forwarded_agent {
        if safe_fwd_hosts.is_empty() {
            " [forwarded agent]".to_string()
        } else {
            let hops = sanitize_ui_display_bounded(&safe_fwd_hosts.join(" → "), 48, 144);
            format!(" [forwarded via {hops}]")
        }
    } else {
        String::new()
    };

    match parsed {
        ParsedSignPayload::UserAuth(ua) => {
            let safe_user = sanitize_ui_display_bounded(&ua.username, 64, 192);
            let title = format!("SSH Login as {safe_user}");
            let sub = match host {
                HostVerificationSummary::KnownHostMatch { host, .. } => {
                    format!("Server: {host} via {compact_desktop}{fwd}")
                }
                HostVerificationSummary::VerifiedNewHost {
                    default_name,
                    host_key_fingerprint,
                    ..
                } => {
                    if let Some(h) = default_name {
                        format!(
                            "New server ({h}?) {host_key_fingerprint} via {compact_desktop}{fwd}"
                        )
                    } else {
                        format!("New server {host_key_fingerprint} via {compact_desktop}{fwd}")
                    }
                }
                HostVerificationSummary::HostboundWithoutSessionProof {
                    known_host,
                    host_key_fingerprint,
                    host_key_algorithm,
                    ..
                } => {
                    if let Some(name) = known_host {
                        format!(
                            "Bound to {name} ({host_key_algorithm} {host_key_fingerprint}, no session proof) via {compact_desktop}{fwd}"
                        )
                    } else {
                        format!(
                            "Bound to {host_key_algorithm} {host_key_fingerprint} (no session proof) via {compact_desktop}{fwd}"
                        )
                    }
                }
                HostVerificationSummary::UnverifiedNonHostbound { .. } => {
                    format!("Unverified legacy login (NOT host-bound) via {compact_desktop}{fwd}")
                }
                HostVerificationSummary::UnverifiedAbsentProof { .. } => {
                    format!("Unverified host (no host key binding) via {compact_desktop}{fwd}")
                }
            };
            (title, sub)
        }
        ParsedSignPayload::SshSig(s) => {
            let ns = sanitize_ui_display_bounded(&s.namespace, 64, 192);
            let hash_alg = sanitize_ui_display_bounded(&s.hash_algorithm, 32, 64);
            (
                format!("Sign with SSH key ({ns})"),
                format!("Requested by {compact_desktop} ({hash_alg}){fwd}"),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use passhkey_crypto::identity::DeviceIdentityKeyPair;
    use passhkey_crypto::keys::{
        BiometricAuthPolicy, HardwareSecurityLevel, ProtectionTier, SoftwareKeyPair,
        SshKeyAlgorithm,
    };
    use passhkey_crypto::ssh_request::SessionBindProof;
    use passhkey_crypto::ssh_wire::SshWriter;
    use passhkey_protocol::types::{InnerPayload, MsgType};

    // These tests exercise the policy/lifecycle boundary after TLS authentication.
    fn sign_request(
        pairing_id: [u8; 16],
        request_id: [u8; 16],
        created_at: u64,
        expires_at: u64,
        payload: SignRequestPayload,
    ) -> InnerEnvelope {
        InnerEnvelope {
            msg_type: MsgType::SignRequest,
            pairing_id,
            msg_id: request_id,
            request_id,
            created_at,
            expires_at,
            reply_handle: Some([0x44; 16]),
            req_digest: None,
            payload: InnerPayload::SignRequest(payload),
        }
    }

    #[test]
    fn wrapping_grant_outlives_prepare_but_remains_scoped_and_one_use() {
        let mut requests = PhoneRequestManager::new();
        let pairing = [1; 16];
        let id = [2; 16];
        assert!(requests.tracker.consume_import(pairing, id, 160, 100));
        let handle = requests.register_pending_import(
            pairing,
            id,
            [1; 64],
            ArrivalTransport::Relay,
            PendingImportKind::PrivateKey,
            160,
            None,
        );
        requests
            .retain_wrapping_grant(&handle, "wrapped".into(), vec![0xAB; 16], true, 160)
            .unwrap();
        requests.finish_pending_import(pairing, id);
        assert!(!requests.import_claim_valid(pairing, &id));
        let mut revoked = requests.clone();
        assert!(revoked.cancel_imports_for_pairing([3; 16]).is_empty());
        let cancelled = revoked.cancel_imports_for_pairing(pairing);
        assert_eq!(cancelled[0].handle, handle);
        assert_eq!(cancelled[0].alias.as_deref(), Some("wrapped"));
        assert!(
            revoked
                .begin_wrapped_install(pairing, "wrapped", 101)
                .is_err()
        );
        let mut expired = requests.clone();
        let exp = expired.expire_stale_with_views(160);
        assert_eq!(exp.imports.len(), 1);
        assert_eq!(exp.imports[0].alias.as_deref(), Some("wrapped"));
        assert!(
            expired
                .cancel_transport_imports(ArrivalTransport::Relay)
                .is_empty()
        );
        assert!(
            requests
                .begin_wrapped_install([3; 16], "wrapped", 101)
                .is_err()
        );
        assert!(
            requests
                .begin_wrapped_install(pairing, "other", 101)
                .is_err()
        );
        assert_eq!(
            requests
                .begin_wrapped_install(pairing, "wrapped", 101)
                .unwrap(),
            (handle.clone(), vec![0xAB; 16], true)
        );
        assert!(
            requests
                .begin_wrapped_install(pairing, "wrapped", 101)
                .is_err()
        );
        let mut installing = requests.clone();
        assert_eq!(
            installing.cancel_transport_imports(ArrivalTransport::Relay)[0].handle,
            handle
        );
        assert!(!installing.finish_wrapped_install(&handle));
        assert!(requests.finish_wrapped_install(&handle));
        assert!(requests.cancel_imports_for_pairing(pairing).is_empty());
    }

    enum Interruption {
        KeyDeletedBeforeBegin,
        AgentCancelled,
        CertificateRemoved,
        PopupDismissed,
        ExplicitDenial,
    }

    #[test]
    fn missing_key_rolls_back_authorization_and_logs_failure() {
        check_interrupted_authorization(Interruption::KeyDeletedBeforeBegin);
    }

    #[test]
    fn cancel_during_authorizing_prevents_signature_publication() {
        check_interrupted_authorization(Interruption::AgentCancelled);
    }

    #[test]
    fn removing_embedded_certificate_during_authorization_discards_signature() {
        check_interrupted_authorization(Interruption::CertificateRemoved);
    }

    #[test]
    fn explicit_denial_during_authorization_discards_late_signature() {
        check_interrupted_authorization(Interruption::ExplicitDenial);
    }

    #[test]
    fn leaving_the_popup_allows_retry_but_rejects_a_late_signature() {
        check_interrupted_authorization(Interruption::PopupDismissed);
    }

    fn check_interrupted_authorization(interruption: Interruption) {
        use ssh_key::{PrivateKey, PublicKey, certificate::Builder, private::Ed25519Keypair};

        let use_certificate = matches!(interruption, Interruption::CertificateRemoved);
        let now = 1_800_000_000u64;
        let expires = now + 60;
        let pairing_id = [0x11u8; 16];
        let req_id = [0x22u8; 16];

        let agent_id = DeviceIdentityKeyPair::generate().unwrap();

        let host_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let host_pk = host_kp.public_key().unwrap();
        let user_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::MlDsa44Ed25519).unwrap();
        let user_pk = user_kp.public_key().unwrap();

        let mut local_key = PublicKeySummary {
            certificates: Vec::new(),
            key_id: "k1".into(),
            label: "primary".into(),
            algorithm: SshKeyAlgorithm::MlDsa44Ed25519,
            ssh_public_key_blob: user_pk.to_ssh_blob(),
            fingerprint_sha256: user_pk.fingerprint_sha256(),
            protection_tier: ProtectionTier::HardwareSealedSoftwareKey,
            security_level: HardwareSecurityLevel::StrongBox,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        };

        // Build real OpenSSH `publickey-hostbound-v00@openssh.com` payload + session-bind proof!
        let session_id = b"session-id-1234567890abcdef";
        let mut w = SshWriter::new();
        w.write_bytes(session_id);
        w.write_u8(50);
        w.write_str("jmgao");
        w.write_str("ssh-connection");
        w.write_str("publickey-hostbound-v00@openssh.com");
        w.write_bool(true);
        let ca = PrivateKey::new(Ed25519Keypair::from_seed(&[3; 32]).into(), "").unwrap();
        let subject = PublicKey::from_bytes(&user_pk.to_ssh_blob()).unwrap();
        let mut cert = Builder::new(vec![1; 32], subject.key_data().clone(), 1, u64::MAX).unwrap();
        cert.valid_principal("jmgao").unwrap();
        let cert = passhkey_crypto::openssh::UserCertificate::parse(
            &cert.sign(&ca).unwrap().to_openssh().unwrap(),
        )
        .unwrap();
        let issuer = cert.issuer().to_owned();
        if use_certificate {
            w.write_str(cert.algorithm());
            w.write_bytes(cert.blob());
        } else {
            w.write_str(user_pk.algorithm_name());
            w.write_bytes(&user_pk.to_ssh_blob());
        }
        // Both requests use a key with a certificate attached; only the certificate login
        // should display the CA.
        local_key.certificates.push(cert);
        w.write_bytes(&host_pk.to_ssh_blob());

        let proof = SessionBindProof {
            host_key_blob: host_pk.to_ssh_blob(),
            session_id: session_id.to_vec(),
            signature_blob: host_kp.sign_ssh(session_id).unwrap(),
            is_forwarding_reported: true,
        };

        let sign_env = sign_request(
            pairing_id,
            req_id,
            now,
            expires,
            SignRequestPayload {
                key_blob: user_pk.to_ssh_blob(),
                ssh_data: w.into_bytes(),
                flags: 0,
                session_bind: Some(proof),
                forwarding_binds: Vec::new(),
                desktop_hostname: "atlas".into(),
                unverified_context: Default::default(),
            },
        );

        let mut mgr = PhoneRequestManager::new();
        mgr.upsert_known_host(KnownHostEntry {
            host: "prod-bastion".into(),
            host_key_fingerprint: host_pk.fingerprint_sha256(),
            host_key_algorithm: host_pk.algorithm_name().into(),
            first_seen_at: now,
        })
        .unwrap();

        let view = mgr
            .ingest_sign_request(
                &sign_env,
                pairing_id,
                std::slice::from_ref(&local_key),
                false,
                now,
            )
            .unwrap()
            .expect("prompt shown");

        assert!(matches!(
            view.host_verification,
            HostVerificationSummary::KnownHostMatch {
                ref host,
                is_forwarding_reported_by_client: true,
                ..
            } if host == "prod-bastion"
        ));

        let approval_json = serde_json::to_value(&view).unwrap();
        assert_eq!(
            approval_json["certificateCaFingerprint"].as_str(),
            use_certificate.then_some(issuer.as_str())
        );
        let expected_key_tag = format!(
            "Key: primary ({})",
            short_fingerprint_ellipsis(&local_key.fingerprint_sha256)
        );
        assert!(view.derived_prompt_subtitle.contains(&expected_key_tag));
        assert!(view.notification_body.contains(&expected_key_tag));
        let expected_ca_tag = format!("CA {}", short_fingerprint_ellipsis(&issuer));
        assert_eq!(
            view.derived_prompt_subtitle.contains(&expected_ca_tag),
            use_certificate
        );
        assert_eq!(
            view.notification_body.contains(&expected_ca_tag),
            use_certificate
        );

        if matches!(interruption, Interruption::KeyDeletedBeforeBegin) {
            use crate::storage::{ActivityKind, PersistedPairedDesktop};
            let dir =
                std::env::temp_dir().join(format!("passhkey_failed_begin_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let path = crate::storage::default_mobile_state_path(&dir);
            let mut st = crate::MobileAppState::load_or_create(path.clone()).unwrap();
            st.persisted.paired_desktops.push(PersistedPairedDesktop {
                pairing_id,
                pair_transcript_hash: vec![0; 64],
                hostname: "atlas".into(),
                agent_id_pk: agent_id.public_key().unwrap(),
                wake: None,
                last_used_at: None,
                psk: passhkey_protocol::pairing::PairingPsk::from_bytes([1; 48]),
                invitation_id: [7; 16],
            });
            st.persisted.settings.ble_server_enabled = true;
            st.requests = mgr;
            let err = st
                .begin_sign_approval(&view.request_handle, now)
                .unwrap_err();
            assert!(err.contains("key no longer exists"));
            // No outstanding Authorizing state remains after the error.
            st.requests
                .begin_authorizing(&view.request_handle, &[pairing_id], now)
                .unwrap();
            assert!(
                st.finish_sign_approval(&view.request_handle, None, None)
                    .is_err()
            );
            assert!(st.requests.authorizing(&view.request_handle).is_none());
            let saved = crate::MobileAppState::load_or_create(path).unwrap();
            assert_eq!(saved.persisted.activity[0].kind, ActivityKind::SignFailed);
            assert!(
                saved.persisted.activity[0]
                    .subtitle
                    .contains("key no longer exists")
            );
            let _ = std::fs::remove_dir_all(dir);
            return;
        }

        let mut local_key = StoredMobileKey {
            summary: local_key,
            authorized_key_line: String::new(),
            sealed_seed_b64: None,
        };

        // 1. User taps Approve -> enters Authorizing state (biometrics in progress).
        let _auth_snap = mgr
            .begin_authorizing(&view.request_handle, &[pairing_id], now)
            .unwrap();

        if use_certificate {
            local_key.summary.certificates.clear(); // raw identity still exists
            let err = mgr
                .commit_authorizing(&view.request_handle, &[pairing_id], &[local_key], now + 2)
                .unwrap_err();
            assert!(err.to_string().contains("certificate removed or expired"));
            return;
        }

        if matches!(interruption, Interruption::PopupDismissed) {
            let handle = &view.request_handle;
            assert!(mgr.revert_authorizing(handle));
            assert!(
                mgr.commit_authorizing(
                    handle,
                    &[pairing_id],
                    std::slice::from_ref(&local_key),
                    now + 1
                )
                .is_err()
            );
            assert!(mgr.pending_view_by_handle(handle, now + 1).is_some());
            assert!(
                mgr.begin_authorizing(handle, &[pairing_id], now + 2)
                    .is_ok()
            );
            return;
        }

        if matches!(interruption, Interruption::ExplicitDenial) {
            let denied = mgr.deny_pending(&view.request_handle, now + 1).unwrap();
            assert_eq!(denied.request_id, req_id);
            assert!(mgr.deny_pending(&view.request_handle, now + 1).is_err());
            assert!(
                mgr.commit_authorizing(&view.request_handle, &[pairing_id], &[local_key], now + 2)
                    .is_err()
            );
            return;
        }

        // 2. Mismatched digest must not cancel; matching digest cancels WHILE biometrics is open!
        let cancel_payload = CancelRequestPayload {
            target_request_id: req_id,
            reason: "client_disconnected".into(),
        };
        assert_eq!(
            mgr.commit_cancel_request(pairing_id, &cancel_payload, &[0xFF; 64]),
            (None, false)
        );
        let (dismissed, _) = mgr.commit_cancel_request(pairing_id, &cancel_payload, &[0; 64]);
        assert_eq!(dismissed.as_deref(), Some(view.request_handle.as_str()));

        // 3. Even if biometric callback fires late, commit_authorizing MUST reject & discard!
        assert!(
            mgr.commit_authorizing(&view.request_handle, &[pairing_id], &[], now + 2)
                .is_err()
        );
    }

    #[test]
    fn plain_publickey_rejected_by_default_and_no_quick_approve_when_opted_in() {
        let now = 1_800_000_000u64;
        let expires = now + 60;
        let pairing_id = [0x11u8; 16];
        let user_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let user_pk = user_kp.public_key().unwrap();
        let local_key = PublicKeySummary {
            certificates: Vec::new(),
            key_id: "k1".into(),
            label: "primary".into(),
            algorithm: SshKeyAlgorithm::Ed25519,
            ssh_public_key_blob: user_pk.to_ssh_blob(),
            fingerprint_sha256: user_pk.fingerprint_sha256(),
            protection_tier: ProtectionTier::HardwareSealedSoftwareKey,
            security_level: HardwareSecurityLevel::StrongBox,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        };

        let mut w = SshWriter::new();
        w.write_bytes(b"session-id-plain");
        w.write_u8(50);
        w.write_str("jmgao");
        w.write_str("ssh-connection");
        w.write_str("publickey");
        w.write_bool(true);
        w.write_str(user_pk.algorithm_name());
        w.write_bytes(&user_pk.to_ssh_blob());
        let plain_bytes = w.into_bytes();

        let make_env = |req_id: [u8; 16]| {
            sign_request(
                pairing_id,
                req_id,
                now,
                expires,
                SignRequestPayload {
                    key_blob: user_pk.to_ssh_blob(),
                    ssh_data: plain_bytes.clone(),
                    flags: 0,
                    session_bind: None,
                    forwarding_binds: Vec::new(),
                    desktop_hostname: "atlas".into(),
                    unverified_context: Default::default(),
                },
            )
        };

        let mut mgr = PhoneRequestManager::new();
        let err = mgr.ingest_sign_request(
            &make_env([0x21u8; 16]),
            pairing_id,
            std::slice::from_ref(&local_key),
            false,
            now,
        );
        assert!(err.is_err(), "plain publickey must be rejected by default");

        let view = mgr
            .ingest_sign_request(&make_env([0x22u8; 16]), pairing_id, &[local_key], true, now)
            .unwrap()
            .expect("prompt shown when opted in");
        assert!(matches!(
            view.host_verification,
            HostVerificationSummary::UnverifiedAbsentProof { .. }
        ));
        assert!(
            !view.allow_quick_approve,
            "quick-approve must be disabled for unverified plain publickey"
        );
        assert!(mgr.cancel_stale_approvals(true).is_empty());
        assert_eq!(
            mgr.cancel_stale_approvals(false),
            std::slice::from_ref(&view.request_handle)
        );
        assert!(
            mgr.begin_authorizing(&view.request_handle, &[pairing_id], now)
                .is_err()
        );
    }

    #[test]
    fn hostbound_publickey_without_session_bind_and_forwarding_binds_work() {
        let now = 1_800_000_000u64;
        let expires = now + 60;
        let pairing_id = [0x12u8; 16];
        let user_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let user_pk = user_kp.public_key().unwrap();
        let target_host_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let target_host_pk = target_host_kp.public_key().unwrap();
        let jump_host_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let jump_host_pk = jump_host_kp.public_key().unwrap();

        let local_key = PublicKeySummary {
            certificates: Vec::new(),
            key_id: "k1".into(),
            label: "primary".into(),
            algorithm: SshKeyAlgorithm::Ed25519,
            ssh_public_key_blob: user_pk.to_ssh_blob(),
            fingerprint_sha256: user_pk.fingerprint_sha256(),
            protection_tier: ProtectionTier::HardwareSealedSoftwareKey,
            security_level: HardwareSecurityLevel::StrongBox,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        };

        let mut mgr = PhoneRequestManager::new();
        mgr.upsert_known_host(KnownHostEntry {
            host: "prod-db".into(),
            host_key_fingerprint: target_host_pk.fingerprint_sha256(),
            host_key_algorithm: target_host_pk.algorithm_name().into(),
            first_seen_at: now,
        })
        .unwrap();
        mgr.upsert_known_host(KnownHostEntry {
            host: "jump-bastion".into(),
            host_key_fingerprint: jump_host_pk.fingerprint_sha256(),
            host_key_algorithm: jump_host_pk.algorithm_name().into(),
            first_seen_at: now,
        })
        .unwrap();

        let mut w = SshWriter::new();
        w.write_bytes(b"target-session-id");
        w.write_u8(50);
        w.write_str("jmgao");
        w.write_str("ssh-connection");
        w.write_str("publickey-hostbound-v00@openssh.com");
        w.write_bool(true);
        w.write_str(user_pk.algorithm_name());
        w.write_bytes(&user_pk.to_ssh_blob());
        w.write_bytes(&target_host_pk.to_ssh_blob());

        let jump_sid = b"jump-session-id";
        let fwd_proof = SessionBindProof {
            host_key_blob: jump_host_pk.to_ssh_blob(),
            session_id: jump_sid.to_vec(),
            signature_blob: jump_host_kp.sign_ssh(jump_sid).unwrap(),
            is_forwarding_reported: true,
        };

        let env = sign_request(
            pairing_id,
            [0x32u8; 16],
            now,
            expires,
            SignRequestPayload {
                key_blob: user_pk.to_ssh_blob(),
                ssh_data: w.into_bytes(),
                flags: 0,
                session_bind: None,
                forwarding_binds: vec![fwd_proof],
                desktop_hostname: "atlas".into(),
                unverified_context: Default::default(),
            },
        );

        assert!(
            mgr.ingest_sign_request(&env, pairing_id, std::slice::from_ref(&local_key), false, now)
                .is_err(),
            "hostbound userauth without session-bind must be rejected by default"
        );
        let view = mgr
            .ingest_sign_request(&env, pairing_id, &[local_key], true, now)
            .unwrap()
            .expect("prompt shown when opted in");

        assert!(matches!(
            view.host_verification,
            HostVerificationSummary::HostboundWithoutSessionProof {
                known_host: Some(ref host),
                ..
            } if host == "prod-db"
        ));
        assert!(
            view.derived_prompt_subtitle
                .contains(&target_host_pk.fingerprint_sha256())
        );
        assert!(
            view.derived_prompt_subtitle
                .contains(target_host_pk.algorithm_name())
        );
        assert!(view.via_forwarded_agent);
        assert_eq!(view.forwarded_via_hosts, vec!["jump-bastion".to_string()]);
        assert!(
            !view.allow_quick_approve,
            "quick-approve must be disabled when session proof is absent or via_forwarded_agent is true"
        );
        assert!(mgr.cancel_stale_approvals(true).is_empty());
        assert_eq!(
            mgr.cancel_stale_approvals(false),
            vec![view.request_handle]
        );
    }

    #[test]
    fn known_host_name_enforces_printable_ascii_and_uniqueness() {
        let mut mgr = PhoneRequestManager::new();
        mgr.upsert_known_host(KnownHostEntry {
            host: "prod-1".into(),
            host_key_fingerprint: "SHA256:aaa".into(),
            host_key_algorithm: "ssh-ed25519".into(),
            first_seen_at: 1,
        })
        .unwrap();

        // Duplicate name for a different host key fingerprint MUST be rejected.
        assert!(
            mgr.upsert_known_host(KnownHostEntry {
                host: "prod-1".into(),
                host_key_fingerprint: "SHA256:bbb".into(),
                host_key_algorithm: "ssh-ed25519".into(),
                first_seen_at: 2,
            })
            .is_err()
        );
        // Case-insensitive duplicate MUST also be rejected.
        assert!(
            mgr.upsert_known_host(KnownHostEntry {
                host: "PROD-1".into(),
                host_key_fingerprint: "SHA256:bbb".into(),
                host_key_algorithm: "ssh-ed25519".into(),
                first_seen_at: 2,
            })
            .is_err()
        );
        // Unicode homoglyph (Cyrillic 'а' U+0430) MUST be rejected.
        assert!(
            mgr.upsert_known_host(KnownHostEntry {
                host: "prod-\u{0430}".into(),
                host_key_fingerprint: "SHA256:ccc".into(),
                host_key_algorithm: "ssh-ed25519".into(),
                first_seen_at: 3,
            })
            .is_err()
        );
        // Control characters MUST be rejected.
        assert!(
            mgr.upsert_known_host(KnownHostEntry {
                host: "prod\n2".into(),
                host_key_fingerprint: "SHA256:ddd".into(),
                host_key_algorithm: "ssh-ed25519".into(),
                first_seen_at: 4,
            })
            .is_err()
        );
        // Renaming the SAME host key fingerprint to the same or a new valid ASCII name succeeds.
        mgr.upsert_known_host(KnownHostEntry {
            host: "prod-primary".into(),
            host_key_fingerprint: "SHA256:aaa".into(),
            host_key_algorithm: "ssh-ed25519".into(),
            first_seen_at: 5,
        })
        .unwrap();
    }

    #[test]
    fn security_f01_session_bind_with_non_hostbound_publickey_cannot_spoof_known_host() {
        let now = 1_800_000_000u64;
        let expires = now + 60;
        let pairing_id = [0x15u8; 16];
        let user_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let user_pk = user_kp.public_key().unwrap();
        let bastion_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let bastion_pk = bastion_kp.public_key().unwrap();

        let local_key = PublicKeySummary {
            certificates: Vec::new(),
            key_id: "k1".into(),
            label: "primary".into(),
            algorithm: SshKeyAlgorithm::Ed25519,
            ssh_public_key_blob: user_pk.to_ssh_blob(),
            fingerprint_sha256: user_pk.fingerprint_sha256(),
            protection_tier: ProtectionTier::HardwareSealedSoftwareKey,
            security_level: HardwareSecurityLevel::StrongBox,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        };

        let mut mgr = PhoneRequestManager::new();
        mgr.upsert_known_host(KnownHostEntry {
            host: "dev-bastion".into(),
            host_key_fingerprint: bastion_pk.fingerprint_sha256(),
            host_key_algorithm: bastion_pk.algorithm_name().into(),
            first_seen_at: now,
        })
        .unwrap();

        let victim_session_id = b"victim-prod-session-id";
        let mut w = SshWriter::new();
        w.write_bytes(victim_session_id);
        w.write_u8(50);
        w.write_str("root");
        w.write_str("ssh-connection");
        w.write_str("publickey"); // Non-hostbound!
        w.write_bool(true);
        w.write_str(user_pk.algorithm_name());
        w.write_bytes(&user_pk.to_ssh_blob());
        let plain_userauth = w.into_bytes();

        let forged_bind = SessionBindProof {
            host_key_blob: bastion_pk.to_ssh_blob(),
            session_id: victim_session_id.to_vec(),
            signature_blob: bastion_kp.sign_ssh(victim_session_id).unwrap(),
            is_forwarding_reported: false,
        };
        let jump_fwd_bind = SessionBindProof {
            host_key_blob: bastion_pk.to_ssh_blob(),
            session_id: b"jump-hop-sid".to_vec(),
            signature_blob: bastion_kp.sign_ssh(b"jump-hop-sid").unwrap(),
            is_forwarding_reported: true,
        };

        let make_env = |req_id: [u8; 16], forwarding_binds: Vec<SessionBindProof>| {
            sign_request(
                pairing_id,
                req_id,
                now,
                expires,
                SignRequestPayload {
                    key_blob: user_pk.to_ssh_blob(),
                    ssh_data: plain_userauth.clone(),
                    flags: 0,
                    session_bind: Some(forged_bind.clone()),
                    forwarding_binds,
                    desktop_hostname: "atlas".into(),
                    unverified_context: Default::default(),
                },
            )
        };

        assert!(
            mgr.ingest_sign_request(
                &make_env([0x61u8; 16], Vec::new()),
                pairing_id,
                std::slice::from_ref(&local_key),
                false,
                now,
            )
            .is_err()
        );

        assert!(
            mgr.ingest_sign_request(
                &make_env([0x62u8; 16], vec![jump_fwd_bind]),
                pairing_id,
                std::slice::from_ref(&local_key),
                true,
                now,
            )
            .is_err()
        );

        let view = mgr
            .ingest_sign_request(
                &make_env([0x63u8; 16], Vec::new()),
                pairing_id,
                &[local_key],
                true,
                now,
            )
            .unwrap()
            .expect("prompt shown");
        assert!(matches!(
            view.host_verification,
            HostVerificationSummary::UnverifiedNonHostbound { .. }
        ));
        assert!(!view.allow_quick_approve);
        assert!(view.notification_title.contains("not host-bound"));
    }

    #[test]
    fn security_f05_sanitizes_control_chars_bidi_and_overlong_ui_strings() {
        let evil = "admin\n\r\t\u{202E}toor\u{200B}\u{2067}x";
        let sanitized = sanitize_ui_display_str(evil, 64);
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\t'));
        assert!(!sanitized.contains('\u{202E}'));
        assert!(!sanitized.contains('\u{200B}'));
        assert!(!sanitized.contains('\u{2067}'));
        assert!(sanitized.contains('\u{FFFD}'));

        let long = "a".repeat(200);
        let trunc = sanitize_ui_display_str(&long, 64);
        assert_eq!(trunc.chars().count(), 65);
        assert!(trunc.ends_with('…'));
    }

    #[test]
    fn security_a02_requires_both_hostbound_and_session_proof_for_verified_host_and_quick_approve()
    {
        let now = 1_800_000_000u64;
        let expires = now + 60;
        let pairing_id = [0x22u8; 16];
        let user_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let user_pk = user_kp.public_key().unwrap();
        let prod_host_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let prod_host_pk = prod_host_kp.public_key().unwrap();
        let other_host_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let other_host_pk = other_host_kp.public_key().unwrap();

        let local_key = PublicKeySummary {
            certificates: Vec::new(),
            key_id: "k1".into(),
            label: "primary".into(),
            algorithm: SshKeyAlgorithm::Ed25519,
            ssh_public_key_blob: user_pk.to_ssh_blob(),
            fingerprint_sha256: user_pk.fingerprint_sha256(),
            protection_tier: ProtectionTier::HardwareSealedSoftwareKey,
            security_level: HardwareSecurityLevel::StrongBox,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        };

        let mut mgr = PhoneRequestManager::new();
        mgr.upsert_known_host(KnownHostEntry {
            host: "prod-db".into(),
            host_key_fingerprint: prod_host_pk.fingerprint_sha256(),
            host_key_algorithm: prod_host_pk.algorithm_name().into(),
            first_seen_at: now,
        })
        .unwrap();

        let sid = b"a02-session-id";
        let mut hb = SshWriter::new();
        hb.write_bytes(sid);
        hb.write_u8(50);
        hb.write_str("alice");
        hb.write_str("ssh-connection");
        hb.write_str("publickey-hostbound-v00@openssh.com");
        hb.write_bool(true);
        hb.write_str(user_pk.algorithm_name());
        hb.write_bytes(&user_pk.to_ssh_blob());
        hb.write_bytes(&prod_host_pk.to_ssh_blob());
        let hostbound_bytes = hb.into_bytes();

        let mut plain = SshWriter::new();
        plain.write_bytes(sid);
        plain.write_u8(50);
        plain.write_str("alice");
        plain.write_str("ssh-connection");
        plain.write_str("publickey");
        plain.write_bool(true);
        plain.write_str(user_pk.algorithm_name());
        plain.write_bytes(&user_pk.to_ssh_blob());
        let plain_bytes = plain.into_bytes();

        let prod_proof = SessionBindProof {
            host_key_blob: prod_host_pk.to_ssh_blob(),
            session_id: sid.to_vec(),
            signature_blob: prod_host_kp.sign_ssh(sid).unwrap(),
            is_forwarding_reported: false,
        };
        let other_proof = SessionBindProof {
            host_key_blob: other_host_pk.to_ssh_blob(),
            session_id: sid.to_vec(),
            signature_blob: other_host_kp.sign_ssh(sid).unwrap(),
            is_forwarding_reported: false,
        };

        let make_req =
            |req_id: [u8; 16], ssh_data: Vec<u8>, session_bind: Option<SessionBindProof>| {
                sign_request(
                    pairing_id,
                    req_id,
                    now,
                    expires,
                    SignRequestPayload {
                        key_blob: user_pk.to_ssh_blob(),
                        ssh_data,
                        flags: 0,
                        session_bind,
                        forwarding_binds: vec![],
                        desktop_hostname: "atlas".into(),
                        unverified_context: Default::default(),
                    },
                )
            };

        assert!(
            mgr.ingest_sign_request(
                &make_req([0x70u8; 16], hostbound_bytes.clone(), None),
                pairing_id,
                std::slice::from_ref(&local_key),
                false,
                now,
            )
            .is_err()
        );
        let hb_only = mgr
            .ingest_sign_request(
                &make_req([0x71u8; 16], hostbound_bytes.clone(), None),
                pairing_id,
                std::slice::from_ref(&local_key),
                true,
                now,
            )
            .unwrap()
            .expect("prompt shown when opted in");
        assert!(matches!(
            hb_only.host_verification,
            HostVerificationSummary::HostboundWithoutSessionProof {
                known_host: Some(ref h),
                ..
            } if h == "prod-db"
        ));
        assert!(!hb_only.allow_quick_approve);
        assert!(hb_only.notification_title.contains("no session proof"));
        assert!(hb_only.notification_body.contains("bound to alice@prod-db"));

        let proof_only = mgr
            .ingest_sign_request(
                &make_req([0x72u8; 16], plain_bytes, Some(prod_proof.clone())),
                pairing_id,
                std::slice::from_ref(&local_key),
                true,
                now,
            )
            .unwrap()
            .expect("prompt shown");
        assert!(matches!(
            proof_only.host_verification,
            HostVerificationSummary::UnverifiedNonHostbound { .. }
        ));
        assert!(!proof_only.allow_quick_approve);

        assert!(
            mgr.ingest_sign_request(
                &make_req([0x73u8; 16], hostbound_bytes.clone(), Some(other_proof)),
                pairing_id,
                std::slice::from_ref(&local_key),
                true,
                now,
            )
            .is_err()
        );

        let both_verified = mgr
            .ingest_sign_request(
                &make_req([0x74u8; 16], hostbound_bytes, Some(prod_proof)),
                pairing_id,
                &[local_key],
                false,
                now,
            )
            .unwrap()
            .expect("prompt shown");
        assert!(matches!(
            both_verified.host_verification,
            HostVerificationSummary::KnownHostMatch { ref host, .. } if host == "prod-db"
        ));
        assert!(both_verified.allow_quick_approve);
        let handle = &both_verified.request_handle;
        mgr.upsert_known_host(KnownHostEntry {
            host: "unrelated".into(),
            host_key_fingerprint: "SHA256:other".into(),
            host_key_algorithm: "ssh-ed25519".into(),
            first_seen_at: now,
        })
        .unwrap();
        assert!(mgr.cancel_stale_approvals(true).is_empty());
        mgr.begin_authorizing(handle, &[pairing_id], now).unwrap();
        let HostVerificationSummary::KnownHostMatch {
            host_key_fingerprint,
            ..
        } = &both_verified.host_verification
        else {
            unreachable!()
        };
        mgr.remove_known_host(host_key_fingerprint);
        assert!(mgr.cancel_stale_approvals(false).contains(handle));
        assert!(
            mgr.commit_authorizing(handle, &[pairing_id], &[], now)
                .is_err()
        );
    }

    fn build_sshsig_data(namespace: &str, hash_alg: &str, message_hash: &[u8]) -> Vec<u8> {
        let mut w = SshWriter::new();
        w.write_raw(b"SSHSIG");
        w.write_str(namespace);
        w.write_bytes(b"");
        w.write_str(hash_alg);
        w.write_bytes(message_hash);
        w.into_bytes()
    }

    #[test]
    fn sshsig_disables_quick_approve_and_distinguishes_digests_and_keys() {
        let now = 1_800_000_000u64;
        let pairing_id = [0x91u8; 16];
        let kp1 = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let pk1 = kp1.public_key().unwrap();
        let kp2 = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let pk2 = kp2.public_key().unwrap();

        let mk_summary = |id: &str, label: &str, pk: &SshPublicKey| PublicKeySummary {
            certificates: Vec::new(),
            key_id: id.into(),
            label: label.into(),
            algorithm: SshKeyAlgorithm::Ed25519,
            ssh_public_key_blob: pk.to_ssh_blob(),
            fingerprint_sha256: pk.fingerprint_sha256(),
            protection_tier: ProtectionTier::HardwareSigningKey,
            security_level: HardwareSecurityLevel::StrongBox,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        };
        let keys = vec![
            mk_summary("k_one", "work", &pk1),
            mk_summary("k_two", "personal", &pk2),
        ];

        let mut mgr = PhoneRequestManager::new();
        let digest_a = [0x11u8; 32];
        let digest_b = [0x22u8; 32];
        let make_sig_req = |seq: u128, key_blob: Vec<u8>, digest: &[u8]| {
            sign_request(
                pairing_id,
                seq.to_le_bytes(),
                now,
                now + 60,
                SignRequestPayload {
                    key_blob,
                    ssh_data: build_sshsig_data("git", "sha256", digest),
                    flags: 0,
                    session_bind: None,
                    forwarding_binds: Vec::new(),
                    desktop_hostname: "atlas".into(),
                    unverified_context: Default::default(),
                },
            )
        };

        let view_a1 = mgr
            .ingest_sign_request(
                &make_sig_req(1, pk1.to_ssh_blob(), &digest_a),
                pairing_id,
                &keys,
                false,
                now,
            )
            .unwrap()
            .expect("first sshsig prompt");
        let view_b1 = mgr
            .ingest_sign_request(
                &make_sig_req(2, pk1.to_ssh_blob(), &digest_b),
                pairing_id,
                &keys,
                false,
                now,
            )
            .unwrap()
            .expect("second sshsig prompt");
        let view_a2 = mgr
            .ingest_sign_request(
                &make_sig_req(3, pk2.to_ssh_blob(), &digest_a),
                pairing_id,
                &keys,
                false,
                now,
            )
            .unwrap()
            .expect("third sshsig prompt");

        assert!(!view_a1.allow_quick_approve);
        assert!(!view_b1.allow_quick_approve);
        assert!(!view_a2.allow_quick_approve);

        // Two different digests under the same namespace have distinct review digests.
        match (&view_a1.parsed_payload, &view_b1.parsed_payload) {
            (ParsedSignPayload::SshSig(a), ParsedSignPayload::SshSig(b)) => {
                assert_eq!(a.namespace, b.namespace);
                assert_ne!(a.message_hash, b.message_hash);
            }
            _ => panic!("expected SSHSIG payloads"),
        }
        // Two different keys for the same digest have distinct key IDs and fingerprints.
        assert_ne!(view_a1.key_id, view_a2.key_id);
        assert_ne!(view_a1.key_fingerprint, view_a2.key_fingerprint);
    }

    #[test]
    fn rsa_and_non_rsa_sign_flags_and_userauth_algorithm_validation() {
        use passhkey_crypto::keys::{SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512};

        let now = 1_800_000_000u64;
        let pairing_id = [0x92u8; 16];
        // Construct a syntactically valid 3072-bit RSA SSH public key (odd modulus, e=65537).
        let mut n = vec![0x80u8; 384];
        n[383] = 0x01;
        let rsa_pk = SshPublicKey::Rsa {
            e: vec![0x01, 0x00, 0x01],
            n,
        };
        let rsa_blob = rsa_pk.to_ssh_blob();
        let ed_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let ed_pk = ed_kp.public_key().unwrap();

        let keys = vec![
            PublicKeySummary {
                certificates: Vec::new(),
                key_id: "k_rsa".into(),
                label: "rsa".into(),
                algorithm: SshKeyAlgorithm::Rsa3072,
                ssh_public_key_blob: rsa_blob.clone(),
                fingerprint_sha256: rsa_pk.fingerprint_sha256(),
                protection_tier: ProtectionTier::HardwareSigningKey,
                security_level: HardwareSecurityLevel::StrongBox,
                auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
                invalidate_on_biometric_enrollment: false,
            },
            PublicKeySummary {
                certificates: Vec::new(),
                key_id: "k_ed".into(),
                label: "ed".into(),
                algorithm: SshKeyAlgorithm::Ed25519,
                ssh_public_key_blob: ed_pk.to_ssh_blob(),
                fingerprint_sha256: ed_pk.fingerprint_sha256(),
                protection_tier: ProtectionTier::HardwareSigningKey,
                security_level: HardwareSecurityLevel::StrongBox,
                auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
                invalidate_on_biometric_enrollment: false,
            },
        ];

        let userauth = |alg: &str, pk_blob: &[u8]| {
            let mut w = SshWriter::new();
            w.write_bytes(b"session-id-rsa-flags");
            w.write_u8(50);
            w.write_str("alice");
            w.write_str("ssh-connection");
            w.write_str("publickey");
            w.write_bool(true);
            w.write_str(alg);
            w.write_bytes(pk_blob);
            w.into_bytes()
        };

        let make_req = |seq: u128, key_blob: Vec<u8>, ssh_data: Vec<u8>, flags: u32| {
            sign_request(
                pairing_id,
                seq.to_le_bytes(),
                now,
                now + 60,
                SignRequestPayload {
                    key_blob,
                    ssh_data,
                    flags,
                    session_bind: None,
                    forwarding_binds: Vec::new(),
                    desktop_hostname: "atlas".into(),
                    unverified_context: Default::default(),
                },
            )
        };

        let mut mgr = PhoneRequestManager::new();
        // Legacy SHA-1 (0), dual-set (0x06), and unknown bits (0x84) must be rejected.
        for (seq, bad_flags) in [
            (1u128, 0u32),
            (2, SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512),
            (3, SSH_AGENT_RSA_SHA2_512 | 0x80),
        ] {
            let env = make_req(
                seq,
                rsa_blob.clone(),
                userauth("rsa-sha2-512", &rsa_blob),
                bad_flags,
            );
            assert!(mgr.ingest_sign_request(&env, pairing_id, &keys, true, now).is_err());
        }
        // Mismatched userauth algorithm vs RSA sign flags must be rejected.
        let mismatch = make_req(
            4,
            rsa_blob.clone(),
            userauth("rsa-sha2-512", &rsa_blob),
            SSH_AGENT_RSA_SHA2_256,
        );
        assert!(mgr.ingest_sign_request(&mismatch, pairing_id, &keys, true, now).is_err());

        // Matching RSA flags + userauth algorithm succeeds.
        let valid_256 = make_req(
            5,
            rsa_blob.clone(),
            userauth("rsa-sha2-256", &rsa_blob),
            SSH_AGENT_RSA_SHA2_256,
        );
        assert!(mgr.ingest_sign_request(&valid_256, pairing_id, &keys, true, now).is_ok());

        let valid_512 = make_req(
            6,
            rsa_blob.clone(),
            userauth("rsa-sha2-512", &rsa_blob),
            SSH_AGENT_RSA_SHA2_512,
        );
        assert!(mgr.ingest_sign_request(&valid_512, pairing_id, &keys, true, now).is_ok());

        // Non-zero flags for non-RSA keys must be rejected.
        let bad_ed_flags = make_req(
            7,
            ed_pk.to_ssh_blob(),
            userauth("ssh-ed25519", &ed_pk.to_ssh_blob()),
            SSH_AGENT_RSA_SHA2_256,
        );
        assert!(mgr.ingest_sign_request(&bad_ed_flags, pairing_id, &keys, true, now).is_err());
    }

    #[test]
    fn commit_prepared_sign_request_prunes_expired_entries() {
        let now = 1_800_000_000u64;
        let pairing_id = [0x93u8; 16];
        let kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let pk = kp.public_key().unwrap();
        let key = PublicKeySummary {
            certificates: Vec::new(),
            key_id: "k_prune".into(),
            label: "prune".into(),
            algorithm: SshKeyAlgorithm::Ed25519,
            ssh_public_key_blob: pk.to_ssh_blob(),
            fingerprint_sha256: pk.fingerprint_sha256(),
            protection_tier: ProtectionTier::HardwareSigningKey,
            security_level: HardwareSecurityLevel::StrongBox,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        };
        let mut mgr = PhoneRequestManager::new();
        let req1 = sign_request(
            pairing_id,
            1u128.to_le_bytes(),
            now,
            now + 10,
            SignRequestPayload {
                key_blob: pk.to_ssh_blob(),
                ssh_data: build_sshsig_data("git", "sha256", &[1u8; 32]),
                flags: 0,
                session_bind: None,
                forwarding_binds: Vec::new(),
                desktop_hostname: "atlas".into(),
                unverified_context: Default::default(),
            },
        );
        let h1 = mgr
            .ingest_sign_request(&req1, pairing_id, std::slice::from_ref(&key), false, now)
            .unwrap()
            .unwrap()
            .request_handle;
        assert!(mgr.peek_view_by_handle(&h1).is_some());

        let later = now + 20;
        let req2 = sign_request(
            pairing_id,
            2u128.to_le_bytes(),
            later,
            later + 60,
            SignRequestPayload {
                key_blob: pk.to_ssh_blob(),
                ssh_data: build_sshsig_data("git", "sha256", &[2u8; 32]),
                flags: 0,
                session_bind: None,
                forwarding_binds: Vec::new(),
                desktop_hostname: "atlas".into(),
                unverified_context: Default::default(),
            },
        );
        let h2 = mgr
            .ingest_sign_request(&req2, pairing_id, &[key], false, later)
            .unwrap()
            .unwrap()
            .request_handle;
        assert!(mgr.peek_view_by_handle(&h1).is_none());
        assert!(mgr.peek_view_by_key(pairing_id, &1u128.to_le_bytes()).is_none());
        assert!(mgr.peek_view_by_handle(&h2).is_some());
    }

    #[test]
    fn validate_display_label_and_host_key_inputs() {
        assert_eq!(validate_display_label("  Work Key ", "Key label").unwrap(), "Work Key");
        assert!(validate_display_label("   ", "Key label").is_err());
        assert!(validate_display_label(&"a".repeat(MAX_UI_DISPLAY_CHARS + 1), "Key label").is_err());
        assert!(validate_display_label("bad\nline", "Key label").is_err());
        assert!(validate_display_label("bad\u{202E}bidi", "Key label").is_err());
        assert!(validate_display_label("bad\u{200B}zw", "Key label").is_err());

        let valid_fp = passhkey_crypto::ssh_wire::ssh_fingerprint_sha256(b"example-host-key");
        assert_eq!(validate_host_key_fingerprint(&valid_fp).unwrap(), valid_fp);
        assert!(validate_host_key_fingerprint("MD5:abc").is_err());
        assert!(validate_host_key_fingerprint("SHA256:short").is_err());
        assert!(validate_host_key_fingerprint(&format!("{valid_fp}=")).is_err());
        assert!(validate_host_key_fingerprint("SHA256:!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!").is_err());

        assert_eq!(validate_host_key_algorithm(None).unwrap(), "");
        assert_eq!(validate_host_key_algorithm(Some("  ".into())).unwrap(), "");
        assert_eq!(
            validate_host_key_algorithm(Some("ssh-ed25519".into())).unwrap(),
            "ssh-ed25519"
        );
        assert_eq!(
            validate_host_key_algorithm(Some("sk-ssh-ed25519@openssh.com".into())).unwrap(),
            "sk-ssh-ed25519@openssh.com"
        );
        assert!(validate_host_key_algorithm(Some("bad alg\n".into())).is_err());
        assert!(validate_host_key_algorithm(Some("UPPER".into())).is_err());
    }

    #[test]
    fn security_sr02_quick_approval_distinguishes_keys_and_certificate_cas() {
        use ssh_key::{PrivateKey, PublicKey, certificate::Builder, private::Ed25519Keypair};

        let now = 1_800_000_000u64;
        let expires = now + 60;
        let pairing_id = [0x52u8; 16];

        let host_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let host_pk = host_kp.public_key().unwrap();

        let kp_a = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let pk_a = kp_a.public_key().unwrap();
        let kp_b = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let pk_b = kp_b.public_key().unwrap();

        let issue_cert = |subject_blob: &[u8], ca_seed: u8| {
            let ca =
                PrivateKey::new(Ed25519Keypair::from_seed(&[ca_seed; 32]).into(), "").unwrap();
            let subject = PublicKey::from_bytes(subject_blob).unwrap();
            let mut cert =
                Builder::new(vec![ca_seed; 32], subject.key_data().clone(), 1, u64::MAX).unwrap();
            cert.valid_principal("alice").unwrap();
            passhkey_crypto::openssh::UserCertificate::parse(
                &cert.sign(&ca).unwrap().to_openssh().unwrap(),
            )
            .unwrap()
        };

        let cert_ca1 = issue_cert(&pk_a.to_ssh_blob(), 11);
        let cert_ca2 = issue_cert(&pk_a.to_ssh_blob(), 22);
        assert_ne!(cert_ca1.issuer(), cert_ca2.issuer());

        // Even with identical labels, two different keys must render distinct quick-approval copy.
        let key_a = PublicKeySummary {
            certificates: vec![cert_ca1.clone(), cert_ca2.clone()],
            key_id: "k_a".into(),
            label: "work".into(),
            algorithm: SshKeyAlgorithm::Ed25519,
            ssh_public_key_blob: pk_a.to_ssh_blob(),
            fingerprint_sha256: pk_a.fingerprint_sha256(),
            protection_tier: ProtectionTier::HardwareSigningKey,
            security_level: HardwareSecurityLevel::StrongBox,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        };
        let key_b = PublicKeySummary {
            certificates: Vec::new(),
            key_id: "k_b".into(),
            label: "work".into(),
            algorithm: SshKeyAlgorithm::Ed25519,
            ssh_public_key_blob: pk_b.to_ssh_blob(),
            fingerprint_sha256: pk_b.fingerprint_sha256(),
            protection_tier: ProtectionTier::HardwareSigningKey,
            security_level: HardwareSecurityLevel::StrongBox,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        };
        let local_keys = [key_a.clone(), key_b.clone()];

        let mut mgr = PhoneRequestManager::new();
        mgr.upsert_known_host(KnownHostEntry {
            host: "prod-bastion".into(),
            host_key_fingerprint: host_pk.fingerprint_sha256(),
            host_key_algorithm: host_pk.algorithm_name().into(),
            first_seen_at: now,
        })
        .unwrap();

        let mut ingest = |req_seq: u128,
                          key_blob: &[u8],
                          alg: &str,
                          embedded_blob: &[u8]|
         -> PendingApprovalView {
            let sid = format!("sr02-session-{req_seq}");
            let mut w = SshWriter::new();
            w.write_bytes(sid.as_bytes());
            w.write_u8(50);
            w.write_str("alice");
            w.write_str("ssh-connection");
            w.write_str("publickey-hostbound-v00@openssh.com");
            w.write_bool(true);
            w.write_str(alg);
            w.write_bytes(embedded_blob);
            w.write_bytes(&host_pk.to_ssh_blob());

            let proof = SessionBindProof {
                host_key_blob: host_pk.to_ssh_blob(),
                session_id: sid.as_bytes().to_vec(),
                signature_blob: host_kp.sign_ssh(sid.as_bytes()).unwrap(),
                is_forwarding_reported: false,
            };
            let env = sign_request(
                pairing_id,
                req_seq.to_le_bytes(),
                now,
                expires,
                SignRequestPayload {
                    key_blob: key_blob.to_vec(),
                    ssh_data: w.into_bytes(),
                    flags: 0,
                    session_bind: Some(proof),
                    forwarding_binds: Vec::new(),
                    desktop_hostname: "atlas".into(),
                    unverified_context: Default::default(),
                },
            );
            mgr.ingest_sign_request(&env, pairing_id, &local_keys, false, now)
                .unwrap()
                .expect("prompt shown")
        };

        let view_key_a = ingest(
            1,
            &pk_a.to_ssh_blob(),
            pk_a.algorithm_name(),
            &pk_a.to_ssh_blob(),
        );
        let view_key_b = ingest(
            2,
            &pk_b.to_ssh_blob(),
            pk_b.algorithm_name(),
            &pk_b.to_ssh_blob(),
        );
        assert!(view_key_a.allow_quick_approve);
        assert!(view_key_b.allow_quick_approve);
        assert_ne!(view_key_a.notification_body, view_key_b.notification_body);
        assert_ne!(
            view_key_a.derived_prompt_subtitle,
            view_key_b.derived_prompt_subtitle
        );
        assert!(view_key_a.notification_body.contains(&format!(
            "Key: work ({})",
            short_fingerprint_ellipsis(&key_a.fingerprint_sha256)
        )));
        assert!(view_key_b.derived_prompt_subtitle.contains(&format!(
            "Key: work ({})",
            short_fingerprint_ellipsis(&key_b.fingerprint_sha256)
        )));

        let view_ca1 = ingest(
            3,
            &pk_a.to_ssh_blob(),
            cert_ca1.algorithm(),
            cert_ca1.blob(),
        );
        let view_ca2 = ingest(
            4,
            &pk_a.to_ssh_blob(),
            cert_ca2.algorithm(),
            cert_ca2.blob(),
        );
        assert!(view_ca1.allow_quick_approve);
        assert!(view_ca2.allow_quick_approve);
        assert_ne!(view_ca1.notification_body, view_ca2.notification_body);
        assert_ne!(
            view_ca1.derived_prompt_subtitle,
            view_ca2.derived_prompt_subtitle
        );
        assert_ne!(view_ca1.notification_body, view_key_a.notification_body);
        assert!(view_ca1.notification_body.contains(&format!(
            "CA {}",
            short_fingerprint_ellipsis(cert_ca1.issuer())
        )));
        assert!(view_ca2.derived_prompt_subtitle.contains(&format!(
            "CA {}",
            short_fingerprint_ellipsis(cert_ca2.issuer())
        )));
    }

    #[test]
    fn unicode_separators_and_invisibles_require_explicit_review() {
        for ch in [
            '\u{2028}', '\u{2029}', '\u{ad}', '\u{34f}', '\u{180e}', '\u{115f}', '\u{1160}',
            '\u{3164}', '\u{ffa0}', '\u{fe0f}', '\u{fff9}', '\u{e0000}', '\u{e01ef}', '\u{00a0}',
            '\u{2000}', '\u{2003}', '\u{3000}', '\u{2800}',
        ] {
            let username = format!("ro{ch}ot");
            assert!(!username_allows_quick_approve(&username));
            assert_eq!(
                format_auth_field_lossless(&username),
                format!("ro\\u{{{:04X}}}ot", ch as u32)
            );
        }
        assert!(!is_dangerous_display_char(' '));
        for bad in ["", " ", "a b", "alice@host", "alice•bob", "e\u{0301}", "álvaro", "a/b"] {
            assert!(!username_allows_quick_approve(bad), "should reject {bad:?}");
        }
        for good in ["alice", "svc_deploy-01.prod", "A"] {
            assert!(username_allows_quick_approve(good), "should allow {good:?}");
        }
    }

    #[test]
    fn security_sr03_lossless_auth_fields_prevent_truncation_and_escape_collisions() {
        // Control and BiDi characters produce unambiguous distinct escaped forms,
        // and literal backslashes cannot collide with escape sequences.
        let with_bidi = "alice\u{202E}root";
        let literal_escape = r"alice\u{202E}root";
        let with_newline = "alice\nroot";
        let with_cr = "alice\rroot";
        assert_eq!(format_auth_field_lossless(with_bidi), r"alice\u{202E}root");
        assert_eq!(
            format_auth_field_lossless(literal_escape),
            r"alice\\u{202E}root"
        );
        assert_ne!(
            format_auth_field_lossless(with_bidi),
            format_auth_field_lossless(literal_escape)
        );
        assert_eq!(format_auth_field_lossless(with_newline), r"alice\u{000A}root");
        assert_eq!(format_auth_field_lossless(with_cr), r"alice\u{000D}root");
        assert_ne!(
            format_auth_field_lossless(with_newline),
            format_auth_field_lossless(with_cr)
        );

        let now = 1_800_000_000u64;
        let expires = now + 60;
        let pairing_id = [0x53u8; 16];

        let host_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let host_pk = host_kp.public_key().unwrap();
        let user_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let user_pk = user_kp.public_key().unwrap();

        let local_key = PublicKeySummary {
            certificates: Vec::new(),
            key_id: "k_sr03".into(),
            label: "primary".into(),
            algorithm: SshKeyAlgorithm::Ed25519,
            ssh_public_key_blob: user_pk.to_ssh_blob(),
            fingerprint_sha256: user_pk.fingerprint_sha256(),
            protection_tier: ProtectionTier::HardwareSigningKey,
            security_level: HardwareSecurityLevel::StrongBox,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        };

        let mut mgr = PhoneRequestManager::new();
        mgr.upsert_known_host(KnownHostEntry {
            host: "prod-bastion".into(),
            host_key_fingerprint: host_pk.fingerprint_sha256(),
            host_key_algorithm: host_pk.algorithm_name().into(),
            first_seen_at: now,
        })
        .unwrap();

        let mut ingest_user = |seq: u128, username: &str| -> PendingApprovalView {
            let sid = format!("sr03-user-{seq}");
            let mut w = SshWriter::new();
            w.write_bytes(sid.as_bytes());
            w.write_u8(50);
            w.write_str(username);
            w.write_str("ssh-connection");
            w.write_str("publickey-hostbound-v00@openssh.com");
            w.write_bool(true);
            w.write_str(user_pk.algorithm_name());
            w.write_bytes(&user_pk.to_ssh_blob());
            w.write_bytes(&host_pk.to_ssh_blob());

            let proof = SessionBindProof {
                host_key_blob: host_pk.to_ssh_blob(),
                session_id: sid.as_bytes().to_vec(),
                signature_blob: host_kp.sign_ssh(sid.as_bytes()).unwrap(),
                is_forwarding_reported: false,
            };
            let env = sign_request(
                pairing_id,
                seq.to_le_bytes(),
                now,
                expires,
                SignRequestPayload {
                    key_blob: user_pk.to_ssh_blob(),
                    ssh_data: w.into_bytes(),
                    flags: 0,
                    session_bind: Some(proof),
                    forwarding_binds: Vec::new(),
                    desktop_hostname: "atlas".into(),
                    unverified_context: Default::default(),
                },
            );
            mgr.ingest_sign_request(&env, pairing_id, std::slice::from_ref(&local_key), false, now)
                .unwrap()
                .expect("prompt shown")
        };

        // Long usernames (> 64 chars) with identical prefixes stay distinct and disable quick approval.
        let prefix = "u".repeat(70);
        let long_a = format!("{prefix}-staging");
        let long_b = format!("{prefix}-prod");
        let view_a = ingest_user(1, &long_a);
        let view_b = ingest_user(2, &long_b);
        assert!(!view_a.allow_quick_approve);
        assert!(!view_b.allow_quick_approve);
        match (&view_a.parsed_payload, &view_b.parsed_payload) {
            (ParsedSignPayload::UserAuth(ua), ParsedSignPayload::UserAuth(ub)) => {
                assert_eq!(ua.username, long_a);
                assert_eq!(ub.username, long_b);
                assert_ne!(ua.username, ub.username);
            }
            _ => panic!("expected userauth"),
        }

        // Usernames requiring escaping (control, BiDi, or backslash) also disable quick approval.
        let view_bidi = ingest_user(3, with_bidi);
        let view_lit = ingest_user(4, literal_escape);
        assert!(!view_bidi.allow_quick_approve);
        assert!(!view_lit.allow_quick_approve);
        match (&view_bidi.parsed_payload, &view_lit.parsed_payload) {
            (ParsedSignPayload::UserAuth(ua), ParsedSignPayload::UserAuth(ub)) => {
                assert_eq!(ua.username, r"alice\u{202E}root");
                assert_eq!(ub.username, r"alice\\u{202E}root");
                assert_ne!(ua.username, ub.username);
            }
            _ => panic!("expected userauth"),
        }

        // Clean username at the exact 32-char threshold still allows quick approval, 33 disables it.
        assert!(ingest_user(5, &"a".repeat(MAX_QUICK_APPROVE_USERNAME_CHARS)).allow_quick_approve);
        assert!(!ingest_user(6, &"a".repeat(MAX_QUICK_APPROVE_USERNAME_CHARS + 1)).allow_quick_approve);

        // Long SSHSIG namespaces (> 64 chars) with identical prefixes remain distinct without truncation.
        let ns_prefix = "n".repeat(70);
        let ns_a = format!("{ns_prefix}-git");
        let ns_b = format!("{ns_prefix}-release");
        let mut ingest_sig = |seq: u128, ns: &str| -> PendingApprovalView {
            let env = sign_request(
                pairing_id,
                seq.to_le_bytes(),
                now,
                expires,
                SignRequestPayload {
                    key_blob: user_pk.to_ssh_blob(),
                    ssh_data: build_sshsig_data(ns, "sha512", &[seq as u8; 64]),
                    flags: 0,
                    session_bind: None,
                    forwarding_binds: Vec::new(),
                    desktop_hostname: "atlas".into(),
                    unverified_context: Default::default(),
                },
            );
            mgr.ingest_sign_request(&env, pairing_id, std::slice::from_ref(&local_key), false, now)
                .unwrap()
                .expect("prompt shown")
        };
        let sig_a = ingest_sig(7, &ns_a);
        let sig_b = ingest_sig(8, &ns_b);
        match (&sig_a.parsed_payload, &sig_b.parsed_payload) {
            (ParsedSignPayload::SshSig(sa), ParsedSignPayload::SshSig(sb)) => {
                assert_eq!(sa.namespace, ns_a);
                assert_eq!(sb.namespace, ns_b);
                assert_ne!(sa.namespace, sb.namespace);
            }
            _ => panic!("expected sshsig"),
        }
    }

    #[test]
    fn host_normalization_default_name_and_rename_only_rules() {
        assert_eq!(normalize_host("  Prod.Example. . ..  "), "prod.example");
        assert_eq!(normalize_host("my   prod\tbox."), "my prod box");
        assert_eq!(normalize_host(" . . . "), "");
        assert!(validate_server_name(".").is_err());
        assert!(validate_server_name(" . . ").is_err());

        let mut mgr = PhoneRequestManager::new();
        assert!(mgr.rename_known_host("SHA256:missing", "prod").is_err());
        mgr.upsert_known_host(KnownHostEntry {
            host: "prod box".into(),
            host_key_fingerprint: "SHA256:aaa".into(),
            host_key_algorithm: "ssh-ed25519".into(),
            first_seen_at: 10,
        })
        .unwrap();
        assert!(
            mgr.upsert_known_host(KnownHostEntry {
                host: "PROD   BOX. .".into(),
                host_key_fingerprint: "SHA256:bbb".into(),
                host_key_algorithm: "ssh-ed25519".into(),
                first_seen_at: 11,
            })
            .is_err()
        );
        mgr.rename_known_host("SHA256:aaa", "prod (A)").unwrap();
        assert_eq!(mgr.known_hosts()[0].host, "prod (A)");
        assert_eq!(mgr.known_hosts()[0].host_key_algorithm, "ssh-ed25519");
        assert_eq!(mgr.known_hosts()[0].first_seen_at, 10);

        let now = 1_800_000_000u64;
        let user_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let user_pk = user_kp.public_key().unwrap();
        let host_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let host_pk = host_kp.public_key().unwrap();
        let key = PublicKeySummary {
            certificates: Vec::new(),
            key_id: "k1".into(),
            label: "primary".into(),
            algorithm: SshKeyAlgorithm::Ed25519,
            ssh_public_key_blob: user_pk.to_ssh_blob(),
            fingerprint_sha256: user_pk.fingerprint_sha256(),
            protection_tier: ProtectionTier::HardwareSigningKey,
            security_level: HardwareSecurityLevel::StrongBox,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        };
        let mut w = SshWriter::new();
        w.write_bytes(b"sid-default");
        w.write_u8(50);
        w.write_str("alice");
        w.write_str("ssh-connection");
        w.write_str("publickey-hostbound-v00@openssh.com");
        w.write_bool(true);
        w.write_str(user_pk.algorithm_name());
        w.write_bytes(&user_pk.to_ssh_blob());
        w.write_bytes(&host_pk.to_ssh_blob());
        let data = w.into_bytes();
        let proof = SessionBindProof {
            host_key_blob: host_pk.to_ssh_blob(),
            session_id: b"sid-default".to_vec(),
            signature_blob: host_kp.sign_ssh(b"sid-default").unwrap(),
            is_forwarding_reported: false,
        };
        for (seq, candidate, expected, collision) in [
            (1u128, "prod-01:2222", Some("prod-01:2222"), None),
            (2, "fe80::1%eth0", Some("fe80::1%eth0"), None),
            (3, "prod (east)", Some("prod (east)"), None),
            (4, "...", None, None),
            (5, "prod\nbox", None, None),
            (6, "PROD (a).", Some("PROD (a)."), Some("SHA256:aaa")),
        ] {
            let env = sign_request(
                [0x66; 16],
                seq.to_le_bytes(),
                now,
                now + 60,
                SignRequestPayload {
                    key_blob: user_pk.to_ssh_blob(),
                    ssh_data: data.clone(),
                    flags: 0,
                    session_bind: Some(proof.clone()),
                    forwarding_binds: Vec::new(),
                    desktop_hostname: "atlas".into(),
                    unverified_context: UnverifiedDesktopContext {
                        target_host: Some(candidate.into()),
                        ..Default::default()
                    },
                },
            );
            let view = mgr
                .ingest_sign_request(&env, [0x66; 16], std::slice::from_ref(&key), false, now)
                .unwrap()
                .unwrap();
            let HostVerificationSummary::VerifiedNewHost {
                default_name,
                existing_fingerprint_for_default_name,
                ..
            } = view.host_verification
            else {
                panic!("expected VerifiedNewHost");
            };
            assert_eq!(default_name.as_deref(), expected);
            assert_eq!(existing_fingerprint_for_default_name.as_deref(), collision);
            assert!(!view.allow_quick_approve);
            assert_eq!(view.paired_desktop_short_hash, "0011223344556677");
        }
    }

    #[test]
    fn lossless_auth_field_and_prompt_strings_are_strictly_bounded() {
        let huge_a = format!("{}a", "x".repeat(4000));
        let huge_b = format!("{}b", "x".repeat(4000));
        let fa = format_auth_field_lossless(&huge_a);
        let fb = format_auth_field_lossless(&huge_b);
        assert!(fa.len() <= MAX_FORMATTED_AUTH_FIELD_BYTES);
        assert!(fb.len() <= MAX_FORMATTED_AUTH_FIELD_BYTES);
        assert!(fa.contains("[truncated, sha256:"));
        assert_ne!(fa, fb);

        let escaped_huge = format_auth_field_lossless(&"\n".repeat(1000));
        assert!(escaped_huge.len() <= MAX_FORMATTED_AUTH_FIELD_BYTES);

        let bounded = sanitize_ui_display_bounded("ééééé", 10, 8);
        assert!(bounded.len() <= 8 && bounded.chars().count() <= 10 && bounded.ends_with('…'));

        let now = 1_800_000_000u64;
        let kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let pk = kp.public_key().unwrap();
        let key = PublicKeySummary {
            certificates: Vec::new(),
            key_id: "k_big".into(),
            label: "é".repeat(64),
            algorithm: SshKeyAlgorithm::Ed25519,
            ssh_public_key_blob: pk.to_ssh_blob(),
            fingerprint_sha256: pk.fingerprint_sha256(),
            protection_tier: ProtectionTier::HardwareSigningKey,
            security_level: HardwareSecurityLevel::StrongBox,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        };
        let env = sign_request(
            [0x77; 16],
            1u128.to_le_bytes(),
            now,
            now + 60,
            SignRequestPayload {
                key_blob: pk.to_ssh_blob(),
                ssh_data: build_sshsig_data(&"n".repeat(200), "sha256", &[1; 32]),
                flags: 0,
                session_bind: None,
                forwarding_binds: Vec::new(),
                desktop_hostname: "d".repeat(200),
                unverified_context: Default::default(),
            },
        );
        let mut mgr = PhoneRequestManager::new();
        let view = mgr
            .ingest_sign_request(&env, [0x77; 16], std::slice::from_ref(&key), false, now)
            .unwrap()
            .unwrap();
        assert!(view.derived_prompt_title.len() <= MAX_PROMPT_TITLE_BYTES);
        assert!(view.derived_prompt_title.chars().count() <= MAX_PROMPT_TITLE_CHARS);
        assert!(view.notification_title.len() <= MAX_PROMPT_TITLE_BYTES);
        assert!(view.derived_prompt_subtitle.len() <= MAX_PROMPT_BODY_BYTES);
        assert!(view.derived_prompt_subtitle.chars().count() <= MAX_PROMPT_BODY_CHARS);
        assert!(view.notification_body.len() <= MAX_PROMPT_BODY_BYTES);
        assert!(
            view.notification_body
                .contains(&short_fingerprint_ellipsis(&key.fingerprint_sha256))
        );
    }

    #[test]
    fn pending_imports_expire_without_grant_and_cancel_with_target_key() {
        let mut mgr = PhoneRequestManager::new();
        let pairing = [0x88; 16];
        let id1 = 1u128.to_le_bytes();
        let id2 = 2u128.to_le_bytes();
        let id3 = 3u128.to_le_bytes();
        for (id, exp) in [(id1, 150), (id2, 200), (id3, 200)] {
            assert!(mgr.tracker.consume_import(pairing, id, exp, 100));
        }
        let h1 = mgr.register_pending_import(
            pairing,
            id1,
            [1; 64],
            ArrivalTransport::Relay,
            PendingImportKind::Certificate,
            150,
            Some("k1".into()),
        );
        let h2 = mgr.register_pending_import(
            pairing,
            id2,
            [2; 64],
            ArrivalTransport::Relay,
            PendingImportKind::Certificate,
            200,
            Some("k1".into()),
        );
        let h3 = mgr.register_pending_import(
            pairing,
            id3,
            [3; 64],
            ArrivalTransport::Relay,
            PendingImportKind::Certificate,
            200,
            Some("k2".into()),
        );
        assert!(mgr.has_pending_work());
        assert!(mgr.expire_stale_with_views(149).imports.is_empty());
        let expired = mgr.expire_stale_with_views(150);
        assert_eq!(expired.imports.len(), 1);
        assert_eq!(expired.imports[0].handle, h1);
        assert!(!mgr.import_claim_valid(pairing, &id1));
        assert_eq!(mgr.take_discarded_digests(), vec![[1; 64]]);

        assert!(mgr.take_pending_import_by_key(pairing, &id2, &[9; 64]).is_none());

        let (_, cancelled_k1) = mgr.cancel_for_key("k1");
        assert_eq!(cancelled_k1.len(), 1);
        assert_eq!(cancelled_k1[0].handle, h2);
        assert!(mgr.import_claim_valid(pairing, &id3));

        let (_, cancelled_invalid) = mgr.cancel_invalid_keys(&[], 160);
        assert_eq!(cancelled_invalid.len(), 1);
        assert_eq!(cancelled_invalid[0].handle, h3);
        assert!(!mgr.has_pending_work());
        assert_eq!(mgr.take_discarded_digests(), vec![[2; 64], [3; 64]]);
    }
}
