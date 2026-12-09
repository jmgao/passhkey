//! Biometric-gated certificate attachment and foreground-only private-key import. Private material crosses into Kotlin
//! only as ciphertext; the one-use wrapping grant is pairing-scoped.
use super::*;
use passhkey_crypto::openssh::{CertificateDetails, UserCertificate};
use passhkey_protocol::types::{InnerEnvelope, KeyImportReply, KeyImportRequest};
use tauri_plugin_passhkey::{FinishImportArgs, GenerateKeyResult, PrepareImportArgs};

const MAX_PENDING_INSTALLS: usize = 8;
const MAX_IMPORT_RECEIPT_BYTES: usize = 32 * 1024;

fn import_alias(split: bool, grant: [u8; 16]) -> String {
    format!(
        "{}_{}",
        if split { "split" } else { "wrapped" },
        hex::encode(grant)
    )
}

fn install_journal(st: &mut PersistedMobileState, split: bool) -> &mut Vec<[u8; 16]> {
    if split {
        &mut st.pending_split_installs
    } else {
        &mut st.pending_wrapped_installs
    }
}

fn reserve_install(s: &mut MobileAppState, split: bool, grant: [u8; 16]) -> Result<(), String> {
    let alias = import_alias(split, grant);
    let already_key = s.persisted.keys.iter().any(|k| k.summary.key_id == alias);
    let journal = install_journal(&mut s.persisted, split);
    if already_key || journal.contains(&grant) || journal.len() >= MAX_PENDING_INSTALLS {
        return Err("hardware import already installed, busy, or awaiting cleanup".into());
    }
    journal.push(grant);
    if let Err(err) = s.save() {
        install_journal(&mut s.persisted, split).retain(|g| *g != grant);
        return Err(err);
    }
    Ok(())
}

/// Run before publishing LIVE_STATE. Never infer orphanhood from the absence
/// of metadata alone; only clean grants explicitly journaled before install.
#[cfg(any(target_os = "android", test))]
pub(super) fn recover_interrupted_installs(
    s: &mut MobileAppState,
    mut discard_split: impl FnMut(&[u8; 16]) -> bool,
    mut discard_wrapped: impl FnMut(&str) -> bool,
) -> Result<(), String> {
    let before_split = s.persisted.pending_split_installs.len();
    let before_wrapped = s.persisted.pending_wrapped_installs.len();
    let keys = &s.persisted.keys;
    s.persisted.pending_split_installs.retain(|grant| {
        let alias = import_alias(true, *grant);
        !keys.iter().any(|k| k.summary.key_id == alias) && !discard_split(grant)
    });
    s.persisted.pending_wrapped_installs.retain(|grant| {
        let alias = import_alias(false, *grant);
        !keys.iter().any(|k| k.summary.key_id == alias) && !discard_wrapped(&alias)
    });
    if before_split != s.persisted.pending_split_installs.len()
        || before_wrapped != s.persisted.pending_wrapped_installs.len()
    {
        s.save()?;
    }
    Ok(())
}

fn check_pairing<'a>(
    s: &'a MobileAppState,
    inner: &InnerEnvelope,
    transport: ArrivalTransport,
) -> Result<&'a PersistedPairedDesktop, String> {
    s.check_transport(transport, inner.pairing_id)?;
    if unix_now() >= inner.expires_at {
        return Err("import expired or pairing is no longer active".into());
    }
    s.persisted
        .paired_desktops
        .iter()
        .find(|d| d.pairing_id == inner.pairing_id)
        .ok_or_else(|| "import expired or pairing is no longer active".into())
}

fn check_import_live<'a>(
    s: &'a MobileAppState,
    inner: &InnerEnvelope,
    transport: ArrivalTransport,
) -> Result<&'a PersistedPairedDesktop, String> {
    let desktop = check_pairing(s, inner, transport)?;
    if !s
        .requests
        .import_claim_valid(inner.pairing_id, &inner.request_id)
    {
        return Err("import cancelled".into());
    }
    Ok(desktop)
}

fn install_certificate(certs: &mut Vec<UserCertificate>, certificate: UserCertificate) {
    certs.retain(|c| c.issuer() != certificate.issuer());
    certs.push(certificate);
}

fn validate_certificate_install(
    mut keys: Vec<PublicKeySummary>,
    index: usize,
    certificate: UserCertificate,
) -> Result<PublicKeySummary, String> {
    install_certificate(&mut keys[index].certificates, certificate);
    // Sync is paginated, but Stored still returns this individual key in one envelope.
    passhkey_protocol::key_sync::validate_key_list(&keys).map_err(|e| e.to_string())?;
    if serde_json::to_vec(&keys[index])
        .map_err(|e| e.to_string())?
        .len()
        > MAX_IMPORT_RECEIPT_BYTES
    {
        return Err("key with certificates too large for import receipt".into());
    }
    Ok(keys.swap_remove(index))
}

fn validate_import_wrappers(
    split: bool,
    approved_blob: &[u8],
    wrapper: &[u8],
    aes_wrapper: &[u8],
    invalidate: bool,
) -> Result<(), String> {
    let pk = SshPublicKey::from_ssh_blob(approved_blob).map_err(|e| e.to_string())?;
    let classical = pk.hybrid_classical();
    if classical.is_some() != split {
        return Err("incorrect hardware import mode".into());
    }
    let signing_pk = classical.as_ref().unwrap_or(&pk);
    passhkey_protocol::key_import::validate_signing_wrapper(wrapper, signing_pk, invalidate)
        .map_err(|e| e.to_string())?;
    if split {
        passhkey_protocol::key_import::validate_hybrid_aes_wrapper(aes_wrapper, invalidate)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn validate_import_protection(
    result: &GenerateKeyResult,
    split: bool,
    invalidate: bool,
) -> Result<(), String> {
    if !matches!(
        result.security_level,
        HardwareSecurityLevel::StrongBox | HardwareSecurityLevel::Tee
    ) || result.invalidate_on_biometric_enrollment != invalidate
    {
        return Err("key no longer meets storage policy".into());
    }
    let (tier, policy) = passhkey_protocol::key_import::expected_import_protection(split);
    if result.protection_tier != tier
        || result.auth_policy != policy
        || result.sealed_seed_b64.is_some() != split
    {
        return Err("incorrect hardware import mode".into());
    }
    Ok(())
}

fn format_certificate_approval_fields(details: &CertificateDetails) -> (String, Vec<String>) {
    let cert_key_id = request_manager::format_auth_field_lossless(&details.key_id);
    let principals = details
        .principals
        .iter()
        .map(|p| request_manager::format_auth_field_lossless(p))
        .collect();
    (cert_key_id, principals)
}

#[cfg(any(target_os = "android", test))]
fn format_named_options(items: &[(String, String)]) -> Vec<serde_json::Value> {
    items
        .iter()
        .map(|(name, value)| {
            serde_json::json!({
                "name": request_manager::format_auth_field_lossless(name),
                "value": request_manager::format_auth_field_lossless(value),
            })
        })
        .collect()
}

#[cfg(any(target_os = "android", test))]
#[allow(clippy::too_many_arguments)]
fn build_certificate_approval_action(
    handle: &str,
    title: &str,
    subtitle: &str,
    safe_desktop: &str,
    desktop_short_hash: &str,
    safe_key_label: &str,
    key_fingerprint: &str,
    details: &CertificateDetails,
    replaced: Option<&CertificateDetails>,
    expires_at: u64,
) -> serde_json::Value {
    let (safe_cert_key_id, safe_principals) = format_certificate_approval_fields(details);
    let mut payload = serde_json::json!({
        "action": "certificate",
        "requestHandle": handle,
        "title": title,
        "subtitle": subtitle,
        "desktop": safe_desktop,
        "desktopShortHash": desktop_short_hash,
        "keyLabel": safe_key_label,
        "keyFingerprint": key_fingerprint,
        "caFingerprint": details.issuer,
        "certKeyId": safe_cert_key_id,
        "certFingerprint": details.fingerprint,
        "principals": safe_principals,
        "criticalOptions": format_named_options(&details.critical_options),
        "extensions": format_named_options(&details.extensions),
        "serial": details.serial.to_string(),
        "validAfter": details.valid_after.to_string(),
        "validBefore": details.valid_before.to_string(),
        "expiresAt": expires_at,
    });
    if let Some(old) = replaced {
        let (old_key_id, old_principals) = format_certificate_approval_fields(old);
        payload["replacedCertificate"] = serde_json::json!({
            "certFingerprint": old.fingerprint,
            "certKeyId": old_key_id,
            "serial": old.serial.to_string(),
            "validAfter": old.valid_after.to_string(),
            "validBefore": old.valid_before.to_string(),
            "principals": old_principals,
        });
    }
    payload
}

fn attach_certificate<R: Runtime>(
    app: Option<&AppHandle<R>>,
    shared: &SharedState,
    inner: &InnerEnvelope,
    certificate: UserCertificate,
    transport: ArrivalTransport,
    on_ready: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<KeyImportReply, String> {
    let locate = |s: &MobileAppState| {
        s.persisted
            .keys
            .iter()
            .position(|k| k.summary.ssh_public_key_blob == certificate.subject())
            .ok_or_else(|| "certificate does not match any phone key".to_string())
    };
    let check = |s: &MobileAppState| -> Result<(String, String), String> {
        check_import_live(s, inner, transport)
            .map(|d| (d.hostname.clone(), desktop_short_hash(&d.agent_id_pk)))
            .map_err(|e| {
                if e == "import cancelled" {
                    "certificate attachment cancelled".to_string()
                } else {
                    e
                }
            })
    };
    let handle = request_manager::make_request_handle(inner.pairing_id, inner.request_id);
    let (subject, replacing, desktop_name) = {
        let s = shared.lock().unwrap();
        let (desktop_hostname, desktop_hash) = check(&s)?;
        let i = locate(&s)?;
        let key = &s.persisted.keys[i].summary;
        let now = unix_now();
        let details = certificate.details();
        let expires_at = inner.expires_at.min(details.valid_before);
        if certificate.expired(now) || now >= expires_at {
            return Err("certificate expired".into());
        }
        if key.certificates.contains(&certificate) {
            return Ok(KeyImportReply::Stored { key: key.clone() });
        }
        validate_certificate_install(s.key_summaries(), i, certificate.clone())?;
        let replaced = key
            .certificates
            .iter()
            .find(|c| c.issuer() == certificate.issuer())
            .map(UserCertificate::details);
        let replacing = replaced.is_some();
        let title = if replacing {
            "Replace the certificate from this CA on this key?"
        } else {
            "Attach CA-signed certificate to this key?"
        };
        let safe_desktop = sanitize_ui_display_str(&desktop_hostname, MAX_UI_DISPLAY_CHARS);
        let safe_key_label = sanitize_ui_display_str(&key.label, MAX_UI_DISPLAY_CHARS);
        let subtitle = format!("{}\nCA {}", key.fingerprint_sha256, details.issuer);
        // Register under the state lock so a cancel cannot slip between
        // checking the live import claim and publishing the prompt. Never wait here.
        #[cfg(target_os = "android")]
        remote::android::action(build_certificate_approval_action(
            &handle,
            title,
            &subtitle,
            &safe_desktop,
            &desktop_hash,
            &safe_key_label,
            &key.fingerprint_sha256,
            details,
            replaced,
            expires_at,
        ));
        let snapshot = key.clone();
        #[cfg(not(target_os = "android"))]
        {
            let _ = (&desktop_hash, &safe_key_label, replaced, expires_at);
            drop(s);
            if let Some(tx) = on_ready {
                let _ = tx.send(());
            }
            app.ok_or("No certificate approval UI")?
                .state::<PasshkeyNative<R>>()
                .authenticate_biometric(title.into(), Some(subtitle))
                .map_err(|e| e.to_string())?;
        }
        (snapshot, replacing, safe_desktop)
    };
    #[cfg(target_os = "android")]
    {
        if let Some(tx) = on_ready {
            let _ = tx.send(());
        }
        remote::android::await_certificate(&handle)?;
    }
    let mut s = shared.lock().unwrap();
    check(&s)?;
    let i = locate(&s)?;
    if s.persisted.keys[i].summary != subject {
        return Err("key or certificates changed during approval".into());
    }
    if certificate.expired(unix_now()) {
        return Err("certificate expired".into());
    }
    let cert_serial = certificate.details().serial;
    let cert_issuer = certificate.issuer().to_owned();
    let updated_summary = validate_certificate_install(s.key_summaries(), i, certificate)?;
    let protection_tier = updated_summary.protection_tier;
    let key_id = updated_summary.key_id.clone();
    let old = std::mem::replace(&mut s.persisted.keys[i].summary, updated_summary);
    let old_activity = s.persisted.activity.clone();
    let key_label = s.persisted.keys[i].summary.label.clone();
    let verb = if replacing { "Replaced" } else { "Attached" };
    s.record_activity(
        ActivityKind::CertificateAttached,
        format!("{verb} certificate on {key_label}"),
        format!("from {desktop_name} • Serial {cert_serial} • CA {cert_issuer}"),
        Some(transport),
        None,
        None,
        Some(protection_tier),
    );
    let (dismissed, cancelled_imports) = s
        .save_certificate_change(Some((&key_id, Some(&handle))))
        .inspect_err(|_| {
            s.persisted.keys[i].summary = old;
            s.persisted.activity = old_activity;
        })?;
    let key = s.persisted.keys[i].summary.clone();
    drop(s);
    #[cfg(target_os = "android")]
    approval::cancel_android_imports(&cancelled_imports);
    #[cfg(not(target_os = "android"))]
    let _ = cancelled_imports;
    if let Some(app) = app {
        approval::dismiss_stale(app, dismissed);
        let _ = app.emit("passhkey-keys-updated", ());
        let _ = app.emit("passhkey-activity-updated", ());
    } else {
        #[cfg(target_os = "android")]
        {
            for handle in dismissed {
                remote::android::action(serde_json::json!({
                    "action": "dismiss",
                    "requestHandle": handle,
                }));
            }
            if let Some(app) = NATIVE_APP_HANDLE.get() {
                let _ = app.emit("passhkey-keys-updated", ());
                let _ = app.emit("passhkey-activity-updated", ());
            }
        }
    }
    Ok(KeyImportReply::Stored { key })
}

pub(super) fn handle<R: Runtime>(
    app: Option<&AppHandle<R>>,
    shared: &SharedState,
    inner: &InnerEnvelope,
    operation: KeyImportRequest,
    transport: ArrivalTransport,
    on_ready: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<KeyImportReply, String> {
    let foreground = || {
        #[cfg(target_os = "android")]
        let app = app.filter(|_| remote::android::foreground());
        app.ok_or_else(|| "Open Passhkey before importing a key".to_string())
    };
    let pairing = hex::encode(inner.pairing_id);
    match operation {
        KeyImportRequest::ReplaceCertificate { certificate } => {
            attach_certificate(app, shared, inner, certificate, transport, on_ready)
        }
        KeyImportRequest::PrepareImport {
            public_blob,
            challenge,
            skip_attestation,
        } => {
            let native = foreground()?.state::<PasshkeyNative<R>>();
            let pk = SshPublicKey::from_ssh_blob(&public_blob).map_err(|e| e.to_string())?;
            let classical = pk.hybrid_classical();
            let split = classical.is_some();
            let algorithm = pk.signing_algorithm().map_err(|e| e.to_string())?;
            let grant: [u8; 16] = random_bytes().map_err(|e| e.to_string())?;
            let alias = import_alias(split, grant);
            let request_handle =
                request_manager::make_request_handle(inner.pairing_id, inner.request_id);
            let args = {
                let mut s = shared.lock().unwrap();
                let desktop_hostname = check_import_live(&s, inner, transport)?.hostname.clone();
                if s.persisted
                    .keys
                    .iter()
                    .any(|k| k.summary.ssh_public_key_blob == public_blob)
                {
                    return Err("key already exists".into());
                }
                let phone_pk = s.phone_id.public_key().map_err(|e| e.to_string())?;
                s.requests
                    .set_pending_import_alias(&request_handle, alias.clone())?;
                let invalidate = s.persisted.settings.invalidate_on_biometric_enrollment;
                let attestation_challenge = (!skip_attestation).then(|| {
                    STANDARD.encode(passhkey_protocol::key_import::import_attestation_challenge(
                        &phone_pk,
                        &inner.pairing_id,
                        &public_blob,
                        &challenge,
                        invalidate,
                    ))
                });
                PrepareImportArgs {
                    request_handle: request_handle.clone(),
                    alias: alias.clone(),
                    signing_public_blob: STANDARD
                        .encode(classical.as_ref().unwrap_or(&pk).to_ssh_blob()),
                    key_type: algorithm,
                    algorithm_name: algorithm.ssh_name().into(),
                    pairing,
                    public_blob: STANDARD.encode(&public_blob),
                    desktop: sanitize_ui_display_str(&desktop_hostname, MAX_UI_DISPLAY_CHARS),
                    expires_at: inner.expires_at,
                    challenge: attestation_challenge,
                    invalidate_on_biometric_enrollment: invalidate,
                }
            };
            if let Some(tx) = on_ready {
                let _ = tx.send(());
            }
            let invalidate = args.invalidate_on_biometric_enrollment;
            let chain = native.prepare_import(args).map_err(|e| e.to_string())?;
            let retained = (|| -> Result<Vec<u8>, String> {
                let mut s = shared.lock().unwrap();
                check_import_live(&s, inner, transport)?;
                let signature = passhkey_protocol::key_import::sign_hardware_approved(
                    &s.phone_id,
                    &passhkey_protocol::key_import::HardwareApproval {
                        pairing_id: &inner.pairing_id,
                        grant: &grant,
                        desktop_nonce: &challenge,
                        public_blob: &public_blob,
                        chain: &chain,
                        invalidate_on_biometric_enrollment: invalidate,
                    },
                )
                .map_err(|e| e.to_string())?;
                s.requests.retain_wrapping_grant(
                    &request_handle,
                    alias.clone(),
                    public_blob,
                    invalidate,
                    inner.expires_at.min(unix_now() + 60),
                )?;
                Ok(signature)
            })();
            let signature = match retained {
                Ok(signature) => signature,
                Err(err) => {
                    let _ = native.cancel_import(request_handle, Some(alias));
                    return Err(err);
                }
            };
            Ok(KeyImportReply::HardwareApproved {
                grant,
                chain,
                signature,
                invalidate_on_biometric_enrollment: invalidate,
            })
        }
        op @ (KeyImportRequest::InstallWrapped { .. }
        | KeyImportRequest::InstallSplitHybrid { .. }) => {
            let app = foreground()?;
            let native = app.state::<PasshkeyNative<R>>();
            let (split, grant, wrapper, aes_wrapper, sealed_seed) = match op {
                KeyImportRequest::InstallWrapped { grant, wrapper } => {
                    (false, grant, wrapper, Vec::new(), Vec::new())
                }
                KeyImportRequest::InstallSplitHybrid {
                    grant,
                    signing_wrapper,
                    aes_wrapper,
                    sealed_seed,
                } if (1..=16384).contains(&aes_wrapper.len()) && sealed_seed.len() == 60 => {
                    (true, grant, signing_wrapper, aes_wrapper, sealed_seed)
                }
                _ => return Err("invalid hardware import mode or seed length".into()),
            };
            if !(1..=16384).contains(&wrapper.len()) {
                return Err("invalid encrypted key size".into());
            }
            let alias = import_alias(split, grant);
            let (prepare_handle, approved_blob, invalidate) = {
                let mut s = shared.lock().unwrap();
                check_import_live(&s, inner, transport)?;
                let (handle, approved_blob, invalidate) =
                    s.requests
                        .begin_wrapped_install(inner.pairing_id, &alias, unix_now())?;
                let preflight = validate_import_wrappers(
                    split,
                    &approved_blob,
                    &wrapper,
                    &aes_wrapper,
                    invalidate,
                )
                .and_then(|()| reserve_install(&mut s, split, grant));
                if let Err(err) = preflight {
                    s.requests.finish_wrapped_install(&handle);
                    drop(s);
                    let _ = native.cancel_import(handle, Some(alias));
                    return Err(err);
                }
                (handle, approved_blob, invalidate)
            };
            if let Some(tx) = on_ready {
                let _ = tx.send(());
            }
            let mut installed = false;
            let stored = (|| {
                let result = native.finish_import(FinishImportArgs {
                    alias: alias.clone(),
                    pairing,
                    wrapper: STANDARD.encode(wrapper),
                    aes_wrapper: STANDARD.encode(aes_wrapper),
                    sealed_seed: STANDARD.encode(sealed_seed),
                });
                let mut s = shared.lock().unwrap();
                let grant_live = s.requests.finish_wrapped_install(&prepare_handle);
                let result = result.map_err(|e| e.to_string())?;
                installed = true;
                if !grant_live {
                    return Err("hardware import grant cancelled".into());
                }
                check_import_live(&s, inner, transport)?;
                validate_import_protection(&result, split, invalidate)?;
                let blob = STANDARD
                    .decode(result.ssh_public_key_blob_b64.ok_or("missing public key")?)
                    .map_err(|e| e.to_string())?;
                if blob != approved_blob {
                    return Err("imported key does not match approved public key".into());
                }
                let pk = SshPublicKey::from_ssh_blob(&blob).map_err(|e| e.to_string())?;
                let algorithm = pk.signing_algorithm().map_err(|e| e.to_string())?;
                if s.persisted
                    .keys
                    .iter()
                    .any(|k| k.summary.ssh_public_key_blob == blob)
                {
                    return Err("invalid or duplicate imported key".into());
                }
                let hybrid = matches!(
                    algorithm,
                    SshKeyAlgorithm::MlDsa44Ed25519 | SshKeyAlgorithm::MlDsa87P384
                );
                if hybrid != split {
                    return Err("incorrect hardware import mode".into());
                }
                let label = format!("Imported {}", algorithm.ssh_name());
                let summary = PublicKeySummary {
                    certificates: Vec::new(),
                    key_id: alias.clone(),
                    label: label.clone(),
                    algorithm,
                    ssh_public_key_blob: blob,
                    fingerprint_sha256: pk.fingerprint_sha256(),
                    protection_tier: result.protection_tier,
                    security_level: result.security_level,
                    auth_policy: result.auth_policy,
                    invalidate_on_biometric_enrollment: result.invalidate_on_biometric_enrollment,
                };
                let mut keys = s.key_summaries();
                keys.push(summary.clone());
                passhkey_protocol::key_sync::validate_key_list(&keys).map_err(|e| e.to_string())?;
                let stored = StoredMobileKey {
                    authorized_key_line: pk
                        .to_authorized_key(Some(&label))
                        .map_err(|e| e.to_string())?,
                    summary: summary.clone(),
                    sealed_seed_b64: result.sealed_seed_b64,
                };
                let old_activity = s.persisted.activity.clone();
                s.persisted.keys.push(stored);
                s.record_activity(
                    ActivityKind::KeyImported,
                    label,
                    summary.fingerprint_sha256.clone(),
                    Some(transport),
                    None,
                    None,
                    Some(summary.protection_tier),
                );
                install_journal(&mut s.persisted, split).retain(|g| g != &grant);
                if let Err(e) = s.save_keys() {
                    install_journal(&mut s.persisted, split).push(grant);
                    s.persisted.keys.pop();
                    s.persisted.activity = old_activity;
                    return Err(e);
                }
                Ok(KeyImportReply::Stored { key: summary })
            })();
            if stored.is_err() {
                if !installed {
                    let _ = native.cancel_import(prepare_handle, Some(alias.clone()));
                }
                // The journal survives process death and transient cleanup errors.
                if native.delete_key(alias).is_ok() {
                    let mut s = shared.lock().unwrap();
                    install_journal(&mut s.persisted, split).retain(|g| g != &grant);
                    let _ = s.save();
                }
            } else {
                let _ = app.emit("passhkey-keys-updated", ());
                let _ = app.emit("passhkey-activity-updated", ());
            }
            stored
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::{PrivateKey, certificate::Builder, encoding::Encode, private::Ed25519Keypair};

    #[test]
    fn interrupted_install_recovery_only_cleans_journaled_grants_and_retries_failures() {
        let dir = std::env::temp_dir().join(format!(
            "passhkey_split_journal_{}",
            hex::encode(random_bytes::<8>().unwrap())
        ));
        let path = default_mobile_state_path(&dir);
        let mut st = MobileAppState::load_or_create(path.clone()).unwrap();
        reserve_install(&mut st, true, [1; 16]).unwrap();
        assert!(reserve_install(&mut st, true, [1; 16]).is_err());
        reserve_install(&mut st, true, [2; 16]).unwrap();
        reserve_install(&mut st, false, [3; 16]).unwrap();
        assert!(reserve_install(&mut st, false, [3; 16]).is_err());
        reserve_install(&mut st, false, [4; 16]).unwrap();
        drop(st);
        let mut st = MobileAppState::load_or_create(path.clone()).unwrap();
        let mut seen_split = Vec::new();
        let mut seen_wrapped = Vec::new();
        let alias_3 = import_alias(false, [3; 16]);
        let alias_4 = import_alias(false, [4; 16]);
        recover_interrupted_installs(
            &mut st,
            |g| {
                seen_split.push(*g);
                *g == [1; 16]
            },
            |alias| {
                seen_wrapped.push(alias.to_string());
                alias == alias_3
            },
        )
        .unwrap();
        assert_eq!(seen_split, [[1; 16], [2; 16]]);
        assert_eq!(seen_wrapped, [alias_3, alias_4]);
        let mut st = MobileAppState::load_or_create(path.clone()).unwrap();
        assert_eq!(st.persisted.pending_split_installs, [[2; 16]]);
        assert_eq!(st.persisted.pending_wrapped_installs, [[4; 16]]);
        recover_interrupted_installs(&mut st, |_| true, |_| true).unwrap();
        let reloaded = MobileAppState::load_or_create(path).unwrap();
        assert!(reloaded.persisted.pending_split_installs.is_empty());
        assert!(reloaded.persisted.pending_wrapped_installs.is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn replacement_removes_only_certificates_from_the_matching_ca() {
        let key =
            |seed| PrivateKey::new(Ed25519Keypair::from_seed(&[seed; 32]).into(), "").unwrap();
        let subject = key(1);
        let a = key(2);
        let b = key(3);
        let issue = |ca: &PrivateKey, serial, valid_before| {
            let mut builder = Builder::new(
                vec![1; 32],
                subject.public_key().key_data().clone(),
                0,
                valid_before,
            )
            .unwrap();
            builder
                .serial(serial)
                .unwrap()
                .valid_principal("alice")
                .unwrap();
            UserCertificate::parse(&builder.sign(ca).unwrap().to_openssh().unwrap()).unwrap()
        };

        let old = issue(&a, 1, 100);
        let other_ca = issue(&b, 1, 100);
        let new = issue(&a, 2, 100);
        let expired_other_ca = issue(&b, 2, 40);
        let mut certs = vec![old, other_ca.clone(), expired_other_ca.clone()];
        assert!(!certs.contains(&new));

        install_certificate(&mut certs, new.clone());
        assert_eq!(certs, [other_ca, expired_other_ca, new.clone()]);
        assert!(certs.contains(&new));
    }

    #[test]
    fn certificate_approval_fields_are_lossless_and_preserve_principal_boundaries() {
        let key =
            |seed| PrivateKey::new(Ed25519Keypair::from_seed(&[seed; 32]).into(), "").unwrap();
        let subject = key(10);
        let ca = key(11);
        let issue = |key_id: &str, principals: &[&str]| {
            let mut builder =
                Builder::new(vec![1; 32], subject.public_key().key_data().clone(), 0, u64::MAX)
                    .unwrap();
            builder.serial(1).unwrap().key_id(key_id).unwrap();
            for p in principals {
                builder.valid_principal(*p).unwrap();
            }
            UserCertificate::parse(&builder.sign(&ca).unwrap().to_openssh().unwrap()).unwrap()
        };

        let single_with_comma = issue("cert-a", &["alice, root"]);
        let two_principals = issue("cert-a", &["alice", "root"]);
        let (_, p_single) = format_certificate_approval_fields(single_with_comma.details());
        let (_, p_two) = format_certificate_approval_fields(two_principals.details());
        assert_eq!(p_single, vec!["alice, root"]);
        assert_eq!(p_two, vec!["alice", "root"]);
        assert_ne!(p_single, p_two);

        let long_prefix = "p".repeat(70);
        let long_key_id_a = format!("{long_prefix}-alpha");
        let long_key_id_b = format!("{long_prefix}-beta");
        let cert_a = issue(&long_key_id_a, &[&format!("{long_prefix}-u1"), "bad\n\u{202E}user"]);
        let cert_b = issue(&long_key_id_b, &[&format!("{long_prefix}-u2"), r"bad\u{000A}\u{202E}user"]);
        let (id_a, pr_a) = format_certificate_approval_fields(cert_a.details());
        let (id_b, pr_b) = format_certificate_approval_fields(cert_b.details());
        assert_eq!(id_a, long_key_id_a);
        assert_eq!(id_b, long_key_id_b);
        assert_ne!(id_a, id_b);
        assert_eq!(pr_a[0], format!("{long_prefix}-u1"));
        assert_eq!(pr_b[0], format!("{long_prefix}-u2"));
        assert_eq!(pr_a[1], r"bad\u{000A}\u{202E}user");
        assert_eq!(pr_b[1], r"bad\\u{000A}\\u{202E}user");
        assert_ne!(pr_a[1], pr_b[1]);
    }

    #[test]
    fn certificate_approval_payload_uses_object_arrays_and_replaced_details() {
        let key =
            |seed| PrivateKey::new(Ed25519Keypair::from_seed(&[seed; 32]).into(), "").unwrap();
        let subject = key(20);
        let ca = key(21);
        let mut old_b =
            Builder::new(vec![1; 32], subject.public_key().key_data().clone(), 10, 500).unwrap();
        old_b
            .serial(7)
            .unwrap()
            .key_id("old\nid")
            .unwrap()
            .valid_principal("alice")
            .unwrap();
        let old_cert =
            UserCertificate::parse(&old_b.sign(&ca).unwrap().to_openssh().unwrap()).unwrap();

        let mut new_b =
            Builder::new(vec![2; 32], subject.public_key().key_data().clone(), 20, 400).unwrap();
        new_b
            .serial(8)
            .unwrap()
            .key_id("new-id")
            .unwrap()
            .valid_principal("alice")
            .unwrap()
            .critical_option_data("force-command", "echo hi\n".encode_vec().unwrap())
            .unwrap()
            .extension_data("permit-pty", [])
            .unwrap();
        let new_cert =
            UserCertificate::parse(&new_b.sign(&ca).unwrap().to_openssh().unwrap()).unwrap();

        let expires_at = 999u64.min(new_cert.details().valid_before);
        let payload = build_certificate_approval_action(
            "req_1",
            "Replace",
            "sub",
            "atlas",
            "0123456789abcdef",
            "work",
            "SHA256:keyfp",
            new_cert.details(),
            Some(old_cert.details()),
            expires_at,
        );
        assert_eq!(payload["desktopShortHash"], "0123456789abcdef");
        assert_eq!(payload["certFingerprint"], new_cert.details().fingerprint);
        assert_eq!(payload["expiresAt"], 400);
        assert_eq!(
            payload["criticalOptions"],
            serde_json::json!([{"name": "force-command", "value": r"echo hi\u{000A}"}])
        );
        assert_eq!(
            payload["extensions"],
            serde_json::json!([{"name": "permit-pty", "value": ""}])
        );
        assert_eq!(
            payload["replacedCertificate"],
            serde_json::json!({
                "certFingerprint": old_cert.details().fingerprint,
                "certKeyId": r"old\u{000A}id",
                "serial": "7",
                "validAfter": "10",
                "validBefore": "500",
                "principals": ["alice"],
            })
        );
        let fresh = build_certificate_approval_action(
            "req_2",
            "Attach",
            "sub",
            "atlas",
            "0123456789abcdef",
            "work",
            "SHA256:keyfp",
            new_cert.details(),
            None,
            expires_at,
        );
        assert!(fresh.get("replacedCertificate").is_none());
    }

    #[test]
    fn validate_import_wrappers_checks_mode_and_canonical_descriptions() {
        use passhkey_crypto::keys::SoftwareKeyPair;
        use passhkey_protocol::key_import::{
            hybrid_aes_key_description_der, signing_key_description_der,
        };

        fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if val.len() < 0x80 {
                out.push(val.len() as u8);
            } else if val.len() <= 0xff {
                out.extend_from_slice(&[0x81, val.len() as u8]);
            } else {
                out.push(0x82);
                out.extend_from_slice(&(val.len() as u16).to_be_bytes());
            }
            out.extend_from_slice(val);
            out
        }
        let wrap = |desc: &[u8]| {
            let mut body = Vec::new();
            body.extend_from_slice(&tlv(0x02, &[0]));
            body.extend_from_slice(&tlv(0x04, &[0x11; 256]));
            body.extend_from_slice(&tlv(0x04, &[0x22; 12]));
            body.extend_from_slice(desc);
            body.extend_from_slice(&tlv(0x04, &[0x33; 32]));
            body.extend_from_slice(&tlv(0x04, &[0x44; 16]));
            tlv(0x30, &body)
        };

        let ed_pk = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519)
            .unwrap()
            .public_key()
            .unwrap();
        let hybrid_pk = SoftwareKeyPair::generate(SshKeyAlgorithm::MlDsa44Ed25519)
            .unwrap()
            .public_key()
            .unwrap();
        let classical = hybrid_pk.hybrid_classical().unwrap();
        let ed_blob = ed_pk.to_ssh_blob();
        let hybrid_blob = hybrid_pk.to_ssh_blob();
        for invalidate in [false, true] {
            let ed = wrap(&signing_key_description_der(&ed_pk, invalidate).unwrap());
            let signing = wrap(&signing_key_description_der(&classical, invalidate).unwrap());
            let aes = wrap(&hybrid_aes_key_description_der(invalidate));
            let other_aes = wrap(&hybrid_aes_key_description_der(!invalidate));

            validate_import_wrappers(false, &ed_blob, &ed, &[], invalidate).unwrap();
            assert!(validate_import_wrappers(false, &ed_blob, &ed, &[], !invalidate).is_err());
            assert!(validate_import_wrappers(true, &ed_blob, &ed, &aes, invalidate).is_err());
            assert!(validate_import_wrappers(false, &ed_blob, &aes, &[], invalidate).is_err());

            validate_import_wrappers(true, &hybrid_blob, &signing, &aes, invalidate).unwrap();
            assert!(
                validate_import_wrappers(false, &hybrid_blob, &signing, &[], invalidate).is_err()
            );
            assert!(
                validate_import_wrappers(true, &hybrid_blob, &signing, &signing, invalidate)
                    .is_err()
            );
            for policy in [false, true] {
                assert!(
                    validate_import_wrappers(true, &hybrid_blob, &signing, &other_aes, policy)
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn imported_protection_must_match_the_grant() {
        for split in [false, true] {
            let (protection_tier, auth_policy) =
                passhkey_protocol::key_import::expected_import_protection(split);
            for invalidate in [false, true] {
                let mut result = GenerateKeyResult {
                    hardware_public_key_b64: None,
                    ssh_public_key_blob_b64: None,
                    sealed_seed_b64: split.then(|| "seed".into()),
                    protection_tier,
                    security_level: HardwareSecurityLevel::Tee,
                    auth_policy,
                    invalidate_on_biometric_enrollment: invalidate,
                };
                validate_import_protection(&result, split, invalidate).unwrap();
                assert!(validate_import_protection(&result, split, !invalidate).is_err());
                assert!(validate_import_protection(&result, !split, invalidate).is_err());
                result.security_level = HardwareSecurityLevel::Software;
                assert!(validate_import_protection(&result, split, invalidate).is_err());
            }
        }
    }

    #[test]
    fn validate_certificate_install_rejects_oversized_receipt() {
        use passhkey_crypto::keys::BiometricAuthPolicy;

        let subject = PrivateKey::new(Ed25519Keypair::from_seed(&[30; 32]).into(), "").unwrap();
        let blob = subject.public_key().to_bytes().unwrap();
        let pk = SshPublicKey::from_ssh_blob(&blob).unwrap();
        let make_cert = |ca_seed: u8, principals: usize| {
            let ca =
                PrivateKey::new(Ed25519Keypair::from_seed(&[ca_seed; 32]).into(), "").unwrap();
            let mut b =
                Builder::new(vec![1; 32], subject.public_key().key_data().clone(), 0, u64::MAX)
                    .unwrap();
            b.serial(1).unwrap().key_id("work").unwrap();
            for idx in 0..principals {
                b.valid_principal(format!("u{idx:02}-{}", "x".repeat(200)))
                    .unwrap();
            }
            UserCertificate::parse(&b.sign(&ca).unwrap().to_openssh().unwrap()).unwrap()
        };
        let mut summary = PublicKeySummary {
            key_id: "k1".into(),
            label: "work".into(),
            algorithm: SshKeyAlgorithm::Ed25519,
            fingerprint_sha256: pk.fingerprint_sha256(),
            ssh_public_key_blob: blob,
            certificates: Vec::new(),
            protection_tier: ProtectionTier::HardwareSigningKey,
            security_level: HardwareSecurityLevel::Tee,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        };
        let small = make_cert(31, 1);
        assert!(validate_certificate_install(vec![summary.clone()], 0, small).is_ok());
        // Push distinct-CA certificates until the 32 KiB JSON receipt limit trips.
        let mut rejected_err = None;
        for seed in 40..60u8 {
            let cert = make_cert(seed, 20);
            match validate_certificate_install(vec![summary.clone()], 0, cert) {
                Ok(updated) => summary = updated,
                Err(err) => {
                    rejected_err = Some(err);
                    break;
                }
            }
        }
        assert!(
            rejected_err
                .as_deref()
                .is_some_and(|e| e.contains("too large for import receipt")),
            "unexpected result: {rejected_err:?}"
        );
        assert!(serde_json::to_vec(&summary).unwrap().len() <= MAX_IMPORT_RECEIPT_BYTES);
    }
}
