//! Shared transitions for foreground requests and the Android notification activity.
use super::*;
use crate::request_manager::ImmutablePendingRequest;

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct PolicyCancelled {
    pub signs: Vec<String>,
    pub imports: Vec<PendingImportHandle>,
}

impl MobileAppState {
    pub(super) fn respond_sign(
        &mut self,
        digest: [u8; 64],
        payload: SignResponsePayload,
    ) -> Result<PasshkeyEnvelope, String> {
        self.channel
            .respond(digest, InnerPayload::SignResponse(payload))
            .map_err(|err| err.to_string())
    }

    /// Stage policy, trust and request transitions together under the state
    /// lock. Neither the live authorizer nor Android sees a failed edit.
    /// Callers must pass returned `imports` to `cancel_android_imports` after
    /// dropping `SharedState`.
    pub(super) fn commit_policy(
        &mut self,
        edit: impl FnOnce(&mut PersistedMobileState, &mut PhoneRequestManager) -> Result<(), String>,
    ) -> Result<PolicyCancelled, String> {
        let mut next = self.persisted.clone();
        let mut requests = self.requests.clone();
        edit(&mut next, &mut requests)?;
        next.known_hosts = requests.known_hosts().to_vec();
        let mut cancelled = Vec::new();
        let mut cancelled_imports = Vec::new();
        let disabling_remote =
            self.persisted.settings.remote_enabled && !next.settings.remote_enabled;
        let wake_url_changed = self.persisted.settings.wake_url != next.settings.wake_url;
        if disabling_remote {
            cancelled = next.remote.cancel_sessions(&mut requests);
            cancelled_imports = requests.cancel_transport_imports(ArrivalTransport::Relay);
        }
        let disabling_ble =
            self.persisted.settings.ble_server_enabled && !next.settings.ble_server_enabled;
        if disabling_ble {
            cancelled.extend(requests.cancel_transport(ArrivalTransport::BluetoothLe));
            cancelled_imports
                .extend(requests.cancel_transport_imports(ArrivalTransport::BluetoothLe));
        }
        if next.known_hosts != self.persisted.known_hosts
            || next.settings.allow_unverified_public_key
                != self.persisted.settings.allow_unverified_public_key
        {
            cancelled
                .extend(requests.cancel_stale_approvals(next.settings.allow_unverified_public_key));
        }

        Self::write_snapshot(&self.state_path, &mut next, &mut requests)?;
        self.persisted = next;
        self.requests = requests;
        if disabling_remote || wake_url_changed {
            self.abort_relay_pairings();
        }
        if disabling_ble {
            self.ble_reassemblers.clear();
            self.pending_ble_hello = None;
            if let Some(attempt) = self.pending_qr.take() {
                attempt.changed.notify_one();
            }
        }
        self.discard_cancelled_channels();
        self.retain_channels(unix_now());
        #[cfg(target_os = "android")]
        remote::android::saved(self);
        Ok(PolicyCancelled {
            signs: cancelled,
            imports: cancelled_imports,
        })
    }

    /// A first-use pin is a policy edit even when it originates in the signing UI.
    pub(super) fn save_approved(
        &mut self,
        view: &PendingApprovalView,
        server_name: Option<&str>,
        now: u64,
    ) -> Result<PolicyCancelled, String> {
        if let HostVerificationSummary::VerifiedNewHost {
            host_key_fingerprint,
            host_key_algorithm,
            ..
        } = &view.host_verification
            && let Some(name) = server_name.map(str::trim).filter(|n| !n.is_empty())
        {
            return self.commit_policy(|_, requests| {
                requests.upsert_known_host(KnownHostEntry {
                    host: name.to_owned(),
                    host_key_fingerprint: host_key_fingerprint.clone(),
                    host_key_algorithm: host_key_algorithm.clone(),
                    first_seen_at: now,
                })
            });
        }
        self.save()?;
        Ok(PolicyCancelled::default())
    }

    pub(super) fn begin_sign_approval(
        &mut self,
        handle: &str,
        now: u64,
    ) -> Result<(ImmutablePendingRequest, StoredMobileKey, Vec<u8>), String> {
        let pairings: Vec<_> = self
            .persisted
            .paired_desktops
            .iter()
            .map(|d| d.pairing_id)
            .collect();
        let snap = match self.requests.begin_authorizing(handle, &pairings, now) {
            Ok(snap) => snap,
            Err(e) => {
                self.discard_cancelled_channels();
                return Err(e.to_string());
            }
        };
        let prepared = (|| -> Result<_, String> {
            self.check_transport(snap.transport, snap.pairing_id)?;
            let key = snap
                .signing_key(&self.persisted.keys, now)
                .map_err(|e| e.to_string())?;
            request_manager::validate_sign_flags(key.summary.algorithm, snap.flags)
                .map_err(|e| e.to_string())?;
            let payload = match key.summary.algorithm {
                SshKeyAlgorithm::MlDsa44Ed25519 => {
                    composite_message_representative(LABEL_MLDSA44_ED25519, b"", &snap.raw_ssh_data)
                        .map_err(|e| e.to_string())?
                }
                SshKeyAlgorithm::MlDsa87P384 => {
                    composite_message_representative(LABEL_MLDSA87_P384, b"", &snap.raw_ssh_data)
                        .map_err(|e| e.to_string())?
                }
                _ => snap.raw_ssh_data.clone(),
            };
            Ok((key.clone(), payload))
        })();
        match prepared {
            Ok((key, payload)) => Ok((snap, key, payload)),
            Err(reason) => {
                self.fail_authorization(handle, &reason)?;
                Err(reason)
            }
        }
    }

    /// Validate the hardware result while rollback is still possible. Only then
    /// consume the request and recheck cancellation, certificates and expiry.
    pub(super) fn finish_sign_approval(
        &mut self,
        handle: &str,
        hardware_signature: Option<&str>,
        ssh_signature: Option<&str>,
    ) -> Result<(ImmutablePendingRequest, Vec<u8>), String> {
        let req = self
            .requests
            .authorizing(handle)
            .ok_or("request was cancelled or expired during biometrics")?;
        let assembled = (|| {
            self.check_transport(req.transport, req.pairing_id)?;
            let key = self
                .persisted
                .keys
                .iter()
                .find(|key| key.summary.key_id == req.key_id)
                .ok_or("key no longer exists")?;
            assemble_ssh_signature(
                &key.summary,
                &req.raw_ssh_data,
                req.flags,
                hardware_signature,
                ssh_signature,
            )
        })();
        let signature = match assembled {
            Ok(signature) => signature,
            Err(reason) => {
                self.fail_authorization(handle, &reason)?;
                return Err(reason);
            }
        };
        let pairings: Vec<_> = self
            .persisted
            .paired_desktops
            .iter()
            .map(|d| d.pairing_id)
            .collect();
        let committed = match self.requests.commit_authorizing(
            handle,
            &pairings,
            &self.persisted.keys,
            unix_now(),
        ) {
            Ok(committed) => committed,
            Err(e) => {
                self.discard_cancelled_channels();
                return Err(e.to_string());
            }
        };
        Ok((committed, signature))
    }

    pub(super) fn approve_and_respond(
        &mut self,
        handle: &str,
        hardware_signature: Option<&str>,
        ssh_signature: Option<&str>,
        server_name: Option<&str>,
    ) -> Result<(ImmutablePendingRequest, PasshkeyEnvelope, PolicyCancelled), String> {
        let prev_requests = self.requests.clone();
        let (committed, ssh_signature_blob) =
            self.finish_sign_approval(handle, hardware_signature, ssh_signature)?;
        let prev_persisted = self.persisted.clone();
        let now = unix_now();
        self.touch_desktop_last_used(committed.pairing_id, now);
        let (title, subtitle, message_hash, host_verified) =
            format_sign_activity_details(&committed.view, server_name);
        self.record_activity(
            ActivityKind::SignApproved,
            title,
            subtitle,
            Some(committed.transport),
            message_hash,
            host_verified,
            Some(committed.protection_tier),
        );
        let dismissed = match self.save_approved(&committed.view, server_name, now) {
            Ok(dismissed) => dismissed,
            Err(err) => {
                self.persisted = prev_persisted;
                self.requests = prev_requests;
                self.requests.revert_authorizing(handle);
                return Err(err);
            }
        };
        // A successful respond caches a replayable signature. Save trust
        // first, and compensate only if no reply could enter that cache.
        match self.respond_sign(
            committed.req_digest,
            SignResponsePayload::Approved { ssh_signature_blob },
        ) {
            Ok(reply) => Ok((committed, reply, dismissed)),
            Err(reason) => {
                self.persisted = prev_persisted;
                self.requests = prev_requests;
                self.requests.cancel_handle(handle);
                self.channel.discard(committed.req_digest);
                self.discard_cancelled_channels();
                self.save_sign_failure(&committed.view, committed.protection_tier, &reason)?;
                Err(reason)
            }
        }
    }

    pub(super) fn deny_and_respond(
        &mut self,
        handle: &str,
    ) -> Result<(ImmutablePendingRequest, PasshkeyEnvelope), String> {
        let now = unix_now();
        let snap = self
            .requests
            .pending_by_handle(handle, now)
            .ok_or("request unavailable")?;
        self.check_transport(snap.transport, snap.pairing_id)?;
        let prev_persisted = self.persisted.clone();
        let pending = match self.requests.deny_pending(handle, now) {
            Ok(pending) => pending,
            Err(e) => {
                self.discard_cancelled_channels();
                return Err(e.to_string());
            }
        };
        self.touch_desktop_last_used(pending.pairing_id, now);
        let (title, subtitle, message_hash, host_verified) =
            format_sign_activity_details(&pending.view, None);
        self.record_activity(
            ActivityKind::SignDenied,
            title,
            subtitle,
            Some(pending.transport),
            message_hash,
            host_verified,
            Some(pending.protection_tier),
        );
        if let Err(err) = self.save() {
            // Fail closed: keep an explicitly denied request removed in memory
            // and drop its channel slot so it can never be approved later.
            self.persisted = prev_persisted;
            self.persisted.remote.remove_session(handle);
            self.channel.discard(pending.req_digest);
            self.discard_cancelled_channels();
            return Err(err);
        }
        let reply = match self.respond_sign(
            pending.req_digest,
            SignResponsePayload::Denied {
                reason: SignResponsePayload::USER_DENIED.into(),
            },
        ) {
            Ok(reply) => reply,
            Err(err) => {
                self.channel.discard(pending.req_digest);
                return Err(err);
            }
        };
        Ok((pending, reply))
    }

    /// Only log an actual rollback: a concurrent cancellation/denial is already terminal.
    pub(super) fn fail_authorization(&mut self, handle: &str, reason: &str) -> Result<(), String> {
        if self.requests.revert_authorizing(handle)
            && let Some((view, protection_tier)) = self.requests.peek_sign_meta_by_handle(handle)
        {
            self.save_sign_failure(&view, protection_tier, reason)?;
        }
        Ok(())
    }

    fn save_sign_failure(
        &mut self,
        view: &PendingApprovalView,
        protection_tier: ProtectionTier,
        reason: &str,
    ) -> Result<(), String> {
        let (title, _, message_hash, host_verified) = format_sign_activity_details(view, None);
        let safe_reason = request_manager::sanitize_ui_display_bounded(
            reason,
            request_manager::MAX_REJECTION_REASON_CHARS,
            request_manager::MAX_REJECTION_REASON_BYTES,
        );
        self.record_activity(
            ActivityKind::SignFailed,
            title,
            format!("{}: {safe_reason}", view.paired_desktop_hostname),
            Some(view.transport),
            message_hash,
            host_verified,
            Some(protection_tier),
        );
        self.save().map_err(|e| format!("{reason}; {e}"))
    }
}

pub(super) fn change_policy<R: Runtime>(
    app: &AppHandle<R>,
    shared: &SharedState,
    edit: impl FnOnce(&mut MobileSettings, &mut PhoneRequestManager) -> Result<(), String>,
) -> Result<MobileSettings, String> {
    let (settings, cancelled) = {
        let mut s = shared.lock().unwrap();
        let cancelled = s.commit_policy(|next, requests| edit(&mut next.settings, requests))?;
        (s.persisted.settings.clone(), cancelled)
    };
    #[cfg(target_os = "android")]
    cancel_android_imports(&cancelled.imports);
    dismiss_stale(app, cancelled.signs);
    Ok(settings)
}

#[cfg(target_os = "android")]
pub(super) fn cancel_android_imports(imports: &[request_manager::PendingImportHandle]) {
    for imp in imports {
        let payload = match imp.kind {
            request_manager::PendingImportKind::Certificate => serde_json::json!({
                "action": "cancelCertificate",
                "requestHandle": imp.handle,
            }),
            request_manager::PendingImportKind::PrivateKey => {
                let mut obj = serde_json::json!({
                    "action": "cancelImport",
                    "requestHandle": imp.handle,
                });
                if let Some(alias) = &imp.alias {
                    obj["alias"] = serde_json::Value::String(alias.clone());
                }
                obj
            }
        };
        remote::android::action(payload);
    }
}

pub(super) fn dismiss_stale<R: Runtime>(app: &AppHandle<R>, handles: Vec<String>) {
    for handle in handles {
        let _ = app
            .state::<PasshkeyNative<R>>()
            .dismiss_notification(handle.clone());
        let _ = app.emit("passhkey-approval-dismiss", &handle);
    }
}
