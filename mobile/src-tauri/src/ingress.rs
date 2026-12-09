//! Authenticate and dispatch identically on BLE, foreground relay and cold FCM wakes.
//! The caller owns socket delivery. Replay counters are durable before prompts
//! are posted, and the state lock orders notification actions with cancellation.
use super::*;
use passhkey_protocol::request_state::KeySyncArrivalAction;
use passhkey_protocol::types::{KeyImportReply, KeyImportRequest};

pub(super) enum Source {
    Ble(Option<String>),
    Relay([u8; 16]),
}

pub(super) type ImportJob = Box<dyn FnOnce() -> anyhow::Result<PasshkeyEnvelope> + Send>;

/// Release the live cancellation slot and any unanswered TLS channel slot on
/// completion, rejection or a dropped job. The durable counter is never rolled back.
struct ImportClaim {
    shared: SharedState,
    pairing: [u8; 16],
    id: [u8; 16],
    req_digest: [u8; 64],
    responded: bool,
}

impl Drop for ImportClaim {
    fn drop(&mut self) {
        let mut s = self.shared.lock().unwrap();
        s.requests.finish_pending_import(self.pairing, self.id);
        if !self.responded {
            s.channel.discard(self.req_digest);
        }
        s.discard_cancelled_channels();
    }
}

#[derive(Default)]
pub(super) struct Outcome {
    pub view: Option<PendingApprovalView>,
    pub deferred: bool,
    pub rejected: Option<(String, String)>,
    pub dismissed: Vec<String>,
    pub reply: Option<PasshkeyEnvelope>,
    pub import: Option<ImportJob>,
    /// Signals once an import job has registered its prompt or begun native work;
    /// the boolean is `true` for certificate attachment.
    #[cfg(target_os = "android")]
    pub import_ready: Option<(bool, tokio::sync::oneshot::Receiver<()>)>,
    /// A handshake flight alone must not release the cold FCM wake budget.
    #[cfg(any(target_os = "android", test))]
    pub operational: bool,
}

impl Outcome {
    pub fn refresh<R: Runtime>(&self, app: &AppHandle<R>) {
        approval::dismiss_stale(app, self.dismissed.clone());
        let _ = app.emit("passhkey-activity-updated", ());
        let _ = app.emit("passhkey-pairing-updated", ());
    }
}

pub(super) fn process<R: Runtime>(
    app: Option<&AppHandle<R>>,
    shared: &SharedState,
    env: &PasshkeyEnvelope,
    source: Source,
) -> Result<Outcome, String> {
    if !env.header.is(EnvelopeKind::Operational) {
        return Err("ingress requires an operational TLS envelope".into());
    }
    let (transport, ch_transport, ble_device_addr, stream) = match source {
        Source::Ble(addr) => (
            ArrivalTransport::BluetoothLe,
            channel::ChannelTransport::Ble,
            addr,
            None,
        ),
        Source::Relay(stream) => (
            ArrivalTransport::Relay,
            channel::ChannelTransport::Relay,
            None,
            Some(stream),
        ),
    };
    // Declare `out` before `guard` so `ImportClaim::drop` never runs while
    // `SharedState` is still locked on an early return or unwind.
    let mut out = Outcome::default();
    let mut cancelled_imports = Vec::new();
    let mut guard = shared.lock().unwrap();
    let s = &mut *guard;
    let now = unix_now();
    let pairing = env.header.route_handle;
    s.check_transport(transport, pairing)?;
    s.retain_channels(now);
    let paired = snapshot_pairing_for_envelope(&s.persisted, pairing, now)
        .ok_or("received envelope for unknown or expired pairing")?;
    let psk = paired.psk;
    let hostname = paired.hostname.to_owned();
    let short_hash = paired.short_hash;

    // BLE and relay share one authenticated operational server. PairComplete
    // is opened only by the transient QR pairing session, never by this server.
    let (inner, hybrid) = match s
        .channel
        .receive(env, psk, ch_transport)
        .map_err(|e| e.to_string())?
    {
        channel::Arrival::Reply(reply) => {
            #[cfg(any(target_os = "android", test))]
            {
                out.operational = !channel::is_handshake(env);
            }
            out.reply = Some(reply);
            return Ok(out);
        }
        channel::Arrival::Duplicate => {
            // Duplicate also covers old sequences and buffered cancellations.
            // Only re-acknowledge an exact flight still awaiting a decision.
            out.deferred = transport == ArrivalTransport::Relay
                && s.requests.has_pending_flight(env.digest_sha512());
            return Ok(out);
        }
        channel::Arrival::Request { inner, hybrid } => (*inner, hybrid),
    };
    #[cfg(any(target_os = "android", test))]
    {
        out.operational = true;
    }
    let req_digest = env.digest_sha512();
    // Returns `Ok(true)` only when the channel slot was answered or handed off
    // to a live pending sign request or `ImportClaim`; every other exit discards it.
    let handled: Result<bool, String> = (|| match inner.payload.clone() {
        InnerPayload::SignRequest(req) if inner.msg_type == MsgType::SignRequest => {
            let request_handle = request_manager::make_request_handle(pairing, inner.request_id);
            if s.requests.is_terminal(pairing, &inner.request_id)
                || s.requests.peek_view_by_handle(&request_handle).is_some()
            {
                return Ok(false);
            }
            let allow_unverified = s.persisted.settings.allow_unverified_public_key;
            let prepared = prepare_sign_request_from_inner(
                &inner,
                req,
                req_digest,
                transport,
                ble_device_addr,
                &hostname,
                &short_hash,
                &s.key_summaries(),
                s.requests.known_hosts(),
                allow_unverified,
            );
            let prev_persisted = s.persisted.clone();
            let prev_requests = s.requests.clone();
            let rollback_sign = |s: &mut MobileAppState| {
                s.persisted = prev_persisted;
                s.requests = prev_requests;
                s.requests
                    .tracker
                    .record_rejected_sign_request(pairing, inner.request_id);
            };
            let view = match prepared {
                Ok(prepared) => {
                    s.requests
                        .commit_prepared_sign_request(prepared, now, allow_unverified)
                }
                Err(err) => {
                    if !s
                        .requests
                        .tracker
                        .record_rejected_sign_request(pairing, inner.request_id)
                    {
                        return Ok(false);
                    }
                    Err(err)
                }
            };
            let view = match view {
                Ok(Some(view)) => view,
                Ok(None) => return Ok(false),
                Err(err) => {
                    let reason = request_manager::sanitize_ui_display_bounded(
                        &err.to_string(),
                        request_manager::MAX_REJECTION_REASON_CHARS,
                        request_manager::MAX_REJECTION_REASON_BYTES,
                    );
                    let safe_host = request_manager::sanitize_ui_display_bounded(
                        &hostname,
                        request_manager::MAX_UI_DISPLAY_CHARS,
                        192,
                    );
                    s.record_activity(
                        ActivityKind::SignDenied,
                        "SSH Request Rejected".into(),
                        format!("from {safe_host} • {reason}"),
                        Some(transport),
                        None,
                        None,
                        None,
                    );
                    if let Err(save_err) = s.save() {
                        rollback_sign(s);
                        return Err(save_err);
                    }
                    if s.allow_rejection_notification(pairing, now) {
                        out.rejected =
                            Some((request_handle, format!("From {safe_host}: {reason}")));
                    }
                    return match s
                        .respond_sign(req_digest, SignResponsePayload::Denied { reason })
                    {
                        Ok(reply) => {
                            out.reply = Some(reply);
                            Ok(true)
                        }
                        Err(resp_err) => {
                            log_mobile(&format!("SignRequest rejection reply failed: {resp_err}"));
                            Ok(false)
                        }
                    };
                }
            };
            if !s
                .persisted
                .remote
                .remember(&view, pairing, inner.request_id, req_digest, stream)
            {
                s.requests.cancel_handle(&view.request_handle);
                if let Err(save_err) = s.save() {
                    rollback_sign(s);
                    return Err(save_err);
                }
                return Err("notification no longer matches the original request".into());
            }
            // Promote a pending pairing only after validation, replay check,
            // and session binding all succeed.
            let (_, cancelled, evicted_imports) =
                match confirm_or_update_pairing(s, pairing, true, now, true) {
                    Ok(res) => res,
                    Err(err) => {
                        rollback_sign(s);
                        return Err(err);
                    }
                };
            // Never expose a prompt before its replay counter is durable. On
            // failure roll back pairing/activity mutations without reopening the counter.
            if let Err(err) = s.save() {
                rollback_sign(s);
                return Err(err);
            }
            cancelled_imports.extend(evicted_imports);
            out.dismissed = cancelled;
            #[cfg(target_os = "android")]
            remote::android::show_approval(&view);
            out.deferred = true;
            out.view = Some(view);
            Ok(true)
        }
        InnerPayload::CancelRequest(cancel)
            if inner.msg_type == MsgType::CancelRequest
                && cancel.target_request_id == inner.request_id =>
        {
            let target_digest: [u8; 64] = inner
                .req_digest
                .as_deref()
                .and_then(|d| d.try_into().ok())
                .ok_or("CancelRequest missing 64-byte req_digest")?;
            if !s.requests.cancel_digest_matches(
                pairing,
                &cancel.target_request_id,
                &target_digest,
            ) {
                return Err("CancelRequest digest mismatch".into());
            }
            let cancelled_import = s.requests.take_pending_import_by_key(
                pairing,
                &cancel.target_request_id,
                &target_digest,
            );
            let peeked = s
                .requests
                .peek_sign_meta_by_key(pairing, &cancel.target_request_id);
            let prev_activity = s.persisted.activity.clone();
            let (dismissed, changed) =
                s.requests
                    .commit_cancel_request(pairing, &cancel, &target_digest);
            if let Some((view, protection_tier)) = &peeked
                && dismissed.is_some()
            {
                let (title, subtitle, message_hash, host_verified) =
                    format_sign_activity_details(view, None);
                s.record_activity(
                    ActivityKind::SignCancelled,
                    title,
                    subtitle,
                    Some(view.transport),
                    message_hash,
                    host_verified,
                    Some(*protection_tier),
                );
            }
            out.dismissed.extend(dismissed);
            if let Some(imp) = cancelled_import {
                cancelled_imports.push(imp);
            }
            if changed && let Err(err) = s.save() {
                s.persisted.activity = prev_activity;
                if out.dismissed.is_empty() && cancelled_imports.is_empty() {
                    return Err(err);
                }
                log_mobile(&format!(
                    "CancelRequest state save failed after dismiss: {err}"
                ));
            }
            Ok(false)
        }
        InnerPayload::KeySyncRequest { page } if inner.msg_type == MsgType::KeySync => {
            if s.requests
                .on_key_sync_request(pairing, inner.request_id, inner.expires_at, now)
                != KeySyncArrivalAction::Process
            {
                return Ok(false);
            }
            // Validate page encoding before promoting a pending pairing or saving.
            let payload = KeySyncPayload::for_page(
                &s.key_summaries(),
                s.persisted.key_revision,
                page,
            )
            .map_err(|e| e.to_string())?;
            let prev_persisted = s.persisted.clone();
            let prev_requests = s.requests.clone();
            let (_, cancelled, evicted_imports) =
                confirm_or_update_pairing(s, pairing, true, now, false)?;
            // A read-only sync page consumes a counter too.
            if let Err(err) = s.save() {
                s.persisted = prev_persisted;
                s.requests = prev_requests;
                return Err(err);
            }
            cancelled_imports.extend(evicted_imports);
            out.dismissed = cancelled;
            match s
                .channel
                .respond(req_digest, InnerPayload::KeySyncResponse(payload))
            {
                Ok(reply) => {
                    out.reply = Some(reply);
                    Ok(true)
                }
                Err(err) => {
                    log_mobile(&format!("KeySync reply failed: {err}"));
                    Ok(false)
                }
            }
        }
        InnerPayload::KeyImportRequest(operation) if inner.msg_type == MsgType::KeyImport => {
            if !s.requests.consume_import(&inner, now) {
                return Ok(false);
            }
            let is_cert = matches!(operation, KeyImportRequest::ReplaceCertificate { .. });
            // Private-key import requires a hybrid `passhkey/import/1` channel;
            // reject non-hybrid attempts without promoting a pending pairing.
            if !is_cert && !hybrid {
                s.requests.finish_pending_import(pairing, inner.request_id);
                let prev_persisted = s.persisted.clone();
                if let Err(err) = s.save() {
                    s.persisted = prev_persisted;
                    return Err(err);
                }
                return match s.channel.respond(
                    req_digest,
                    InnerPayload::KeyImportReply(KeyImportReply::Rejected),
                ) {
                    Ok(reply) => {
                        out.reply = Some(reply);
                        Ok(true)
                    }
                    Err(err) => {
                        log_mobile(&format!("KeyImport rejection reply failed: {err}"));
                        Ok(false)
                    }
                };
            }
            let prev_persisted = s.persisted.clone();
            let prev_requests = s.requests.clone();
            let (_, cancelled, evicted_imports) =
                match confirm_or_update_pairing(s, pairing, true, now, false) {
                    Ok(res) => res,
                    Err(err) => {
                        s.requests.finish_pending_import(pairing, inner.request_id);
                        return Err(err);
                    }
                };
            // Commit the high-water mark and implicit pairing confirmation
            // before UI, key installation or reply.
            if let Err(err) = s.save() {
                s.persisted = prev_persisted;
                s.requests = prev_requests;
                s.requests.finish_pending_import(pairing, inner.request_id);
                return Err(err);
            }
            cancelled_imports.extend(evicted_imports);
            out.dismissed = cancelled;
            // Certificates are public and can be reviewed via a native notification.
            // Private-key import still requires a foreground app.
            if app.is_some() || is_cert {
                let (import_kind, expires_at, key_id) = match &operation {
                    KeyImportRequest::ReplaceCertificate { certificate } => {
                        let key_id = s
                            .persisted
                            .keys
                            .iter()
                            .find(|k| k.summary.ssh_public_key_blob == certificate.subject())
                            .map(|k| k.summary.key_id.clone());
                        (
                            request_manager::PendingImportKind::Certificate,
                            inner.expires_at.min(certificate.details().valid_before),
                            key_id,
                        )
                    }
                    _ => (
                        request_manager::PendingImportKind::PrivateKey,
                        inner.expires_at,
                        None,
                    ),
                };
                s.requests.register_pending_import(
                    pairing,
                    inner.request_id,
                    req_digest,
                    transport,
                    import_kind,
                    expires_at,
                    key_id,
                );
                #[cfg(target_os = "android")]
                let ready_tx = {
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    out.import_ready = Some((is_cert, rx));
                    Some(tx)
                };
                #[cfg(not(target_os = "android"))]
                let ready_tx = None;
                let mut claim = ImportClaim {
                    shared: Arc::clone(shared),
                    pairing,
                    id: inner.request_id,
                    req_digest,
                    responded: false,
                };
                let app = app.cloned();
                out.import = Some(Box::new(move || {
                    let result = key_import::handle(
                        app.as_ref(),
                        &claim.shared,
                        &inner,
                        operation,
                        transport,
                        ready_tx,
                    )
                    .unwrap_or(KeyImportReply::Rejected);
                    let reply = {
                        let mut s = claim.shared.lock().unwrap();
                        let reply = s
                            .channel
                            .respond(req_digest, InnerPayload::KeyImportReply(result));
                        if reply.is_ok() {
                            claim.responded = true;
                        }
                        reply
                    };
                    drop(claim);
                    reply
                }));
                Ok(true)
            } else {
                s.requests.finish_pending_import(pairing, inner.request_id);
                match s.channel.respond(
                    req_digest,
                    InnerPayload::KeyImportReply(KeyImportReply::Rejected),
                ) {
                    Ok(reply) => {
                        out.reply = Some(reply);
                        Ok(true)
                    }
                    Err(err) => {
                        log_mobile(&format!("KeyImport rejection reply failed: {err}"));
                        Ok(false)
                    }
                }
            }
        }
        _ => Err("unexpected TLS request payload or metadata".into()),
    })();
    if !matches!(handled, Ok(true)) {
        s.channel.discard(req_digest);
    }
    s.discard_cancelled_channels();
    drop(guard);
    #[cfg(target_os = "android")]
    approval::cancel_android_imports(&cancelled_imports);
    #[cfg(not(target_os = "android"))]
    let _ = cancelled_imports;
    handled?;
    Ok(out)
}

pub(super) fn ble<R: Runtime>(
    app: &AppHandle<R>,
    shared: &SharedState,
    env: &PasshkeyEnvelope,
    addr: Option<String>,
) -> Result<Option<PendingApprovalView>, String> {
    let out = process(Some(app), shared, env, Source::Ble(addr.clone()))?;
    out.refresh(app);
    remote::flush_revocations(shared.clone());
    let native = app.state::<PasshkeyNative<R>>();
    if let Some((handle, reason)) = out.rejected {
        let _ = native.show_error_notification(handle, "SSH Request Rejected".into(), reason);
    }
    #[cfg(not(target_os = "android"))]
    if let Some(view) = &out.view {
        let _ = app.emit("passhkey-approval-request", view);
    }
    if out.reply.is_some() || out.import.is_some() {
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            let reply = match out.import {
                Some(job) => tauri::async_runtime::spawn_blocking(job)
                    .await
                    .ok()
                    .and_then(Result::ok),
                None => out.reply,
            };
            if let Some(reply) = reply
                && let Err(e) = send_ble(&app, addr, &reply)
            {
                log_mobile(&e);
            }
        });
    }
    Ok(out.view)
}

pub(super) fn send_ble_blob<R: Runtime>(
    app: &AppHandle<R>,
    addr: Option<String>,
    payload: &[u8],
) -> Result<(), String> {
    let tagged = tag_ble_message(BleWireKind::EncryptedBlob, payload);
    let id = u32::from_le_bytes(random_bytes().map_err(|e| e.to_string())?);
    app.state::<PasshkeyNative<R>>()
        .send_ble_response(STANDARD.encode(tagged), id, addr)
        .map_err(|e| e.to_string())
}

pub(super) fn send_ble<R: Runtime>(
    app: &AppHandle<R>,
    addr: Option<String>,
    env: &PasshkeyEnvelope,
) -> Result<(), String> {
    send_ble_blob(app, addr, &env.to_bytes())
}
