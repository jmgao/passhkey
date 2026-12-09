//! JNI entry points run on Android worker threads, including before Tauri has
//! created an Activity. Never store network keys in intents or notification extras.
use super::*;
use crate::request_manager::ImmutablePendingRequest;
use jni::{
    JNIEnv,
    objects::{JClass, JString},
};
use passhkey_protocol::{
    remote::{Offer, Phone},
    wake::Confirmation,
};
use serde_json::json;
use std::sync::LazyLock;

mod peers;
mod ui;

pub(crate) use peers::{Peers, saved, start};
pub(crate) use ui::{
    action, await_certificate, ble_running, delete_key, foreground, service_command, show_approval,
    state_dir,
};
const BUDGET: Duration = Duration::from_secs(7);
const CERT_NOTIFY_GRACE: Duration = Duration::from_millis(250);
const RECEIPT_TIMEOUT_MSG: &str = "timed out waiting for authenticated receipt";
static ACTIVITY: LazyLock<activity::Activity> = LazyLock::new(activity::Activity::default);
static INGRESS_PERMITS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);

pub(crate) fn has_active_work() -> bool {
    ACTIVITY.is_active()
}

fn jni_string(env: &mut JNIEnv<'_>, value: &JString<'_>) -> Option<String> {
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

fn run<T>(future: impl std::future::Future<Output = anyhow::Result<T>>) -> Result<T, String> {
    tauri::async_runtime::block_on(async {
        timeout(BUDGET, future)
            .await
            .map_err(|_| "Relay operation timed out".to_string())?
            .map_err(|e| e.to_string())
    })
}

fn state(dir: &str) -> anyhow::Result<SharedState> {
    let dir = std::path::Path::new(dir);
    ensure!(
        LIVE_STATE.get().is_some() || default_mobile_state_path(dir).exists(),
        "app not initialized"
    );
    let shared = get_or_init_live_state(dir).map_err(anyhow::Error::msg)?;
    start(&shared);
    start_expiry_worker(&shared);
    Ok(shared)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_passhkey_plugin_PasshkeyPlugin_nativeOnFcmToken(
    mut env: JNIEnv,
    _: JClass,
    dir: JString,
    token: JString,
    app_id: JString,
) {
    let Some(dir) = jni_string(&mut env, &dir) else {
        return;
    };
    let Some(token) = jni_string(&mut env, &token) else {
        return;
    };
    let Some(app_id) = jni_string(&mut env, &app_id) else {
        return;
    };
    let Ok(shared) = state(&dir) else {
        return;
    };
    if run(setup::rotate_token(&shared, app_id, token)).is_err() {
        log_mobile("FCM registration refresh failed");
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_passhkey_plugin_WakeBridge_nativeConfirm(
    mut env: JNIEnv,
    _: JClass,
    dir: JString,
    challenge: JString,
) {
    let Some(dir) = jni_string(&mut env, &dir) else {
        return;
    };
    let Some(challenge) = jni_string(&mut env, &challenge) else {
        return;
    };
    let Ok(shared) = state(&dir) else {
        return;
    };
    let (client, token_hash, phone) = {
        let s = shared.lock().unwrap();
        let Some((client, token_hash)) = setup::confirmation_target(&s.persisted, unix_now())
        else {
            return;
        };
        (client, token_hash, s.phone_id.clone())
    };
    let broker_id = client.id();
    let confirmed = run(async {
        let confirmation = Confirmation::new(&phone, broker_id, token_hash, challenge)?;
        client
            .confirm(&confirmation)
            .await
            .map_err(anyhow::Error::from)
    });
    if confirmed.is_ok() {
        let mut s = shared.lock().unwrap();
        if s.persisted
            .remote
            .enrolling
            .as_ref()
            .is_some_and(|e| e.broker.id() == broker_id && e.token_hash == token_hash)
        {
            s.persisted.remote.enrolling = None;
        }
    } else {
        log_mobile("FCM confirmation failed");
    }
}

async fn receive(
    shared: &SharedState,
    pairing: [u8; 16],
    phone: Phone,
    offer: Offer,
    lifetime: peers::Lifetime,
    work: activity::Work<'static>,
) -> anyhow::Result<()> {
    let mut link = phone.accept(offer)?;
    let request = link.receive_request()?;
    ensure!(
        request.header.route_handle == pairing,
        "relay route mismatch"
    );
    ensure!(lifetime.has_changed().is_ok(), "remote pairing stopped");
    let stream = link.stream();
    let is_handshake_req = channel::is_handshake(&request);
    let permit = INGRESS_PERMITS
        .acquire()
        .await
        .map_err(|_| anyhow::anyhow!("ingress unavailable"))?;
    let shared_for_ingress = shared.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let _permit = permit;
        let app = NATIVE_APP_HANDLE.get().filter(|_| ui::foreground());
        ingress::process(
            app,
            &shared_for_ingress,
            &request,
            ingress::Source::Relay(stream),
        )
    })
    .await?
    .map_err(anyhow::Error::msg)?;
    flush_revocations(shared.clone());
    for handle in result.dismissed {
        ui::action(json!({"action":"dismiss", "requestHandle":handle}));
    }
    if let Some(app) = NATIVE_APP_HANDLE.get() {
        let _ = app.emit("passhkey-activity-updated", ());
        let _ = app.emit("passhkey-pairing-updated", ());
    }
    if result.deferred || result.import.is_some() {
        // Delivery acknowledgement only; validation and notification do not wait on it.
        let _ = timeout(Duration::from_secs(1), link.acknowledge()).await;
    }
    if let Some(job) = result.import {
        let ready = result.import_ready;
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        // User approval can take longer than the FCM processing budget.
        tauri::async_runtime::spawn(peers::while_live(lifetime, async move {
            let res = async {
                let reply = tauri::async_runtime::spawn_blocking(job).await??;
                timeout(BUDGET, link.respond(&reply)).await??;
                Ok::<_, anyhow::Error>(())
            }
            .await;
            let _ = done_tx.send(());
            res
        }));
        if let Some((is_cert, ready_rx)) = ready {
            match ready_rx.await {
                Ok(()) if is_cert => {
                    // `awaitCertificate` posts the notification right before blocking
                    // without a separate callback; wait briefly before releasing the wake.
                    tokio::select! {
                        _ = done_rx => {}
                        _ = tokio::time::sleep(CERT_NOTIFY_GRACE) => {}
                    }
                }
                Ok(()) => {}
                Err(_) => {
                    let _ = done_rx.await;
                }
            }
        }
        work.complete();
        return Ok(());
    }
    if let Some((handle, body)) = result.rejected {
        ui::action(json!({"action":"reject", "requestHandle":handle,
            "title":"SSH Request Rejected", "body":body}));
    }
    let handshake = result.reply.is_some() && is_handshake_req;
    if let Some(reply) = result.reply {
        link.respond(&reply).await?;
    }
    if result.operational {
        work.complete();
    } else if handshake {
        work.intermediate();
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_passhkey_plugin_WakeBridge_nativeWake(
    mut env: JNIEnv,
    _: JClass,
    dir: JString,
) {
    let deadline = tokio::time::Instant::now() + BUDGET;
    // Snapshot before startup: the persistent reader may complete the work
    // during init or probing, and may already have a job in flight.
    let waiter = ACTIVITY.watch();
    let Some(dir) = jni_string(&mut env, &dir) else {
        return;
    };
    let Ok(shared) = state(&dir) else {
        return;
    };
    tauri::async_runtime::block_on(async {
        let _ = tokio::time::timeout_at(deadline, async {
            run_expiry_maintenance(&shared, NATIVE_APP_HANDLE.get()).await;
            flush_revocations(shared.clone());
            peers::reconnect(&shared, waiter).await;
        })
        .await;
    });
}

/// The local reply route is not a liveness check.
pub(crate) struct LiveLink {
    phone: Phone,
    stream: [u8; 16],
    lifetime: peers::Lifetime,
}

fn fetch(shared: &SharedState, handle: &str) -> anyhow::Result<Option<LiveLink>> {
    let mut s = shared.lock().unwrap();
    let now = unix_now();
    let pending = s
        .requests
        .pending_by_handle(handle, now)
        .context("request unavailable")?;
    pending.signing_key(&s.persisted.keys, now)?;
    if pending.transport == ArrivalTransport::BluetoothLe {
        s.check_ble_enabled().map_err(anyhow::Error::msg)?;
        return Ok(None);
    }
    let desc = s
        .persisted
        .remote
        .sessions
        .get(handle)
        .context("request unavailable")?;
    ensure!(
        pending_matches(&s, handle, desc, now)?,
        "request no longer pending"
    );
    // No network replay: if the original process died, there is no TLS state
    // to reattach to the notification. A retained process already has the request.
    let (pairing, stream) = (desc.pairing, desc.stream);
    let (phone, lifetime) = peers::endpoint(&mut s, shared, pairing)?;
    Ok(Some(LiveLink {
        phone,
        stream,
        lifetime,
    }))
}

pub(crate) fn acquire(dir: &str, handle: &str) -> Result<Option<LiveLink>, String> {
    let shared = state(dir).map_err(|e| e.to_string())?;
    fetch(&shared, handle).map_err(|e| e.to_string())
}

pub(crate) fn preflight(dir: &str, handle: &str) -> Result<(), String> {
    acquire(dir, handle).map(drop)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_passhkey_plugin_SignApprovalActivity_nativeGetApprovalRequest<
    'a,
>(
    mut env: JNIEnv<'a>,
    _: JClass<'a>,
    dir: JString<'a>,
    handle: JString<'a>,
) -> JString<'a> {
    let mut task = || -> anyhow::Result<String> {
        let dir = jni_string(&mut env, &dir).context("invalid dir")?;
        let handle = jni_string(&mut env, &handle).context("invalid handle")?;
        let shared = state(&dir)?;
        fetch(&shared, &handle)?;
        let view = shared
            .lock()
            .unwrap()
            .requests
            .pending_view_by_handle(&handle, unix_now())
            .context("not pending")?;
        Ok(serde_json::to_string(&view)?)
    };
    task()
        .ok()
        .and_then(|s| env.new_string(s).ok())
        .unwrap_or_default()
}

pub(crate) fn dispatch(
    link: Option<LiveLink>,
    pending: &ImmutablePendingRequest,
    response: &PasshkeyEnvelope,
    dismiss: Vec<String>,
) -> Result<String, String> {
    match (pending.transport, link) {
        (ArrivalTransport::Relay, Some(live)) => {
            // The decision is already persisted and cached for TLS retry; do not
            // report a receipt timeout as a failed approval or denial.
            let error = tauri::async_runtime::block_on(async {
                match timeout(
                    BUDGET,
                    peers::while_live(live.lifetime, live.phone.respond(live.stream, response)),
                )
                .await
                {
                    Ok(Ok(())) => None,
                    Err(_) => {
                        log_mobile("Relay response receipt timed out after decision was persisted");
                        None
                    }
                    Ok(Err(err)) if err.to_string() == RECEIPT_TIMEOUT_MSG => {
                        log_mobile("Relay response receipt timed out after decision was persisted");
                        None
                    }
                    Ok(Err(err)) => Some(err.to_string()),
                }
            });
            Ok(json!({"transport":"relay","dismissHandles":dismiss,"error":error}).to_string())
        }
        (ArrivalTransport::BluetoothLe, None) => {
            let payload = tag_ble_message(BleWireKind::EncryptedBlob, &response.to_bytes());
            let id = i32::from_le_bytes(random_bytes().map_err(|e| e.to_string())?);
            Ok(json!({"transport":"bluetooth_le","dismissHandles":dismiss,"bleDeviceAddr":pending.ble_device_addr,"bleTaggedB64":STANDARD.encode(payload),"bleTransferId":id}).to_string())
        }
        _ => Err("approval transport changed".into()),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_passhkey_plugin_WakeBridge_nativeDenyPendingRequest<'a>(
    mut env: JNIEnv<'a>,
    _: JClass<'a>,
    dir: JString<'a>,
    handle: JString<'a>,
) -> JString<'a> {
    let mut task = || -> anyhow::Result<String> {
        let dir = jni_string(&mut env, &dir).context("invalid dir")?;
        let handle = jni_string(&mut env, &handle).context("invalid handle")?;
        let shared = state(&dir)?;
        let link = fetch(&shared, &handle)?;
        let (pending, response) = shared
            .lock()
            .unwrap()
            .deny_and_respond(&handle)
            .map_err(anyhow::Error::msg)?;
        dispatch(link, &pending, &response, vec![]).map_err(anyhow::Error::msg)
    };
    task()
        .ok()
        .and_then(|s| env.new_string(s).ok())
        .unwrap_or_default()
}
