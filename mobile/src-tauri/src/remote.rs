//! Remote pairing and wake state. On Android this is inside the same Keystore-
//! sealed transaction as the pairings and request counters.
use super::*;
use anyhow::{Context, ensure};
#[cfg(test)]
use passhkey_protocol::wake::Credentials;
use passhkey_protocol::{
    remote::{Broker, BrokerError, Link},
    request_state::RequestLifecycle,
    wake::{self, AndroidConfig, PhoneBearer, Registration, Revocation, Routed},
};
use tokio::time::timeout;

#[cfg(any(target_os = "android", test))]
mod activity;
#[cfg(target_os = "android")]
pub(super) mod android;
#[cfg(test)]
mod tests;

mod setup;
use setup::broker;
pub(super) use setup::{configure, enabled as is_enabled, refresh, registration_in_flight, set_url};

const MAX_ACKED_BROKERS: usize = 8;
const REVOKE_BACKOFF_BASE_SECS: u64 = 5;
const REVOKE_BACKOFF_MAX_SECS: u64 = 300;

struct FlushState {
    in_flight: bool,
    rerun: bool,
    failures: u32,
    retry_after_unix: u64,
}

static FLUSH_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
// Lock order: `SharedState` -> `FLUSH_STATE` (never lock `SharedState` inside `FLUSH_STATE`).
static FLUSH_STATE: Mutex<FlushState> = Mutex::new(FlushState {
    in_flight: false,
    rerun: false,
    failures: 0,
    retry_after_unix: 0,
});

struct FlushGuard;

impl Drop for FlushGuard {
    fn drop(&mut self) {
        FLUSH_STATE.lock().unwrap().in_flight = false;
    }
}

pub(super) fn reset_revocation_backoff() {
    let mut fs = FLUSH_STATE.lock().unwrap();
    fs.failures = 0;
    fs.retry_after_unix = 0;
}

#[cfg(target_os = "android")]
pub(super) fn revocations_in_flight() -> bool {
    FLUSH_STATE.lock().unwrap().in_flight
}

pub(super) fn matches_service(settings: &MobileSettings, id: [u8; 32]) -> bool {
    // Only canonical, locally selected base URLs are persisted.
    wake::service_id(&settings.wake_url) == id
}

#[derive(Clone)]
pub(super) struct PendingConfirmation {
    pub broker: Broker,
    pub token_hash: [u8; 32],
    pub expires_at: u64,
}

pub(super) struct RelayPairingSlot {
    pub pairing_id: Option<[u8; 16]>,
    pub cancel: tokio::sync::watch::Sender<bool>,
}

#[derive(Clone, PartialEq, Eq)]
struct Resume {
    pairing: [u8; 16],
    request_id: [u8; 16],
    digest: Vec<u8>,
    displayed: [u8; 32],
    expires: u64,
    stream: [u8; 16],
}

#[derive(Default, Clone, Serialize, Deserialize)]
pub(super) struct State {
    firebase: Option<AndroidConfig>,
    acked_min_epoch: Vec<([u8; 32], u64)>,
    // Only the challenge handler can use this target during an active,
    // short-lived enrollment or token rotation window.
    #[serde(skip)]
    enrolling: Option<PendingConfirmation>,
    #[serde(skip)]
    sessions: HashMap<String, Resume>,
    #[serde(skip)]
    pub(super) revoked: Vec<([u8; 32], Revocation)>,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RemoteState(REDACTED)")
    }
}

impl State {
    pub(super) fn clear_sessions(&mut self) {
        self.sessions.clear();
    }

    pub(super) fn remove_session(&mut self, handle: &str) {
        self.sessions.remove(handle);
    }

    #[cfg(target_os = "android")]
    pub(super) fn has_sessions(&self) -> bool {
        !self.sessions.is_empty()
    }

    #[cfg(target_os = "android")]
    pub(super) fn has_active_enrollment(&self, now: u64) -> bool {
        self.enrolling.as_ref().is_some_and(|e| now < e.expires_at)
    }

    pub(super) fn acked_epoch(&self, broker: [u8; 32]) -> u64 {
        // Grant epochs start at 1, so 1 is the implicit baseline floor.
        self.acked_min_epoch
            .iter()
            .find(|(id, _)| *id == broker)
            .map_or(1, |&(_, epoch)| epoch.max(1))
    }

    pub(super) fn record_acked_epoch(&mut self, broker: [u8; 32], min_epoch: u64) {
        if min_epoch <= 1 {
            return;
        }
        if let Some((_, existing)) = self.acked_min_epoch.iter_mut().find(|(id, _)| *id == broker) {
            *existing = (*existing).max(min_epoch);
            return;
        }
        if self.acked_min_epoch.len() >= MAX_ACKED_BROKERS {
            self.acked_min_epoch.remove(0);
        }
        self.acked_min_epoch.push((broker, min_epoch));
    }

    pub(super) fn prune(
        &mut self,
        requests: &PhoneRequestManager,
        active: &[PersistedPairedDesktop],
        now: u64,
    ) {
        if self.enrolling.as_ref().is_some_and(|e| now >= e.expires_at) {
            self.enrolling = None;
        }
        let mut live_max: HashMap<[u8; 32], u64> = HashMap::new();
        for (origin, rev) in &self.revoked {
            let ack = self.acked_epoch(*origin);
            if rev.grant_id.is_some()
                && rev.expires > now
                && (rev.grant_epoch >= ack || rev.min_epoch > ack)
            {
                let entry = live_max.entry(*origin).or_insert(0);
                *entry = (*entry).max(rev.min_epoch);
            }
        }
        let mut best_carrier: HashMap<[u8; 32], u64> = HashMap::new();
        for (origin, rev) in &self.revoked {
            if rev.grant_id.is_none() || rev.expires <= now {
                let ack = self.acked_epoch(*origin);
                let live = live_max.get(origin).copied().unwrap_or(0);
                if rev.min_epoch > ack && rev.min_epoch > live {
                    let entry = best_carrier.entry(*origin).or_insert(0);
                    *entry = (*entry).max(rev.min_epoch);
                }
            }
        }
        let acked = self.acked_min_epoch.clone();
        let ack_of = |broker: [u8; 32]| {
            acked
                .iter()
                .find(|(id, _)| *id == broker)
                .map_or(1, |&(_, epoch)| epoch.max(1))
        };
        let mut kept_carrier = Vec::new();
        self.revoked.retain(|(origin, rev)| {
            let ack = ack_of(*origin);
            if rev.grant_id.is_some() && rev.expires > now {
                return rev.grant_epoch >= ack || rev.min_epoch > ack;
            }
            if best_carrier.get(origin) == Some(&rev.min_epoch) && !kept_carrier.contains(origin) {
                kept_carrier.push(*origin);
                return true;
            }
            false
        });
        self.sessions.retain(|_, s| {
            s.expires > now
                && active.iter().any(|p| {
                    p.pairing_id == s.pairing
                        && p.wake
                            .as_ref()
                            .is_some_and(|g| g.credentials.expires() > now)
                })
                && matches!(
                    requests.tracker.state(s.pairing, &s.request_id),
                    Some(RequestLifecycle::Pending | RequestLifecycle::Authorizing)
                )
        });
    }
    /// Remove all live relay decisions and dismiss each handle exactly once.
    pub(super) fn cancel_sessions(&mut self, requests: &mut PhoneRequestManager) -> Vec<String> {
        let mut cancelled = requests.cancel_transport(ArrivalTransport::Relay);
        for (handle, desc) in self.sessions.drain() {
            requests
                .tracker
                .finish_request(desc.pairing, desc.request_id);
            cancelled.push(handle);
        }
        cancelled.sort_unstable();
        cancelled.dedup();
        self.enrolling = None;
        cancelled
    }

    /// A notification action only carries a handle. Bind it to the authenticated
    /// TLS request and its original relay stream for the lifetime of the process.
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    pub(super) fn remember(
        &mut self,
        view: &PendingApprovalView,
        pairing: [u8; 16],
        request_id: [u8; 16],
        digest: [u8; 64],
        stream: Option<[u8; 16]>,
    ) -> bool {
        if let Some(old) = self.sessions.get(&view.request_handle) {
            return old.pairing == pairing
                && old.request_id == request_id
                && old.digest == digest
                && old.displayed == view_digest(view)
                && Some(old.stream) == stream;
        }
        if let Some(stream) = stream {
            self.sessions.insert(
                view.request_handle.clone(),
                Resume {
                    pairing,
                    request_id,
                    digest: digest.to_vec(),
                    displayed: view_digest(view),
                    expires: view.expires_at,
                    stream,
                },
            );
        }
        true
    }
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn view_digest(view: &PendingApprovalView) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(serde_json::to_vec(view).expect("serializable approval view")).into()
}

#[cfg(any(target_os = "android", test))]
fn pending_matches(
    s: &MobileAppState,
    handle: &str,
    desc: &Resume,
    now: u64,
) -> anyhow::Result<bool> {
    check_enabled(&s.persisted, desc.pairing).map_err(anyhow::Error::msg)?;
    ensure!(
        desc.expires > now && s.persisted.remote.sessions.get(handle) == Some(desc),
        "request expired, cancelled or replaced"
    );
    let Some(req) = s.requests.pending_by_handle(handle, now) else {
        return Ok(false);
    };
    ensure!(
        req.transport == ArrivalTransport::Relay
            && req.pairing_id == desc.pairing
            && req.req_digest.as_slice() == desc.digest
            && view_digest(&req.view) == desc.displayed,
        "approval details changed"
    );
    Ok(true)
}

/// Advance `min_grant_epoch` across the remaining live pairings and enqueue
/// signed revocations for `grants`. Callers must insert any newly issued or
/// promoted pairing before calling this so its epoch is not invalidated.
pub(super) fn retire_grants(
    st: &mut PersistedMobileState,
    grants: impl IntoIterator<Item = Routed<PhoneBearer>>,
    phone: &DeviceIdentityKeyPair,
    now: u64,
) {
    let min_epoch = st.advance_min_grant_epoch(now);
    let mut pushed = false;
    for grant in grants {
        match grant.credentials.revoke(phone, min_epoch) {
            Ok(rev) => {
                st.remote.revoked.push((grant.credentials.broker, rev));
                pushed = true;
            }
            Err(_) => log_mobile("Could not sign wake revocation; local unpair still enforced"),
        }
    }
    if pushed {
        reset_revocation_backoff();
    }
}

pub(super) fn retain_pending(
    st: &mut PersistedMobileState,
    phone: &DeviceIdentityKeyPair,
    now: u64,
    keep: impl Fn(&PersistedPendingPairing) -> bool,
) {
    let mut removed_grants = Vec::new();
    let mut removed_invites = Vec::new();
    st.pending_pairings.retain(|p| {
        if keep(p) {
            return true;
        }
        if let Some(wake) = &p.wake {
            removed_grants.push(wake.clone());
        }
        removed_invites.push((p.invitation_id, p.expires_at));
        false
    });
    for (id, expires_at) in removed_invites {
        st.record_used_invitation(id, expires_at, now);
    }
    if !removed_grants.is_empty() {
        retire_grants(st, removed_grants, phone, now);
    }
}

fn is_superseded(rev: &Revocation, acked: u64, now: u64) -> bool {
    (rev.grant_id.is_none() || rev.expires <= now || rev.grant_epoch < acked)
        && rev.min_epoch <= acked
}

fn is_permanent_revocation_error(err: &BrokerError, rev: &Revocation, now: u64) -> bool {
    match err.status() {
        // A 400 on a still-live grant may be transient clock skew; keep retrying it.
        Some(400) => rev.grant_id.is_some() && rev.expires <= now,
        Some(422) => true,
        _ => false,
    }
}

async fn flush_revocations_with<F, Fut>(
    shared: SharedState,
    broker_id: [u8; 32],
    mut send: F,
) -> bool
where
    F: FnMut(Revocation) -> Fut,
    Fut: std::future::Future<Output = Result<(), BrokerError>>,
{
    let (mut items, phone) = {
        let s = shared.lock().unwrap();
        let items: Vec<Revocation> = s
            .persisted
            .remote
            .revoked
            .iter()
            .filter(|(origin, _)| *origin == broker_id)
            .map(|(_, rev)| rev.clone())
            .collect();
        (items, s.phone_id.clone())
    };
    items.sort_by_key(|rev| std::cmp::Reverse(rev.min_epoch));
    let mut had_transient = false;
    for rev in items {
        let (now, acked, current_min_epoch) = {
            let mut s = shared.lock().unwrap();
            let now = unix_now();
            let acked = s.persisted.remote.acked_epoch(broker_id);
            if is_superseded(&rev, acked, now) {
                let before = s.persisted.remote.revoked.len();
                s.persisted
                    .remote
                    .revoked
                    .retain(|(o, r)| *o != broker_id || !is_superseded(r, acked, now));
                if s.persisted.remote.revoked.len() != before {
                    let _ = s.save();
                }
                continue;
            }
            (now, acked, s.persisted.min_grant_epoch)
        };
        let wire_rev = if rev.grant_id.is_some() && rev.expires <= now && rev.min_epoch > acked {
            match Revocation::advance_min_epoch(
                &phone,
                broker_id,
                rev.min_epoch.max(current_min_epoch),
            ) {
                Ok(floor) => floor,
                Err(_) => {
                    had_transient = true;
                    continue;
                }
            }
        } else {
            rev.clone()
        };
        let mut acked_floor = wire_rev.min_epoch;
        let mut result = send(wire_rev.clone()).await;
        if matches!(&result, Err(err) if err.status() == Some(507)) {
            let (cur_min, cur_acked) = {
                let s = shared.lock().unwrap();
                (
                    s.persisted.min_grant_epoch,
                    s.persisted.remote.acked_epoch(broker_id),
                )
            };
            if cur_min > wire_rev.min_epoch
                && cur_min > cur_acked
                && let Ok(floor) = Revocation::advance_min_epoch(&phone, broker_id, cur_min)
                && send(floor).await.is_ok()
            {
                acked_floor = cur_min;
                {
                    let mut s = shared.lock().unwrap();
                    let now = unix_now();
                    s.persisted.remote.record_acked_epoch(broker_id, cur_min);
                    let ack = s.persisted.remote.acked_epoch(broker_id);
                    s.persisted
                        .remote
                        .revoked
                        .retain(|(o, r)| *o != broker_id || !is_superseded(r, ack, now));
                    let _ = s.save();
                }
                if wire_rev.grant_id.is_none() || wire_rev.grant_epoch < cur_min {
                    result = Ok(());
                } else {
                    result = send(wire_rev.clone()).await;
                }
            }
        }
        match result {
            Ok(()) => {
                let mut s = shared.lock().unwrap();
                let now = unix_now();
                s.persisted
                    .remote
                    .record_acked_epoch(broker_id, acked_floor);
                let ack = s.persisted.remote.acked_epoch(broker_id);
                s.persisted.remote.revoked.retain(|(o, r)| {
                    if *o != broker_id {
                        return true;
                    }
                    if r.grant_id == rev.grant_id && r.min_epoch <= rev.min_epoch {
                        return false;
                    }
                    !is_superseded(r, ack, now)
                });
                let _ = s.save();
            }
            Err(err) if is_permanent_revocation_error(&err, &wire_rev, unix_now()) => {
                log_mobile("Dropping permanently rejected wake revocation");
                let mut s = shared.lock().unwrap();
                s.persisted.remote.revoked.retain(|(o, r)| {
                    *o != broker_id
                        || !(r.grant_id == rev.grant_id
                            && r.grant_epoch == rev.grant_epoch
                            && r.min_epoch == rev.min_epoch)
                });
                let _ = s.save();
            }
            Err(_) => {
                had_transient = true;
                log_mobile("Wake revocation deferred for retry");
            }
        }
    }
    had_transient
}

pub(super) fn flush_revocations(shared: SharedState) {
    if shared.lock().unwrap().persisted.remote.revoked.is_empty() {
        return;
    }
    {
        let mut fs = FLUSH_STATE.lock().unwrap();
        if fs.in_flight {
            fs.rerun = true;
            return;
        }
        if unix_now() < fs.retry_after_unix {
            return;
        }
        fs.in_flight = true;
        fs.rerun = false;
    }
    tauri::async_runtime::spawn(async move {
        let _active = FlushGuard;
        let _lock = FLUSH_LOCK.lock().await;
        loop {
            let client = {
                let s = shared.lock().unwrap();
                let Ok(client) = broker(&s.persisted) else {
                    break;
                };
                let id = client.id();
                if !s.persisted.remote.revoked.iter().any(|(o, _)| *o == id) {
                    break;
                }
                client
            };
            let broker_id = client.id();
            let transient = flush_revocations_with(shared.clone(), broker_id, move |rev| {
                let client = client.clone();
                async move { client.revoke(&rev).await }
            })
            .await;
            let mut fs = FLUSH_STATE.lock().unwrap();
            if transient {
                fs.failures = fs.failures.saturating_add(1);
                let shift = fs.failures.saturating_sub(1).min(6);
                let delay = REVOKE_BACKOFF_BASE_SECS
                    .saturating_mul(1u64 << shift)
                    .min(REVOKE_BACKOFF_MAX_SECS);
                fs.retry_after_unix = unix_now().saturating_add(delay);
                fs.rerun = false;
                break;
            }
            fs.failures = 0;
            fs.retry_after_unix = 0;
            if fs.rerun {
                fs.rerun = false;
                continue;
            }
            break;
        }
    });
}

type Grant<'a> = (
    [u8; 16],
    &'a Routed<PhoneBearer>,
    &'a DeviceIdentityPublicKey,
);

fn grants(st: &PersistedMobileState, now: u64) -> impl Iterator<Item = Grant<'_>> {
    st.paired_desktops
        .iter()
        .filter_map(|d| Some((d.pairing_id, d.wake.as_ref()?, &d.agent_id_pk)))
        .chain(
            st.pending_pairings
                .iter()
                .filter(move |p| now < p.expires_at)
                .filter_map(|p| Some((p.pairing_id, p.wake.as_ref()?, &p.agent_id_pk))),
        )
}

fn eligible_grants(st: &PersistedMobileState, now: u64) -> impl Iterator<Item = Grant<'_>> {
    let enabled = setup::enabled(st);
    grants(st, now).filter(move |(_, g, _)| {
        enabled
            && g.credentials.expires() > now
            && matches_service(&st.settings, g.credentials.broker)
    })
}

pub(super) fn check_enabled(st: &PersistedMobileState, pairing: [u8; 16]) -> Result<(), String> {
    let now = unix_now();
    if eligible_grants(st, now).any(|(pid, _, _)| pid == pairing) {
        Ok(())
    } else {
        Err("Remote access disabled or pairing removed or expired".into())
    }
}

struct PairingLease {
    shared: SharedState,
    channel: [u8; 16],
}

impl Drop for PairingLease {
    fn drop(&mut self) {
        self.shared
            .lock()
            .unwrap()
            .relay_pairing_channels
            .remove(&self.channel);
    }
}

async fn wait_pairing_cancelled(rx: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = rx.wait_for(|&cancelled| cancelled).await;
}

pub(super) async fn pair<R: Runtime>(
    app: AppHandle<R>,
    shared: SharedState,
    qr: PairingQrUri,
    phone_name: String,
) -> anyhow::Result<PairedDesktopView> {
    let invite = qr.remote.as_ref().context("missing invitation")?;
    let service = invite.broker;
    let (client, mut cancel_rx) = {
        let mut s = shared.lock().unwrap();
        let now = unix_now();
        qr.check_expiry(now)?;
        let client = broker(&s.persisted)?;
        ensure!(client.id() == service, "wake service mismatch");
        pairing_ack::ensure_unused(&s.persisted, qr.channel_id, now)?;
        ensure!(
            s.active_ble_pairing_channel != Some(qr.channel_id)
                && s.relay_pairing_channels.len() < 4
                && !s.relay_pairing_channels.contains_key(&qr.channel_id),
            "a pairing attempt is already in progress or the phone is busy"
        );
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        s.relay_pairing_channels.insert(
            qr.channel_id,
            RelayPairingSlot {
                pairing_id: None,
                cancel: cancel_tx,
            },
        );
        (client, cancel_rx)
    };
    let lease = PairingLease {
        shared: shared.clone(),
        channel: qr.channel_id,
    };
    let check_service = |s: &PersistedMobileState| {
        ensure!(
            setup::enabled(s) && matches_service(&s.settings, service),
            "relay pairing disabled"
        );
        Ok::<_, anyhow::Error>(())
    };

    let handshake = timeout(
        Duration::from_secs(qr.expires_at.saturating_sub(unix_now()).min(20)),
        async {
            let mut link = Link::connect(&client, &invite.target).await?;
            let hello_bytes = link.read().await?;
            let hello = AgentPairHello::from_ble_bytes(&hello_bytes)?;
            let (mut session, server) = {
                let s = shared.lock().unwrap();
                check_service(&s.persisted)?;
                pairing_ack::LivePairing::start(&s.persisted, hello, &qr, unix_now())?
            };
            let server_bytes = server.to_ble_bytes();
            link.send(&server_bytes).await?;

            let finished_bytes = loop {
                let bytes = link.read().await?;
                if bytes != hello_bytes {
                    break bytes;
                }
                {
                    let s = shared.lock().unwrap();
                    check_service(&s.persisted)?;
                    session.check_live(&s.persisted, unix_now())?;
                }
                link.send(&server_bytes).await?;
            };
            let finished = PairFlight::from_ble_bytes(&finished_bytes)?;
            let challenge = {
                let s = shared.lock().unwrap();
                check_service(&s.persisted)?;
                session.prepare_ack(&s, &finished, &qr, unix_now())?
            };
            let attestation_chain = match challenge {
                Some(ch) => {
                    tauri::async_runtime::spawn_blocking(move || pairing_ack::attest_pairing(&ch))
                        .await??
                }
                None => Vec::new(),
            };
            let (ack, pairing_id, view, cancelled, advertise_changed) = {
                let mut s = shared.lock().unwrap();
                check_service(&s.persisted)?;
                let now = unix_now();
                let had_live = has_live_pairing(&s.persisted, now);
                let (ack, pairing_id, cancelled) = session.acknowledge(
                    &mut s,
                    &finished,
                    &qr,
                    &phone_name,
                    attestation_chain,
                    now,
                )?;
                session.check_live(&s.persisted, now)?;
                if let Some(slot) = s.relay_pairing_channels.get_mut(&qr.channel_id) {
                    slot.pairing_id = Some(pairing_id);
                }
                let view = s
                    .persisted
                    .pending_pairings
                    .iter()
                    .find(|p| p.pairing_id == pairing_id)
                    .map(pending_view)
                    .context("pairing no longer pending")?;
                (
                    ack,
                    pairing_id,
                    view,
                    cancelled,
                    had_live != has_live_pairing(&s.persisted, now),
                )
            };
            #[cfg(target_os = "android")]
            approval::cancel_android_imports(&cancelled.imports);
            approval::dismiss_stale(&app, cancelled.signs);
            flush_revocations(shared.clone());
            if advertise_changed {
                refresh_ble_advertising(app.clone(), shared.clone());
            }
            let ack_bytes = ack.to_ble_bytes();
            link.send(&ack_bytes).await?;
            Ok::<_, anyhow::Error>((
                link,
                session,
                hello_bytes,
                finished_bytes,
                server_bytes,
                ack_bytes,
                pairing_id,
                view,
            ))
        },
    );
    let (
        mut link,
        mut session,
        hello_bytes,
        finished_bytes,
        server_bytes,
        ack_bytes,
        pairing_id,
        view,
    ) = tokio::select! {
        biased;
        () = wait_pairing_cancelled(&mut cancel_rx) => anyhow::bail!("relay pairing cancelled"),
        res = handshake => res.context("desktop did not finish the pairing handshake")??,
    };

    drop(qr);
    let remaining = Duration::from_secs(session.expires_at().saturating_sub(unix_now()));
    // The CLI waits for human fingerprint confirmation. Do not block the
    // WebView, but keep this exact pairing TLS connection until it concludes.
    tauri::async_runtime::spawn(async move {
        let _lease = lease;
        let receive = async {
            let (cancelled, cancelled_imports) = loop {
                let frame = link.read().await?;
                let retry = if frame == hello_bytes {
                    Some(&server_bytes)
                } else if frame == finished_bytes {
                    Some(&ack_bytes)
                } else {
                    None
                };
                if let Some(retry) = retry {
                    {
                        let s = shared.lock().unwrap();
                        check_enabled(&s.persisted, pairing_id).map_err(anyhow::Error::msg)?;
                        session.check_live(&s.persisted, unix_now())?;
                    }
                    link.send(retry).await?;
                    continue;
                }
                let env = PasshkeyEnvelope::from_bytes(&frame)?;
                let mut s = shared.lock().unwrap();
                check_enabled(&s.persisted, pairing_id).map_err(anyhow::Error::msg)?;
                break session.complete(&mut s, &env, unix_now())?;
            };
            #[cfg(target_os = "android")]
            approval::cancel_android_imports(&cancelled_imports);
            #[cfg(not(target_os = "android"))]
            let _ = cancelled_imports;
            approval::dismiss_stale(&app, cancelled);
            let _ = app.emit("passhkey-pairing-updated", ());
            let _ = app.emit("passhkey-activity-updated", ());
            flush_revocations(shared.clone());
            link.send(&[]).await?;
            link.finish().await
        };
        let completed = tokio::select! {
            biased;
            () = wait_pairing_cancelled(&mut cancel_rx) => false,
            res = timeout(remaining, receive) => matches!(res, Ok(Ok(()))),
        };
        if !completed {
            log_mobile("PairComplete not received; waiting for authenticated confirmation");
        }
    });
    Ok(view)
}
