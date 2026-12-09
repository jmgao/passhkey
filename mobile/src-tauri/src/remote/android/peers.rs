//! Own one persistent Phone and offer reader per eligible pairing.
use super::*;
use passhkey_protocol::remote::{Offer, Phone};
use std::sync::Once;
use tokio::{
    sync::{Notify, watch},
    task::JoinSet,
};

const MAX_DIRECT_JOBS: usize = 16;
static START: Once = Once::new();
static CHANGED: Notify = Notify::const_new();

type PairingId = [u8; 16];

struct Peer {
    grant: Routed<PhoneBearer>,
    desktop: DeviceIdentityPublicKey,
    phone: Phone,
    // Dropping this sender cancels in-flight work, including cold resume.
    stop: watch::Sender<()>,
    reader: tauri::async_runtime::JoinHandle<()>,
}

#[derive(Default)]
pub(crate) struct Peers {
    entries: HashMap<PairingId, Peer>,
}

pub(super) type Lifetime = watch::Receiver<()>;

pub(super) async fn while_live<T>(
    mut lifetime: Lifetime,
    work: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    tokio::select! {
        biased;
        _ = lifetime.changed() => anyhow::bail!("Remote pairing stopped"),
        result = work => result,
    }
}

impl Peers {
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn keys_changed(&self) {
        for peer in self.entries.values() {
            let phone = peer.phone.clone();
            let lifetime = peer.stop.subscribe();
            tauri::async_runtime::spawn(async move {
                let _ = timeout(
                    Duration::from_secs(2),
                    while_live(lifetime, phone.keys_changed()),
                )
                .await;
            });
        }
    }

    fn retain_eligible(&mut self, st: &PersistedMobileState, now: u64) {
        self.entries.retain(|pid, peer| {
            !peer.reader.inner().is_finished()
                && eligible_grants(st, now).any(|(id, grant, desktop)| {
                    id == *pid && grant == &peer.grant && desktop == &peer.desktop
                })
        });
    }
}

// Called under the mobile state lock, only after a successful save. Stop removed
// peers synchronously, even if the reconciliation task has not run yet.
pub(crate) fn saved(st: &mut MobileAppState) {
    st.relay_peers.retain_eligible(&st.persisted, unix_now());
    CHANGED.notify_one();
}

pub(crate) fn start(shared: &SharedState) {
    START.call_once(|| {
        let shared = shared.clone();
        tauri::async_runtime::spawn(async move {
            loop {
                let next = {
                    let mut st = shared.lock().unwrap();
                    let now = unix_now();
                    reconcile(&mut st, &shared, now);
                    let grant_expiry = eligible_grants(&st.persisted, now)
                        .map(|(_, grant, _)| grant.credentials.expires());
                    let pending_expiry = st
                        .persisted
                        .pending_pairings
                        .iter()
                        .filter(|p| {
                            setup::enabled(&st.persisted) && p.wake.is_some() && now < p.expires_at
                        })
                        .map(|p| p.expires_at);
                    grant_expiry.chain(pending_expiry).min().map(|at| {
                        Duration::from_secs(at.saturating_sub(unix_now()).min(60))
                            .max(Duration::from_millis(50))
                    })
                };
                match next {
                    Some(wait) => {
                        let _ = timeout(wait, CHANGED.notified()).await;
                    }
                    None => CHANGED.notified().await,
                }
            }
        });
    });
}

fn reconcile(st: &mut MobileAppState, shared: &SharedState, now: u64) {
    let peers = &mut st.relay_peers;
    peers.retain_eligible(&st.persisted, now);
    let new: Vec<_> = eligible_grants(&st.persisted, now)
        .filter(|(pid, _, _)| !peers.entries.contains_key(pid))
        .collect();
    if new.is_empty() {
        return;
    }
    let Ok(client) = broker(&st.persisted) else {
        return;
    };
    // Approval JNI calls can reconcile on a Kotlin worker, outside Tokio.
    let runtime = tauri::async_runtime::handle();
    let _guard = runtime.inner().enter();
    for (pid, grant, desktop) in new {
        let Ok((phone, offers)) = Phone::start(
            client.clone(),
            grant,
            pid,
            st.phone_id.clone(),
            desktop.clone(),
        ) else {
            log_mobile("Could not start paired relay phone");
            continue;
        };
        let (stop, lifetime) = watch::channel(());
        let reader = tauri::async_runtime::spawn(read_offers(
            shared.clone(),
            pid,
            phone.clone(),
            lifetime,
            offers,
        ));
        peers.entries.insert(
            pid,
            Peer {
                grant: grant.clone(),
                desktop: desktop.clone(),
                phone,
                stop,
                reader,
            },
        );
    }
}

pub(super) fn endpoint(
    st: &mut MobileAppState,
    shared: &SharedState,
    pid: PairingId,
) -> anyhow::Result<(Phone, Lifetime)> {
    check_enabled(&st.persisted, pid).map_err(anyhow::Error::msg)?;
    reconcile(st, shared, unix_now());
    let peer = st
        .relay_peers
        .entries
        .get(&pid)
        .context("paired relay unavailable")?;
    Ok((peer.phone.clone(), peer.stop.subscribe()))
}

pub(super) async fn reconnect(shared: &SharedState, waiter: activity::WakeWaiter) {
    let mut probes = JoinSet::new();
    let pairings: Vec<PairingId> = {
        let mut st = shared.lock().unwrap();
        reconcile(&mut st, shared, unix_now());
        let mut ids = Vec::with_capacity(st.relay_peers.entries.len());
        for (&pid, peer) in &st.relay_peers.entries {
            ids.push(pid);
            let phone = peer.phone.clone();
            probes.spawn(while_live(peer.stop.subscribe(), async move {
                phone.probe().await
            }));
        }
        ids
    };
    if probes.is_empty() {
        return;
    }
    // Probe in parallel. The offer readers run independently, so their work may
    // complete before even the first probe does.
    while probes.join_next().await.is_some() {}
    waiter.wait(&pairings).await;
}

async fn read_offers(
    shared: SharedState,
    pid: PairingId,
    phone: Phone,
    lifetime: Lifetime,
    mut offers: tokio::sync::mpsc::Receiver<Offer>,
) {
    let _ = while_live(lifetime.clone(), async {
        let mut jobs = JoinSet::new();
        loop {
            tokio::select! {
                _ = jobs.join_next(), if !jobs.is_empty() => {},
                offer = offers.recv() => {
                    let Some(offer) = offer else { return Ok(()) };
                    if jobs.len() < MAX_DIRECT_JOBS {
                        let work = ACTIVITY.begin(pid);
                        let (shared, phone, lifetime) =
                            (shared.clone(), phone.clone(), lifetime.clone());
                        jobs.spawn(async move {
                            // Failure is local to this command; it must not close the peer socket.
                            let _ = timeout(BUDGET, while_live(
                                lifetime.clone(),
                                receive(&shared, pid, phone, offer, lifetime, work),
                            )).await;
                        });
                    }
                }
            }
        }
    })
    .await;
    CHANGED.notify_one();
}
