//! The desktop holds each live request, not the push service. Dropping the
//! coordinator future drops its listener, including on timeout and replacement.
use crate::{
    state::{AgentState, PairedPhone},
    transport::{BoxFuture, Exchange, PhoneTransport},
};
use anyhow::{Context, Result, ensure};
use passhkey_crypto::identity::DeviceIdentityKeyPair;
use passhkey_protocol::{
    envelope::PasshkeyEnvelope,
    pairing::{AgentPairHello, PairFlight, RelayOffer},
    remote, unix_now,
};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::time::{sleep, timeout};

/// Re-check wall-clock expiry at least once a minute so OS suspend (which can
/// pause monotonic timers) cannot keep an expired grant's relay socket open.
const EXPIRY_POLL_INTERVAL: Duration = Duration::from_secs(60);
/// Keep a replaced pairing's room alive briefly if it carried a DATA request so
/// an in-flight `CancelRequest` is not dropped by the replacement race.
const RETIRE_CANCEL_GRACE: Duration = Duration::from_secs(5);
const MAX_TRACKED_WAKES: usize = 64;

pub fn pairing_enabled(broker: &remote::Broker, phone: &PairedPhone) -> bool {
    phone.wake.as_ref().is_some_and(|grant| {
        grant.credentials.broker == broker.id() && grant.credentials.expires() > unix_now()
    })
}

async fn sleep_until_unix_with(
    expires: u64,
    poll_interval: Duration,
    mut now_fn: impl FnMut() -> u64,
) {
    loop {
        let remaining = expires.saturating_sub(now_fn());
        if remaining == 0 {
            return;
        }
        sleep(Duration::from_secs(remaining).min(poll_interval)).await;
    }
}

async fn sleep_until_unix(expires: u64) {
    sleep_until_unix_with(expires, EXPIRY_POLL_INTERVAL, unix_now).await;
}

// Only the encrypted socket exchange determines success. The HTTP client
// has its own deadline; don't cancel a push just because the socket was fast.
fn start_wake<F>(exchange: Exchange, send: impl FnOnce(bool) -> F) -> bool
where
    F: Future<Output = Result<()>> + Send + 'static,
{
    let interactive = match exchange {
        Exchange::Sign => true,
        Exchange::Import | Exchange::Sync { page: 0 } => false,
        Exchange::Sync { .. } | Exchange::BackgroundSync => return false,
    };
    let wake = send(interactive);
    tokio::spawn(async move {
        if let Err(err) = wake.await {
            tracing::debug!("Relay wake failed; continuing over WebSocket: {err}");
        }
    });
    true
}

pub struct Listener(remote::Listener);

impl Listener {
    pub async fn start(wake_url: &str) -> Result<(Self, RelayOffer)> {
        let broker = remote::Broker::new(wake_url)?;
        let (socket, offer) = remote::Hub::start(broker)?.listen().await?;
        Ok((Self(socket), offer))
    }

    pub async fn accept(&mut self) -> Result<PairingLink> {
        Ok(PairingLink(self.0.accept().await?))
    }
}

pub struct PairingLink(remote::Link);

impl PairingLink {
    pub async fn begin(&mut self, hello: &AgentPairHello) -> Result<PairFlight> {
        self.0.send(&hello.to_ble_bytes()).await?;
        PairFlight::from_ble_bytes(&self.0.read().await?)
    }

    pub async fn continue_pairing(&mut self, finished: &PairFlight) -> Result<PairFlight> {
        self.0.send(&finished.to_ble_bytes()).await?;
        PairFlight::from_ble_bytes(&self.0.read().await?)
    }

    pub async fn deliver(mut self, complete: &PasshkeyEnvelope) -> Result<()> {
        timeout(Duration::from_secs(10), async {
            self.0.send(&complete.to_bytes()).await?;
            self.0.receipt().await
        })
        .await?
    }
}

#[derive(Clone)]
struct ActiveRoom {
    pairing_id: [u8; 16],
    client: remote::Client,
    identity: DeviceIdentityKeyPair,
    expires: u64,
    had_data_request: Arc<AtomicBool>,
}

struct RetiredRoom {
    pairing_id: [u8; 16],
    client: remote::Client,
    expires: u64,
    token: u64,
}

pub struct Transport {
    broker: remote::Broker,
    active: tokio::sync::watch::Receiver<Option<ActiveRoom>>,
    retiring: Arc<Mutex<Option<RetiredRoom>>>,
    key_changes: tokio::sync::watch::Receiver<[u8; 16]>,
    wakes_started: Mutex<VecDeque<[u8; 16]>>,
}

impl Transport {
    pub fn new(state: Arc<AgentState>, wake_url: &str) -> Result<Self> {
        let broker = remote::Broker::new(wake_url)?;
        let (tx, active) = tokio::sync::watch::channel::<Option<ActiveRoom>>(None);
        let (notify, key_changes) = tokio::sync::watch::channel([0; 16]);
        let retiring: Arc<Mutex<Option<RetiredRoom>>> = Arc::new(Mutex::new(None));
        let retiring_bg = retiring.clone();
        let mut changes = state.subscribe_pairing_gen();
        let service = broker.clone();
        // A BLE-only pairing must not open a relay connection. Pairing changes
        // rotate the room without restarting the agent or sending an FCM wake.
        tokio::spawn(async move {
            let mut retire_token = 0u64;
            loop {
                changes.borrow_and_update();
                let (identity, phone) = state.identity_and_phone().await;
                let room = phone.and_then(|phone| {
                    if !pairing_enabled(&service, &phone) {
                        return None;
                    }
                    let grant = phone.wake.as_ref()?;
                    let expires = grant.credentials.expires();
                    match remote::Client::start(
                        service.clone(),
                        grant,
                        phone.pairing_id,
                        identity.clone(),
                        phone.phone_id_pk,
                        notify.clone(),
                    ) {
                        Ok(client) => Some(ActiveRoom {
                            pairing_id: phone.pairing_id,
                            client,
                            identity,
                            expires,
                            had_data_request: Arc::new(AtomicBool::new(false)),
                        }),
                        Err(error) => {
                            tracing::warn!("cannot start relay: {error}");
                            None
                        }
                    }
                });
                let expires = room.as_ref().map(|r| r.expires);
                let new_pairing_id = room.as_ref().map(|r| r.pairing_id);
                if tx.is_closed() {
                    return;
                }
                let prev = tx.send_replace(room);
                if let Some(prev) = prev
                    && Some(prev.pairing_id) != new_pairing_id
                    && prev.had_data_request.load(Ordering::Acquire)
                {
                    let now = unix_now();
                    if prev.expires > now {
                        let grace =
                            RETIRE_CANCEL_GRACE.min(Duration::from_secs(prev.expires - now));
                        retire_token = retire_token.wrapping_add(1);
                        let token = retire_token;
                        *retiring_bg.lock().unwrap() = Some(RetiredRoom {
                            pairing_id: prev.pairing_id,
                            client: prev.client,
                            expires: prev.expires,
                            token,
                        });
                        let weak = Arc::downgrade(&retiring_bg);
                        tokio::spawn(async move {
                            sleep(grace).await;
                            if let Some(slot) = weak.upgrade() {
                                let mut guard = slot.lock().unwrap();
                                if guard.as_ref().is_some_and(|r| r.token == token) {
                                    *guard = None;
                                }
                            }
                        });
                    }
                }
                tokio::select! {
                    _ = tx.closed() => return,
                    result = changes.changed() => if result.is_err() { return; },
                    _ = async {
                        if let Some(expires) = expires {
                            sleep_until_unix(expires).await;
                        } else {
                            std::future::pending().await
                        }
                    } => {}
                }
            }
        });
        Ok(Self {
            broker,
            active,
            retiring,
            key_changes,
            wakes_started: Mutex::new(VecDeque::new()),
        })
    }

    async fn request(
        &self,
        phone: &PairedPhone,
        request: &PasshkeyEnvelope,
        handle: [u8; 16],
        exchange: Exchange,
    ) -> Result<PasshkeyEnvelope> {
        let grant = &phone.wake.as_ref().context("BLE-only pairing")?.credentials;
        ensure!(
            grant.broker == self.broker.id(),
            "wake service changed; pair again"
        );
        ensure!(
            grant.expires() > unix_now(),
            "wake grant expired; pair again"
        );
        let mut active = self.active.clone();
        let room = timeout(
            Duration::from_secs(2),
            active.wait_for(|room| {
                room.as_ref()
                    .is_some_and(|r| r.pairing_id == phone.pairing_id)
            }),
        )
        .await
        .context("no active relay for this pairing")??
        .as_ref()
        .unwrap()
        .clone();
        if !passhkey_protocol::channel::is_handshake(request) {
            room.had_data_request.store(true, Ordering::Release);
        }
        // Clone the pairing's identity snapshot so the detached wake task neither
        // retains `AgentState` (and its lock file) nor signs with a rotated key.
        let started = start_wake(exchange, |interactive| {
            let broker = self.broker.clone();
            let grant = grant.clone();
            let phone_pk = phone.phone_id_pk.clone();
            let identity = room.identity.clone();
            async move {
                let wake = grant.wake(&phone_pk, &identity, interactive, unix_now())?;
                broker.wake(&wake).await.map_err(Into::into)
            }
        });
        if started {
            let mut wakes = self.wakes_started.lock().unwrap();
            if wakes.len() >= MAX_TRACKED_WAKES {
                wakes.pop_front();
            }
            wakes.push_back(handle);
        }
        room.client.exchange(request, handle).await
    }
}

impl PhoneTransport for Transport {
    fn key_changes(&self) -> Option<tokio::sync::watch::Receiver<[u8; 16]>> {
        Some(self.key_changes.clone())
    }

    fn name(&self) -> &'static str {
        "relay"
    }

    fn supports_pairing(&self, phone: &PairedPhone) -> bool {
        // Preserve actionable errors for expired grants and changed brokers.
        phone.wake.is_some()
    }

    fn wake_started(&self, reply_handle: [u8; 16]) -> bool {
        self.wakes_started.lock().unwrap().contains(&reply_handle)
    }

    fn send_and_wait<'a>(
        &'a self,
        phone: &'a PairedPhone,
        request: &'a PasshkeyEnvelope,
        reply_handle: [u8; 16],
        exchange: Exchange,
    ) -> BoxFuture<'a, Result<PasshkeyEnvelope>> {
        Box::pin(self.request(phone, request, reply_handle, exchange))
    }

    fn send_cancel<'a>(
        &'a self,
        phone: &'a PairedPhone,
        cancel: &'a PasshkeyEnvelope,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let hub = {
                let active = self.active.borrow();
                if let Some(room) = active.as_ref().filter(|r| r.pairing_id == phone.pairing_id) {
                    Some(room.client.clone())
                } else {
                    drop(active);
                    let now = unix_now();
                    self.retiring
                        .lock()
                        .unwrap()
                        .as_ref()
                        .filter(|r| r.pairing_id == phone.pairing_id && r.expires > now)
                        .map(|r| r.client.clone())
                }
            };
            if let Some(hub) = hub {
                hub.send_cancel(cancel).await?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn committing_a_relay_pairing_opens_the_agent_socket_before_any_command() -> Result<()> {
        use crate::pairing_flow::PairingSession;
        use passhkey_protocol::{pairing::PhonePairing, wake::Credentials};

        // Observe the first TCP connection without needing a TLS certificate.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("https://{}", listener.local_addr()?);
        let state = AgentState::in_memory()?;
        let transport = Transport::new(state.clone(), &url)?;
        let offer = RelayOffer::new(transport.broker.id(), [1; 32])?;
        let mut session =
            PairingSession::start_with_policy(&state, "desktop".into(), Some(offer), true, true)
                .await?;
        let invite = session.qr.remote.as_ref().unwrap();
        let phone = DeviceIdentityKeyPair::generate()?;
        let now = unix_now();
        let grant = Credentials::issue(&phone, &session.hello.agent_id_pk, invite, 0, now)?;
        let (mut phone_pairing, server) = PhonePairing::start(&session.hello, &session.qr, now)?;
        let finished = session.continue_handshake(&server, now)?;
        phone_pairing.verify_finished(&finished, &phone.public_key()?, now)?;
        let accepted = phone_pairing.acknowledge(
            &finished,
            &phone,
            "phone".into(),
            vec![],
            Some(grant),
            vec![],
            now,
        )?;
        session.verify_ack(&accepted.ack, now)?;
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        session.commit_verified_ack(&state, unix_now()).await?;
        drop(session);
        let _socket = timeout(Duration::from_secs(3), listener.accept()).await??;
        Ok(())
    }

    #[tokio::test]
    async fn every_command_starts_one_wake_without_waiting_for_delivery() {
        for (exchange, priority) in [
            (Exchange::Sign, true),
            (Exchange::Import, false),
            (Exchange::Sync { page: 0 }, false),
        ] {
            let (started, observed) = oneshot::channel();
            let (release, wait) = oneshot::channel::<()>();
            assert!(start_wake(exchange, |interactive| async move {
                started.send(interactive).unwrap();
                wait.await?;
                anyhow::bail!("rate limited")
            }));
            // The HTTP request runs even if the socket has already replied.
            tokio::task::yield_now().await;
            assert_eq!(observed.await.unwrap(), priority);
            release.send(()).unwrap();
        }
        assert!(!start_wake::<std::future::Ready<Result<()>>>(
            Exchange::BackgroundSync,
            |_| panic!("unexpected automatic sync wake")
        ));
        assert!(!start_wake::<std::future::Ready<Result<()>>>(
            Exchange::Sync { page: 1 },
            |_| panic!("unexpected continuation wake")
        ));
    }

    #[tokio::test]
    async fn sleep_until_unix_wakes_promptly_after_wall_clock_jump() {
        let clock = Arc::new(AtomicU64::new(1_000));
        let reader = clock.clone();
        let waiter = tokio::spawn(async move {
            sleep_until_unix_with(10_000, Duration::from_millis(20), || {
                reader.load(Ordering::Acquire)
            })
            .await;
        });
        sleep(Duration::from_millis(10)).await;
        assert!(!waiter.is_finished());
        // Simulate OS suspend jumping wall-clock time past grant expiry.
        clock.store(10_500, Ordering::Release);
        timeout(Duration::from_millis(250), waiter)
            .await
            .expect("expiry waiter should notice wall-clock jump on next poll")
            .unwrap();
    }
}
