//! Dual-path transport abstraction & race engine.
//!
//! Races identical TLS flights across Bluetooth LE and the optional WebSocket relay
//! to the active paired phone. A matching authenticated reply ends the race;
//! pairing replacement aborts it. SSH signatures are also verified locally.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use passhkey_crypto::keys::{SshPublicKey, rsa_signature_algorithm_for_flags};
use passhkey_crypto::ssh_request::{ParsedSignPayload, parse_sign_payload};
use passhkey_protocol::channel::{Client, ClientPool, MAX_BODY, ResponseError, check_payload_size};
use passhkey_protocol::envelope::{EnvelopeKind, PasshkeyEnvelope};
use passhkey_protocol::key_sync::{KeySyncPages, KeySyncSnapshot};
use passhkey_protocol::types::{
    InnerPayload, KeyImportReply, KeyImportRequest, KeySyncPayload, PublicKeySummary,
    SignRequestPayload, SignResponsePayload,
};
use passhkey_protocol::unix_now;
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::state::{AgentState, CacheUpdate, PairedPhone};
use crate::util::sanitize_terminal_str;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const REPLY_HOOK_TIMEOUT: Duration = Duration::from_secs(2);
const CACHE_MISS_SYNC_COOLDOWN: Duration = Duration::from_secs(10);
const FLIGHT_ABORT_DRAIN_TIMEOUT: Duration = Duration::from_millis(50);

/// Typed error context for a path that failed before it could send any
/// request bytes. Never use this for an ambiguous write or a dropped task.
#[derive(Debug)]
pub(crate) struct NotDispatched;

impl std::fmt::Display for NotDispatched {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("request not dispatched")
    }
}

/// Only signing may request a high-priority wake. A paginated sync is
/// one command, not a separate wake for every page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exchange {
    Sign,
    Import,
    Sync {
        page: u32,
    },
    /// No push: a silent refresh, or a continuation after the first cold TLS flight.
    BackgroundSync,
}

enum Refresh {
    Explicit,
    Background,
    Changed([u8; 16]),
}

pub trait PhoneTransport: Send + Sync {
    /// Authenticated hints for a specific pairing, coalesced while syncing.
    fn key_changes(&self) -> Option<watch::Receiver<[u8; 16]>> {
        None
    }

    fn name(&self) -> &'static str;

    /// Is this path configured for the snapshot? This is not a connectivity probe.
    fn supports_pairing(&self, _phone: &PairedPhone) -> bool {
        true
    }

    /// Returns `true` if this transport has already initiated a push wake for `reply_handle`.
    fn wake_started(&self, _reply_handle: [u8; 16]) -> bool {
        false
    }

    /// Send an opaque encrypted request envelope and wait for the phone's reply tagged with
    /// `reply_handle`.
    fn send_and_wait<'a>(
        &'a self,
        phone: &'a PairedPhone,
        request: &'a PasshkeyEnvelope,
        reply_handle: [u8; 16],
        exchange: Exchange,
    ) -> BoxFuture<'a, Result<PasshkeyEnvelope>>;

    /// Best-effort delivery of an opaque cancellation on connected transports.
    fn send_cancel<'a>(
        &'a self,
        phone: &'a PairedPhone,
        cancel: &'a PasshkeyEnvelope,
    ) -> BoxFuture<'a, Result<()>>;

    /// Signal that the reply returned for `(pairing_id, reply_handle)` passed TLS
    /// authentication so the transport may cache the underlying connection.
    fn confirm_reply<'a>(
        &'a self,
        _pairing_id: [u8; 16],
        _reply_handle: [u8; 16],
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Signal that the reply returned for `(pairing_id, reply_handle)` failed TLS
    /// authentication so the transport must discard/disconnect the offending link.
    fn invalidate_reply<'a>(
        &'a self,
        _pairing_id: [u8; 16],
        _reply_handle: [u8; 16],
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Notify the transport that the active pairing changed so cached links for
    /// superseded pairings can be evicted and late operations cannot re-cache them.
    fn on_pairing_changed<'a>(&'a self, _active_pairing: Option<[u8; 16]>) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

async fn confirm_reply_bounded(
    transport: &Arc<dyn PhoneTransport>,
    pairing_id: [u8; 16],
    reply_handle: [u8; 16],
) {
    if tokio::time::timeout(
        REPLY_HOOK_TIMEOUT,
        transport.confirm_reply(pairing_id, reply_handle),
    )
    .await
    .is_err()
    {
        warn!(
            transport = transport.name(),
            "confirm_reply timed out after {REPLY_HOOK_TIMEOUT:?}"
        );
    }
}

async fn invalidate_reply_bounded(
    transport: &Arc<dyn PhoneTransport>,
    pairing_id: [u8; 16],
    reply_handle: [u8; 16],
) {
    if tokio::time::timeout(
        REPLY_HOOK_TIMEOUT,
        transport.invalidate_reply(pairing_id, reply_handle),
    )
    .await
    .is_err()
    {
        warn!(
            transport = transport.name(),
            "invalidate_reply timed out after {REPLY_HOOK_TIMEOUT:?}"
        );
    }
}

/// One TLS flight, with exactly the same bytes sent on every eligible path.
/// Dropping it aborts all remaining waiters before the next flight.
struct Flight {
    paths: Vec<Arc<dyn PhoneTransport>>,
    pairing_id: [u8; 16],
    reply_handle: [u8; 16],
    request_encapsulation: Vec<u8>,
    is_handshake: bool,
    sends: JoinSet<Result<PasshkeyEnvelope>>,
    pending: HashMap<tokio::task::Id, usize>,
    may_have_dispatched: Vec<bool>,
}

impl Flight {
    fn new(
        paths: Vec<Arc<dyn PhoneTransport>>,
        phone: &PairedPhone,
        envelope: PasshkeyEnvelope,
        reply_handle: [u8; 16],
        exchange: Exchange,
    ) -> Self {
        let request_encapsulation = envelope.header.encapsulation.clone();
        let is_handshake = passhkey_protocol::channel::is_handshake(&envelope);
        let pairing_id = phone.pairing_id;
        let envelope = Arc::new(envelope);
        let phone = Arc::new(phone.clone());
        let mut sends = JoinSet::new();
        let mut pending = HashMap::new();
        for (index, transport) in paths.iter().enumerate() {
            let (transport, phone, envelope) = (transport.clone(), phone.clone(), envelope.clone());
            let task = sends.spawn(async move {
                transport
                    .send_and_wait(&phone, &envelope, reply_handle, exchange)
                    .await
            });
            pending.insert(task.id(), index);
        }
        let path_count = paths.len();
        Self {
            paths,
            pairing_id,
            reply_handle,
            request_encapsulation,
            is_handshake,
            sends,
            pending,
            may_have_dispatched: vec![true; path_count],
        }
    }

    fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Abort remaining sibling tasks and briefly wait for any currently polled
    /// task to yield so `wake_started` reflects whether a wake actually fired.
    async fn abort_and_wake_started(mut self) -> bool {
        self.sends.abort_all();
        let _ = tokio::time::timeout(FLIGHT_ABORT_DRAIN_TIMEOUT, async {
            while self.sends.join_next().await.is_some() {}
        })
        .await;
        self.paths.iter().any(|p| p.wake_started(self.reply_handle))
    }

    async fn reply(&mut self) -> Result<(usize, &'static str, PasshkeyEnvelope)> {
        let mut last_error = None;
        while let Some(result) = self.sends.join_next_with_id().await {
            let (id, result) = match result {
                Ok(done) => done,
                Err(error) => {
                    self.pending.remove(&error.id());
                    last_error = Some(anyhow::anyhow!("transport task failed: {error}"));
                    continue;
                }
            };
            let index = self.pending.remove(&id).expect("flight tracks every task");
            let name = self.paths[index].name();
            match result {
                Ok(env)
                    if env.header.is(EnvelopeKind::Operational)
                        && env.header.route_handle == self.reply_handle
                        && passhkey_protocol::channel::is_packet(&env)
                        && env.header.encapsulation == self.request_encapsulation
                        && (self.is_handshake || env.ciphertext.len() > 32) =>
                {
                    return Ok((index, name, env));
                }
                Ok(_) => {
                    warn!(
                        transport = name,
                        "ignored malformed or misrouted TLS response"
                    );
                    invalidate_reply_bounded(
                        &self.paths[index],
                        self.pairing_id,
                        self.reply_handle,
                    )
                    .await;
                    last_error = Some(anyhow::anyhow!(
                        "{name} transport returned an unexpected envelope"
                    ));
                }
                Err(error) => {
                    self.may_have_dispatched[index] = !error.is::<NotDispatched>();
                    debug!(
                        transport = name,
                        "transport did not complete TLS flight: {error:#}"
                    );
                    last_error = Some(error.context(format!("{name} transport failed")));
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("all transports failed")))
    }

    fn waiting_for(&self) -> String {
        let mut names = self
            .pending
            .values()
            .map(|&index| self.paths[index].name())
            .collect::<Vec<_>>();
        names.sort_unstable();
        names.join(", ")
    }

    fn cancellation_paths(&self) -> Vec<Arc<dyn PhoneTransport>> {
        self.paths
            .iter()
            .zip(&self.may_have_dispatched)
            .filter(|&(_, &dispatched)| dispatched)
            .map(|(path, _)| path.clone())
            .collect()
    }
}

#[derive(Clone, Copy)]
enum Interrupted {
    Disconnected,
    PairingReplaced,
    Shutdown,
    Deadline,
}

enum AttemptOutcome {
    Reply(Box<(&'static str, InnerPayload, Client)>),
    RetrySync(Vec<Arc<dyn PhoneTransport>>),
}

#[derive(Default)]
struct InFlightTracker {
    active: AtomicUsize,
    idle: Notify,
}

struct InFlightGuard(Arc<InFlightTracker>);

impl InFlightTracker {
    fn enter(self: &Arc<Self>) -> InFlightGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        InFlightGuard(Arc::clone(self))
    }

    async fn wait_idle(&self) {
        loop {
            let notified = self.idle.notified();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

// The SSH exchange hash is stable across key/certificate retries, even if the
// client reconnects to the agent. Retain only bounded, pairing-scoped digests.
#[derive(Default)]
struct DeniedLogins(VecDeque<(Instant, [u8; 32])>);

impl DeniedLogins {
    fn contains(&mut self, login: &[u8; 32]) -> bool {
        while self
            .0
            .front()
            .is_some_and(|(at, _)| at.elapsed() >= Duration::from_secs(600))
        {
            self.0.pop_front();
        }
        self.0.iter().any(|(_, id)| id == login)
    }

    fn record(&mut self, login: [u8; 32]) {
        if self.0.len() >= 128 {
            self.0.pop_front();
        }
        self.0.push_back((Instant::now(), login));
    }
}

/// Races requests to the active paired phone. Background syncs never send a push.
pub struct SignCoordinator {
    state: Arc<AgentState>,
    transports: Vec<Arc<dyn PhoneTransport>>,
    local_transport_count: usize,
    reachability_timeout: Duration,
    sign_timeout: Duration,
    denied_logins: Mutex<DeniedLogins>,
    channels: Mutex<ClientPool>,
    last_cache_miss_sync: Mutex<Option<(u64, Instant)>>,
    shutdown_tx: watch::Sender<bool>,
    in_flight: Arc<InFlightTracker>,
}

impl SignCoordinator {
    pub fn new(
        state: Arc<AgentState>,
        local_transports: Vec<Arc<dyn PhoneTransport>>,
        sign_timeout: Duration,
    ) -> Self {
        Self::with_reachability_timeout(
            state,
            local_transports,
            crate::config::default_device_timeout().min(sign_timeout),
            sign_timeout,
        )
    }

    pub fn with_reachability_timeout(
        state: Arc<AgentState>,
        local_transports: Vec<Arc<dyn PhoneTransport>>,
        reachability_timeout: Duration,
        sign_timeout: Duration,
    ) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            state,
            local_transport_count: local_transports.len(),
            transports: local_transports,
            reachability_timeout,
            sign_timeout,
            denied_logins: Default::default(),
            channels: Default::default(),
            last_cache_miss_sync: Mutex::new(None),
            shutdown_tx,
            in_flight: Arc::new(InFlightTracker::default()),
        }
    }

    /// Register a transport that can wake the phone for explicit commands.
    pub fn with_remote_transport(mut self, transport: Arc<dyn PhoneTransport>) -> Self {
        self.transports.push(transport);
        self
    }

    pub fn has_transports(&self) -> bool {
        !self.transports.is_empty()
    }

    /// Drop idle pooled TLS streams from the previous pairing (and make late
    /// check-ins of old `Client`s no-ops) and notify transports of the new pairing.
    pub async fn notify_pairing_changed(&self) {
        *self.channels.lock().unwrap() = ClientPool::default();
        let active = self.state.paired_phone().await.map(|p| p.pairing_id);
        for transport in &self.transports {
            transport.on_pairing_changed(active).await;
        }
    }

    /// Interrupt in-flight exchanges so they dispatch `CancelRequest`, then wait
    /// up to `grace` for in-flight exchanges and cancellations to finish.
    pub async fn shutdown(&self, grace: Duration) {
        let _ = self.shutdown_tx.send(true);
        if self.in_flight.active.load(Ordering::Acquire) == 0 {
            return;
        }
        let _ = tokio::time::timeout(grace, self.in_flight.wait_idle()).await;
    }

    fn checkin_channel(&self, client: Client) {
        self.channels.lock().unwrap().checkin(client);
    }

    fn paths_for(
        transports: &[Arc<dyn PhoneTransport>],
        phone: &PairedPhone,
    ) -> Result<Vec<Arc<dyn PhoneTransport>>> {
        let paths: Vec<_> = transports
            .iter()
            .filter(|t| t.supports_pairing(phone))
            .cloned()
            .collect();
        ensure!(
            !paths.is_empty(),
            "no usable transport for this pairing; enable Bluetooth or pair with relay"
        );
        Ok(paths)
    }

    fn local_transports(&self) -> &[Arc<dyn PhoneTransport>] {
        &self.transports[..self.local_transport_count]
    }

    pub fn state(&self) -> &Arc<AgentState> {
        &self.state
    }

    /// Execute one SSH signature request against the active paired phone.
    ///
    /// Guarantees:
    /// - Exact `key_blob` match against cached identity (never substitutes another identity).
    /// - Single `msg_id` + `request_id` raced across all transports simultaneously.
    /// - Immediate abort if pairing is replaced while request is pending.
    /// - TLS authentication and request binding, plus verification of the returned SSH signature.
    /// - Best-effort cancellation of an unanswered, dispatched request on timeout,
    ///   pairing replacement, shutdown, or client disconnect.
    pub async fn request_signature(&self, payload: SignRequestPayload) -> Result<Vec<u8>> {
        self.request_signature_cancellable(payload, None).await
    }

    /// Like [`Self::request_signature`], but also aborts and broadcasts `CancelRequest` across
    /// all active transports if `cancel_rx` fires (e.g., local `ssh` client exited via `Ctrl-C`).
    pub async fn request_signature_cancellable(
        &self,
        mut payload: SignRequestPayload,
        cancel_rx: Option<tokio::sync::oneshot::Receiver<()>>,
    ) -> Result<Vec<u8>> {
        ensure!(!self.transports.is_empty(), "no transports configured");
        ensure!(
            payload.ssh_data.len() <= MAX_BODY,
            "SSH sign request payload too large"
        );

        // Validate payload syntax and forwarding policy before a cache miss can
        // trigger a local sync, counter reservation, or an FCM wake.
        let parsed = parse_sign_payload(&payload.ssh_data)?;
        let is_forwarded = !payload.forwarding_binds.is_empty()
            || payload
                .session_bind
                .as_ref()
                .is_some_and(|b| b.is_forwarding_reported);
        if is_forwarded && let ParsedSignPayload::UserAuth(auth) = &parsed {
            ensure!(
                auth.hostbound_server_key_blob.is_some(),
                "forwarded SSH userauth requires publickey-hostbound-v00@openssh.com"
            );
        }

        let mut pairing_watch = self.state.subscribe_pairing_gen();
        let start_gen = *pairing_watch.borrow_and_update();
        let client_cancelled = async move {
            match cancel_rx {
                Some(rx) => {
                    let _ = rx.await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(client_cancelled);

        // Use the pairing's authenticated cached keys on the common path to avoid an extra
        // KeySync round-trip on every SSH login; sync only on a cache miss.
        let mut phone = self.state.paired_phone().await.context("no paired phone")?;

        let login = match &parsed {
            ParsedSignPayload::UserAuth(auth) => Some(
                Sha256::new()
                    .chain_update(phone.pairing_id)
                    .chain_update(&auth.session_id)
                    .finalize()
                    .into(),
            ),
            ParsedSignPayload::SshSig(_) => None,
        };
        if let Some(id) = &login
            && self.denied_logins.lock().unwrap().contains(id)
        {
            bail!("SSH login already denied by user");
        }

        if !phone
            .cached_keys
            .iter()
            .any(|k| k.matches_identity(&payload.key_blob, unix_now()))
        {
            let local = self.local_transports();
            if local.is_empty() {
                bail!("requested key is not cached; run `passhkey sync` to refresh keys");
            }
            let allow_sync = {
                let mut last = self.last_cache_miss_sync.lock().unwrap();
                let now = Instant::now();
                match *last {
                    Some((prev_gen, at))
                        if prev_gen == start_gen
                            && now.duration_since(at) < CACHE_MISS_SYNC_COOLDOWN =>
                    {
                        false
                    }
                    _ => {
                        *last = Some((start_gen, now));
                        true
                    }
                }
            };
            ensure!(
                allow_sync,
                "requested key is not cached; run `passhkey sync` to refresh keys"
            );
            tokio::select! {
                biased;
                () = &mut client_cancelled => bail!("client disconnected"),
                _ = pairing_watch.changed() => bail!("pairing replaced during key sync"),
                result = self.sync_keys_using(local, Refresh::Background) => {
                    result.context("paired phone unreachable while refreshing keys")?;
                }
            }
            phone = self.state.paired_phone().await.context("no paired phone")?;
        }

        let paths = Self::paths_for(&self.transports, &phone)?;
        let matched = phone
            .cached_keys
            .iter()
            .find(|k| k.matches_identity(&payload.key_blob, unix_now()))
            .context("requested key not found on paired phone")?;
        let expected_ssh_pk = SshPublicKey::from_ssh_blob(&matched.ssh_public_key_blob)?;
        let expected_rsa_alg = match &expected_ssh_pk {
            SshPublicKey::Rsa { .. } => Some(rsa_signature_algorithm_for_flags(payload.flags)?),
            _ => {
                ensure!(
                    payload.flags == 0,
                    "unexpected agent sign flags 0x{:x} for {}",
                    payload.flags,
                    expected_ssh_pk.algorithm_name()
                );
                None
            }
        };
        if let ParsedSignPayload::UserAuth(auth) = &parsed {
            ensure!(
                matched.matches_userauth(
                    &payload.key_blob,
                    &auth.public_key_blob,
                    &auth.algorithm,
                    unix_now(),
                ),
                "SSH userauth identity or algorithm does not match requested key"
            );
            if let Some(expected_rsa) = expected_rsa_alg {
                ensure!(
                    auth.algorithm == expected_rsa
                        || auth.algorithm.strip_suffix("-cert-v01@openssh.com")
                            == Some(expected_rsa),
                    "SSH userauth RSA algorithm does not match requested signature flags"
                );
            }
            if payload.key_blob != matched.ssh_public_key_blob {
                // Large composite certificates are already inside the unchanged signed bytes.
                // Send the leaf identifier instead of transmitting the certificate twice. The
                // phone independently verifies attachment, validity and the exact embedded blob.
                payload.key_blob.clone_from(&matched.ssh_public_key_blob);
            }
        }

        info!(
            key = %sanitize_terminal_str(&matched.label),
            transports = paths.len(),
            relay_grant = phone.wake.is_some(),
            "dispatching SignRequest across enabled transports"
        );

        let (transport, response, client) = self
            .exchange_tls(
                &phone,
                &paths,
                Exchange::Sign,
                InnerPayload::SignRequest(payload.clone()),
                start_gen,
                &mut client_cancelled,
            )
            .await?;
        match response {
            InnerPayload::SignResponse(SignResponsePayload::Approved {
                ssh_signature_blob,
                ..
            }) => {
                expected_ssh_pk
                    .verify_ssh_signature_for_flags(
                        &payload.ssh_data,
                        &ssh_signature_blob,
                        payload.flags,
                    )
                    .context("returned SSH signature failed verification")?;
                ensure!(
                    self.state.current_pairing_gen() == start_gen,
                    "pairing replaced"
                );
                self.checkin_channel(client);
                info!(transport, "approved and verified SSH signature");
                Ok(ssh_signature_blob)
            }
            InnerPayload::SignResponse(SignResponsePayload::Denied { reason }) => {
                // Only an authenticated reply matching this exact request can veto the login.
                if reason == SignResponsePayload::USER_DENIED
                    && let Some(id) = login
                {
                    self.denied_logins.lock().unwrap().record(id);
                }
                self.checkin_channel(client);
                let safe_reason = sanitize_terminal_str(&reason);
                info!(transport, reason = %safe_reason, "phone denied SSH sign request");
                bail!("SSH sign request denied: {safe_reason}");
            }
            _ => bail!("unexpected TLS signing reply"),
        }
    }

    async fn ready_channel(
        &self,
        phone: &PairedPhone,
        paths: &[Arc<dyn PhoneTransport>],
        mut exchange: Exchange,
        reuse: bool,
        hybrid_import: bool,
        flight: &mut Option<Flight>,
    ) -> Result<(Client, bool, Vec<Arc<dyn PhoneTransport>>)> {
        let mut active_paths = paths.to_vec();
        let mut last_err = None;
        while !active_paths.is_empty() {
            let mut client = {
                let pool = self.channels.lock().unwrap();
                if hybrid_import {
                    pool.checkout_fresh_import(phone.pairing_id, &phone.psk)?
                } else if reuse && last_err.is_none() {
                    pool.checkout(phone.pairing_id, &phone.psk)?
                } else {
                    pool.checkout_fresh(phone.pairing_id, &phone.psk)?
                }
            };
            match client.handshake(None)? {
                None => return Ok((client, true, active_paths)),
                Some((envelope, handle)) => {
                    let (idx, name, response) = match flight
                        .insert(Flight::new(
                            active_paths.clone(),
                            phone,
                            envelope,
                            handle,
                            exchange,
                        ))
                        .reply()
                        .await
                    {
                        Ok(v) => v,
                        Err(err) => {
                            *flight = None;
                            return Err(err);
                        }
                    };
                    let prev_flight = flight.take();
                    match client.handshake(Some(&response)) {
                        Ok(None) => {
                            drop(prev_flight);
                            confirm_reply_bounded(&active_paths[idx], phone.pairing_id, handle)
                                .await;
                            return Ok((client, false, active_paths));
                        }
                        Ok(Some(_)) => {
                            invalidate_reply_bounded(&active_paths[idx], phone.pairing_id, handle)
                                .await;
                            last_err = Some(anyhow::anyhow!(
                                "{name} returned an unexpected TLS handshake step"
                            ));
                        }
                        Err(err) => {
                            warn!(
                                transport = name,
                                "TLS handshake reply failed authentication; invalidating transport and failing over: {err:#}"
                            );
                            invalidate_reply_bounded(&active_paths[idx], phone.pairing_id, handle)
                                .await;
                            last_err = Some(err.context(format!(
                                "{name} returned an invalid TLS handshake response"
                            )));
                        }
                    }
                    // Only suppress the wake on failover if a wake-capable path
                    // actually started one before a fast invalid HELLO aborted it.
                    let wake_sent = match prev_flight {
                        Some(prev) => prev.abort_and_wake_started().await,
                        None => active_paths.iter().any(|p| p.wake_started(handle)),
                    };
                    active_paths.remove(idx);
                    if wake_sent {
                        exchange = Exchange::BackgroundSync;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("all transports failed TLS handshake")))
    }

    /// Keep one deadline and one pairing snapshot across the handshake and
    /// application race. Only a read-only sync may retry on a new channel.
    async fn exchange_tls(
        &self,
        phone: &PairedPhone,
        paths: &[Arc<dyn PhoneTransport>],
        exchange: Exchange,
        payload: InnerPayload,
        start_gen: u64,
        disconnected: impl Future<Output = ()>,
    ) -> Result<(&'static str, InnerPayload, Client)> {
        let mut generation = self.state.subscribe_pairing_gen();
        ensure!(
            *generation.borrow_and_update() == start_gen,
            "pairing replaced"
        );
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        ensure!(!*shutdown_rx.borrow_and_update(), "agent shutting down");
        // Reject oversized payloads before opening a channel, sending a wake,
        // or persisting a new request_id.
        check_payload_size(&payload)?;

        let _in_flight = self.in_flight.enter();
        let sync_page = match &payload {
            InnerPayload::KeySyncRequest { page } => Some(*page),
            _ => None,
        };
        let hybrid_import = matches!(
            &payload,
            InnerPayload::KeyImportRequest(
                KeyImportRequest::PrepareImport { .. }
                    | KeyImportRequest::InstallWrapped { .. }
                    | KeyImportRequest::InstallSplitHybrid { .. }
            )
        );
        let timeout = if sync_page.is_some() {
            self.reachability_timeout
        } else {
            self.sign_timeout
        };
        let start = tokio::time::Instant::now();
        let deadline = start + timeout;
        let reachability_deadline = start + self.reachability_timeout;
        // Wire time is second-granularity; don't truncate a fractional budget
        // and accidentally give a late handshake an already expired request.
        let wire_seconds = timeout.as_secs() + u64::from(timeout.subsec_nanos() != 0);
        let expires_at = unix_now() + wire_seconds.max(1);
        tokio::pin!(disconnected);
        let mut remaining_paths = paths.to_vec();
        let mut attempt_exchange = exchange;
        // A restarted phone silently drops DATA on old channels. Never trust a
        // pooled stream for an operation that can't safely be sent twice.
        let mut allow_reuse = sync_page.is_some();

        loop {
            let mut outstanding = None;
            let mut pooled_request = false;
            let mut flight = None;
            let attempt_payload = payload.clone();
            let result = tokio::select! {
                biased;
                () = &mut disconnected => Err(Interrupted::Disconnected),
                _ = generation.changed() => Err(Interrupted::PairingReplaced),
                _ = shutdown_rx.wait_for(|&v| v) => Err(Interrupted::Shutdown),
                () = tokio::time::sleep_until(deadline) => Err(Interrupted::Deadline),
                result = async {
                    let setup = self.ready_channel(
                        phone,
                        &remaining_paths,
                        attempt_exchange,
                        allow_reuse,
                        hybrid_import,
                        &mut flight,
                    );
                    let (mut client, reused, active_paths) = if reachability_deadline < deadline {
                        tokio::time::timeout_at(reachability_deadline, setup)
                            .await
                            .context("timed out reaching phone during TLS handshake")??
                    } else {
                        setup.await?
                    };
                    let request_id = self.state.next_request_id(phone.pairing_id).await?;
                    ensure!(self.state.current_pairing_gen() == start_gen, "pairing replaced");
                    let (envelope, handle) =
                        client.request(request_id, expires_at, attempt_payload)?;
                    debug!(request_id = %hex::encode(request_id), "sending TLS application request");
                    outstanding = Some(client);
                    // Only the first flight of the operation may wake the phone.
                    let application = flight.insert(Flight::new(
                        active_paths.clone(),
                        phone,
                        envelope,
                        handle,
                        if reused { attempt_exchange } else { Exchange::BackgroundSync },
                    ));
                    pooled_request = reused;
                    // Reserve half the device budget for a fresh HELLO and sync on pooled reuse.
                    let reply_deadline = reused.then_some(start + timeout / 2);
                    let mut rejected = vec![false; active_paths.len()];
                    loop {
                        let (idx, transport, envelope) = if let Some(rd) = reply_deadline {
                            tokio::time::timeout_at(rd, application.reply())
                                .await
                                .context("pooled sync timed out")??
                        } else {
                            application.reply().await?
                        };
                        let decoded = outstanding
                            .as_mut()
                            .expect("application flight has a TLS client")
                            .response(&envelope);
                        match decoded {
                            Ok(response) => {
                                let client =
                                    outstanding.take().expect("application flight has a TLS client");
                                confirm_reply_bounded(
                                    &active_paths[idx],
                                    phone.pairing_id,
                                    handle,
                                )
                                .await;
                                return Ok::<_, anyhow::Error>(AttemptOutcome::Reply(Box::new((
                                    transport, response, client,
                                ))));
                            }
                            Err(ResponseError::RejectedFlight(err)) => {
                                // Outer HMAC/header check failed before touching TLS state:
                                // drop only the offending path and keep polling siblings.
                                rejected[idx] = true;
                                warn!(
                                    transport,
                                    "ignored unauthenticated TLS response flight; invalidating transport: {err}"
                                );
                                invalidate_reply_bounded(
                                    &active_paths[idx],
                                    phone.pairing_id,
                                    handle,
                                )
                                .await;
                                if application.has_pending() {
                                    continue;
                                }
                                pooled_request = false;
                                return Err(anyhow::Error::from(err).context(format!(
                                    "{transport} returned an invalid TLS response"
                                )));
                            }
                            Err(ResponseError::Fatal(err)) => {
                                rejected[idx] = true;
                                invalidate_reply_bounded(
                                    &active_paths[idx],
                                    phone.pairing_id,
                                    handle,
                                )
                                .await;
                                let surviving: Vec<_> = active_paths
                                    .iter()
                                    .zip(&rejected)
                                    .filter(|&(_, &bad)| !bad)
                                    .map(|(p, _)| p.clone())
                                    .collect();
                                // Idempotent read-only KeySync requests can safely fail over to
                                // remaining transports without duplicating user-visible prompts.
                                if sync_page.is_some()
                                    && !surviving.is_empty()
                                    && tokio::time::Instant::now() < deadline
                                {
                                    warn!(
                                        transport,
                                        "KeySync reply failed TLS authentication; failing over to remaining transport(s): {err:#}"
                                    );
                                    return Ok(AttemptOutcome::RetrySync(surviving));
                                }
                                pooled_request = false;
                                return Err(err.context(format!(
                                    "{transport} returned an invalid TLS response"
                                )));
                            }
                        }
                    }
                } => Ok(result),
            };

            allow_reuse = false;
            let (error, reason) = match result {
                Ok(Ok(AttemptOutcome::Reply(reply))) => {
                    ensure!(
                        self.state.current_pairing_gen() == start_gen,
                        "pairing replaced"
                    );
                    return Ok(*reply);
                }
                Ok(Ok(AttemptOutcome::RetrySync(surviving))) => {
                    let wake_sent = match flight.take() {
                        Some(prev) => prev.abort_and_wake_started().await,
                        None => false,
                    };
                    if wake_sent || !pooled_request {
                        attempt_exchange = Exchange::BackgroundSync;
                    }
                    remaining_paths = surviving;
                    continue;
                }
                Ok(Err(error)) if pooled_request => {
                    let wake_sent = match flight.take() {
                        Some(prev) => prev.abort_and_wake_started().await,
                        None => false,
                    };
                    if wake_sent {
                        attempt_exchange = Exchange::BackgroundSync;
                    }
                    debug!("pooled sync failed; reconnecting: {error:#}");
                    continue;
                }
                Ok(Err(error)) => (error, "cancelled_or_timeout"),
                Err(Interrupted::Disconnected) => {
                    let message = if exchange == Exchange::Import {
                        "key import or certificate attachment interrupted"
                    } else {
                        "client disconnected"
                    };
                    (anyhow::anyhow!(message), "client_disconnected")
                }
                Err(Interrupted::PairingReplaced) => {
                    *self.channels.lock().unwrap() = ClientPool::default();
                    let state = self.state.clone();
                    let transports = self.transports.clone();
                    tokio::spawn(async move {
                        let active = state.paired_phone().await.map(|p| p.pairing_id);
                        for t in transports {
                            t.on_pairing_changed(active).await;
                        }
                    });
                    (
                        anyhow::anyhow!("pairing replaced while request pending"),
                        "pairing_replaced",
                    )
                }
                Err(Interrupted::Shutdown) => {
                    (anyhow::anyhow!("agent shutting down"), "agent_shutdown")
                }
                Err(Interrupted::Deadline) => {
                    let error = match (exchange, sync_page) {
                        (_, Some(page)) => {
                            let waiting = flight
                                .as_ref()
                                .map(Flight::waiting_for)
                                .filter(|names| !names.is_empty())
                                .unwrap_or_else(|| "TLS setup".into());
                            anyhow::anyhow!(
                                "key sync timed out after {timeout:?} waiting for {waiting} (page {page})"
                            )
                        }
                        (Exchange::Import, None) => anyhow::anyhow!(
                            "key import timed out; open Passhkey on the phone and check its key list before retrying"
                        ),
                        _ => anyhow::anyhow!("sign request timed out"),
                    };
                    (error, "cancelled_or_timeout")
                }
            };

            // Never send a cancellation for a handshake, for silent key sync,
            // or after a matching authenticated reply. Use the original pairing
            // and discard the outstanding client even if cancellation cannot be sent.
            let paths_to_cancel = if sync_page.is_none() && outstanding.is_some() {
                flight
                    .as_ref()
                    .map(Flight::cancellation_paths)
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            drop(flight);
            if !paths_to_cancel.is_empty()
                && let Some(mut client) = outstanding
                && let Ok(cancel) = client.cancel(reason.into())
            {
                let delivery = Self::deliver_cancel(paths_to_cancel, phone.clone(), cancel);
                if exchange == Exchange::Import && reason == "client_disconnected" {
                    // A standalone CLI is about to exit; don't detach this send.
                    delivery.await;
                } else {
                    let cancel_guard = self.in_flight.enter();
                    tokio::spawn(async move {
                        let _guard = cancel_guard;
                        delivery.await;
                    });
                }
            }
            return Err(error);
        }
    }

    async fn deliver_cancel(
        transports: Vec<Arc<dyn PhoneTransport>>,
        phone: PairedPhone,
        cancel: PasshkeyEnvelope,
    ) {
        let cancel = Arc::new(cancel);
        let phone = Arc::new(phone);
        let mut sends = JoinSet::new();
        for transport in transports {
            let (phone, cancel) = (phone.clone(), cancel.clone());
            sends.spawn(async move {
                if let Err(e) = transport.send_cancel(&phone, &cancel).await {
                    debug!(
                        transport = transport.name(),
                        "best-effort cancel failed: {e:#}"
                    );
                }
            });
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            while sends.join_next().await.is_some() {}
        })
        .await;
    }

    /// Run one leg of the import against the originally selected pairing. Like signing,
    /// both transports carry the same opaque envelope and only an authenticated reply counts.
    pub async fn import_exchange(
        &self,
        pairing_id: [u8; 16],
        operation: KeyImportRequest,
        disconnected: impl Future<Output = ()>,
    ) -> Result<KeyImportReply> {
        let start_gen = self.state.current_pairing_gen();
        let phone = self
            .state
            .paired_phone()
            .await
            .filter(|p| p.pairing_id == pairing_id)
            .context("phone pairing changed")?;
        let paths = Self::paths_for(&self.transports, &phone)?;
        let cancellable = matches!(
            operation,
            KeyImportRequest::PrepareImport { .. } | KeyImportRequest::ReplaceCertificate { .. }
        );
        let (_, response, client) = self
            .exchange_tls(
                &phone,
                &paths,
                Exchange::Import,
                InnerPayload::KeyImportRequest(operation),
                start_gen,
                async move {
                    if cancellable {
                        disconnected.await;
                    } else {
                        std::future::pending().await
                    }
                },
            )
            .await?;
        match response {
            InnerPayload::KeyImportReply(reply) => {
                self.checkin_channel(client);
                Ok(reply)
            }
            _ => bail!("unexpected TLS key import reply"),
        }
    }

    /// Start once for a long-running agent. Evicts stale pooled streams/links on
    /// pairing replacement, and keeps at most one follow-up refresh per transport
    /// if another key change lands during pagination.
    pub fn watch_key_changes(self: &Arc<Self>) {
        {
            let mut pairing_changes = self.state.subscribe_pairing_gen();
            pairing_changes.borrow_and_update();
            let owner = Arc::downgrade(self);
            tokio::spawn(async move {
                while pairing_changes.changed().await.is_ok() {
                    let Some(coordinator) = owner.upgrade() else {
                        break;
                    };
                    pairing_changes.borrow_and_update();
                    coordinator.notify_pairing_changed().await;
                }
            });
        }
        for (index, transport) in self.transports.iter().enumerate() {
            let Some(mut changes) = transport.key_changes() else {
                continue;
            };
            let owner = Arc::downgrade(self);
            tokio::spawn(async move {
                while changes.changed().await.is_ok() {
                    let Some(coordinator) = owner.upgrade() else {
                        break;
                    };
                    let pairing = *changes.borrow_and_update();
                    let transport = std::slice::from_ref(&coordinator.transports[index]);
                    if let Err(err) = coordinator
                        .sync_keys_using(transport, Refresh::Changed(pairing))
                        .await
                    {
                        debug!("key change refresh failed: {err:#}");
                    }
                }
            });
        }
    }

    /// Best-effort refresh for a newly started agent. Call in a background task so the
    /// saved cache can serve requests while the phone is being contacted.
    pub async fn sync_keys_on_startup(&self) {
        if self.transports.is_empty() || self.state.paired_phone().await.is_none() {
            return;
        }
        if let Err(err) = self
            .sync_keys_using(&self.transports, Refresh::Background)
            .await
        {
            debug!("agent startup key sync failed: {err:#}");
        }
    }

    /// Silently request an updated public-key list from the paired phone across all enabled
    /// transports without triggering a biometric prompt, and atomically persist the verified
    /// key list to `state.json`.
    pub async fn sync_keys(&self) -> Result<Vec<PublicKeySummary>> {
        self.sync_keys_using(&self.transports, Refresh::Explicit)
            .await
    }

    async fn sync_keys_using(
        &self,
        transports: &[Arc<dyn PhoneTransport>],
        reason: Refresh,
    ) -> Result<Vec<PublicKeySummary>> {
        ensure!(
            !transports.is_empty(),
            "no transports available for key sync"
        );

        let mut generation = self.state.subscribe_pairing_gen();
        let start_gen = *generation.borrow_and_update();
        let pairing_id = self
            .state
            .paired_phone()
            .await
            .context("no paired phone")?
            .pairing_id;
        if let Refresh::Changed(expected) = reason
            && pairing_id != expected
        {
            bail!("key change is for a different pairing");
        }
        let mut pages = KeySyncPages::default();
        loop {
            // Refresh the routing and cache snapshot between pages, but never switch phones.
            let phone = self
                .state
                .paired_phone()
                .await
                .filter(|p| p.pairing_id == pairing_id)
                .context("pairing replaced during key sync")?;
            let explicit = matches!(reason, Refresh::Explicit);
            let (page, client) = self
                .sync_page(&phone, pages.next_page(), transports, explicit, start_gen)
                .await?;
            if pages.next_page() == 0
                && page.page == 0
                && page.revision < phone.cached_keys_revision
            {
                self.checkin_channel(client);
                let current = self
                    .state
                    .paired_phone()
                    .await
                    .filter(|p| p.pairing_id == pairing_id)
                    .context("pairing replaced during key sync")?;
                debug!(
                    revision = page.revision,
                    cached_revision = current.cached_keys_revision,
                    "ignoring stale key sync snapshot"
                );
                return Ok(current.cached_keys);
            }
            // The authenticated first page commits to the entire compressed
            // snapshot, not just its prefix. Recreate it from the cache; any
            // difference (including a codec change) takes the normal paged path.
            let complete = if pages.next_page() == 0
                && page.more
                && page.revision >= phone.cached_keys_revision
                && KeySyncPayload::for_page(&phone.cached_keys, page.revision, 0)
                    .is_ok_and(|cached| cached == page)
            {
                debug!("verified full cached key snapshot from first sync page");
                Some(KeySyncSnapshot {
                    revision: page.revision,
                    keys: phone.cached_keys,
                })
            } else {
                pages.push(page)?
            };
            self.checkin_channel(client);
            if let Some(snapshot) = complete {
                match self
                    .state
                    .update_cached_keys(pairing_id, snapshot.revision, snapshot.keys.clone())
                    .await?
                {
                    CacheUpdate::Applied => {
                        ensure!(
                            !generation.has_changed()?,
                            "pairing replaced during key sync"
                        );
                        info!(
                            count = snapshot.keys.len(),
                            revision = snapshot.revision,
                            "synced SSH public keys from paired phone"
                        );
                        return Ok(snapshot.keys);
                    }
                    CacheUpdate::Stale => {
                        let current = self
                            .state
                            .paired_phone()
                            .await
                            .filter(|p| p.pairing_id == pairing_id)
                            .context("pairing replaced during key sync")?;
                        debug!(
                            revision = snapshot.revision,
                            cached_revision = current.cached_keys_revision,
                            "discarded stale key sync snapshot"
                        );
                        return Ok(current.cached_keys);
                    }
                    CacheUpdate::PairingChanged => bail!("pairing replaced during key sync"),
                }
            }
        }
    }

    async fn sync_page(
        &self,
        phone: &PairedPhone,
        page: u32,
        transports: &[Arc<dyn PhoneTransport>],
        explicit: bool,
        start_gen: u64,
    ) -> Result<(KeySyncPayload, Client)> {
        let paths = Self::paths_for(transports, phone)?;
        let exchange = if explicit {
            Exchange::Sync { page }
        } else {
            Exchange::BackgroundSync
        };
        let (transport, response, client) = self
            .exchange_tls(
                phone,
                &paths,
                exchange,
                InnerPayload::KeySyncRequest { page },
                start_gen,
                std::future::pending(),
            )
            .await?;
        match response {
            InnerPayload::KeySyncResponse(payload) => {
                debug!(transport, page, "received key sync page");
                Ok((payload, client))
            }
            _ => bail!("unexpected TLS key sync reply"),
        }
    }
}
