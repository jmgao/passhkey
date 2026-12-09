#![cfg(unix)]

//! End-to-end acceptance tests covering the SSH agent, control IPC, multi-transport TLS,
//! cancellation, pairing lifecycle, and session-bind proofs.

use std::collections::HashMap;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Result, anyhow, bail, ensure};
use passhkey::pairing_flow::{PairingSession, ReplacedPairing};
use passhkey::ssh_agent::serve_unix_socket;
use passhkey::state::{AgentState, CacheUpdate, PairedPhone};
use passhkey::transport::{BoxFuture, Exchange, PhoneTransport, SignCoordinator};
use passhkey_crypto::identity::DeviceIdentityKeyPair;
use passhkey_crypto::keys::{
    BiometricAuthPolicy, HardwareSecurityLevel, ProtectionTier, SoftwareKeyPair, SshKeyAlgorithm,
    SshPublicKey,
};
use passhkey_crypto::ssh_request::{ParsedSignPayload, parse_sign_payload, verify_session_bind};
use passhkey_protocol::channel::{
    Arrival, ChannelTransport, Client, ClientPool, MAX_BODY, Server, is_handshake,
};
use passhkey_protocol::envelope::{EnvelopeKind, PasshkeyEnvelope};
use passhkey_protocol::pairing::{
    DesktopPairing, PairFlight, PairingPsk, PairingQrUri, PhonePairAccepted, PhonePairing,
    RelayOffer,
};
use passhkey_protocol::types::{
    InnerPayload, KeyImportReply, KeyImportRequest, KeySyncPayload, PublicKeySummary,
    SignRequestPayload, SignResponsePayload,
};
use passhkey_protocol::unix_now;
use passhkey_protocol::wake::Credentials;
use tokio::sync::{Mutex, Notify};

type Id = [u8; 16];

// Durable pairing data is separate from the transient PhonePairing TLS state.
struct PairedDesktop {
    id: Id,
    psk: PairingPsk,
    active: bool,
}

#[derive(Default)]
struct PhoneRuntime {
    server: Server,
    // Live prompts, not a replay cache. TLS deduplication belongs to Server.
    pending: HashMap<(Id, Id), [u8; 64]>,
}

/// Simulated Passhkey phone executing real phone-side validation, dedup, cancellation,
/// dropped-PairComplete auto-promotion, and `ssh-mldsa44-ed25519` signing.
struct SimulatedPhone {
    name: String,
    id_kp: DeviceIdentityKeyPair,
    ssh_kp: SoftwareKeyPair,
    key_summary: PublicKeySummary,
    sync_keys: Vec<PublicKeySummary>,
    sync_revision: AtomicU64,
    sync_override: Mutex<Option<(u64, Vec<PublicKeySummary>)>>,
    observed_hybrid: Mutex<Vec<(&'static str, bool)>>,
    reply_imports_immediately: AtomicBool,
    pairing: Mutex<Option<PairedDesktop>>,
    runtime: Mutex<PhoneRuntime>,
    packet_count: AtomicUsize,
    request_count: AtomicUsize,
    duplicate_arrived: Notify,
    prompt_count: AtomicUsize,
    next_denial: Mutex<Option<&'static str>>,
    dismiss_count: AtomicUsize,
    cancel_count: AtomicUsize,
    /// Optional manual gate to pause signing in-flight (for testing `pair --replace` mid-flight).
    hold_gate: Mutex<Option<Arc<Notify>>>,
    prompt_opened_notify: Arc<Notify>,
    /// Most recently verified SignRequestPayload received by the simulated phone.
    last_sign_request: Mutex<Option<SignRequestPayload>>,
}

impl SimulatedPhone {
    fn new(name: &str, hold_gate: Option<Arc<Notify>>) -> Arc<Self> {
        let id_kp = DeviceIdentityKeyPair::generate().unwrap();
        let ssh_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::MlDsa44Ed25519).unwrap();
        let ssh_pk = ssh_kp.public_key().unwrap();
        let key_summary = PublicKeySummary {
            certificates: Vec::new(),
            key_id: format!("key-{name}"),
            label: format!("{name}-mldsa44"),
            algorithm: SshKeyAlgorithm::MlDsa44Ed25519,
            ssh_public_key_blob: ssh_pk.to_ssh_blob(),
            fingerprint_sha256: ssh_pk.fingerprint_sha256(),
            protection_tier: ProtectionTier::HardwareSealedSoftwareKey,
            security_level: HardwareSecurityLevel::StrongBox,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        };
        Arc::new(Self {
            name: name.to_string(),
            id_kp,
            ssh_kp,
            sync_keys: vec![key_summary.clone()],
            sync_revision: AtomicU64::new(1),
            sync_override: Mutex::new(None),
            observed_hybrid: Mutex::new(Vec::new()),
            reply_imports_immediately: AtomicBool::new(false),
            key_summary,
            pairing: Mutex::new(None),
            runtime: Mutex::default(),
            packet_count: AtomicUsize::new(0),
            request_count: AtomicUsize::new(0),
            duplicate_arrived: Notify::new(),
            prompt_count: AtomicUsize::new(0),
            next_denial: Mutex::new(None),
            dismiss_count: AtomicUsize::new(0),
            cancel_count: AtomicUsize::new(0),
            hold_gate: Mutex::new(hold_gate),
            prompt_opened_notify: Arc::new(Notify::new()),
            last_sign_request: Mutex::new(None),
        })
    }

    async fn acknowledge_pairing(
        &self,
        pairing: &mut PhonePairing,
        finished: &PairFlight,
        wake: Option<Credentials>,
        now: u64,
    ) -> Result<PhonePairAccepted> {
        pairing.verify_finished(finished, &self.id_kp.public_key()?, now)?;
        let accepted = pairing.acknowledge(
            finished,
            &self.id_kp,
            self.name.clone(),
            vec![],
            wake,
            self.sync_keys.clone(),
            now,
        )?;
        // Persist pending before sending the ACK; only this record survives a restart.
        *self.pairing.lock().await = Some(PairedDesktop {
            id: accepted.pairing_id,
            psk: accepted.psk.clone(),
            active: false,
        });
        Ok(accepted)
    }

    async fn accept_pair_complete(
        &self,
        pairing: &mut PhonePairing,
        env: &PasshkeyEnvelope,
    ) -> Result<()> {
        ensure!(
            env.header.is(EnvelopeKind::PairComplete),
            "PairComplete must use pairing TLS"
        );
        let mut stored = self.pairing.lock().await;
        let stored = stored
            .as_mut()
            .ok_or_else(|| anyhow!("no pending pairing"))?;
        ensure!(
            env.header.route_handle == stored.id,
            "wrong PairComplete route"
        );
        let complete = pairing.open_complete(env, unix_now())?;
        assert_eq!(complete.pairing_id, stored.id);
        stored.active = true;
        Ok(())
    }

    async fn pair_with(
        &self,
        session: &mut PairingSession,
        state: &Arc<AgentState>,
        drop_pair_complete: bool,
    ) -> Result<Id> {
        let now = unix_now();
        let qr = PairingQrUri::from_uri(&session.qr.to_uri()?)?;
        let (mut pairing, server) = PhonePairing::start(&session.hello, &qr, now)?;
        let server = PairFlight::from_ble_bytes(&server.to_ble_bytes())?;
        let finished = session.continue_handshake(&server, now)?;
        let finished = PairFlight::from_ble_bytes(&finished.to_ble_bytes())?;
        let accepted = self
            .acknowledge_pairing(&mut pairing, &finished, None, now)
            .await?;
        let ack = PairFlight::from_ble_bytes(&accepted.ack.to_ble_bytes())?;
        session.verify_ack(&ack, now)?;
        let complete_env = session
            .commit_verified_ack(state, now)
            .await?
            .complete_envelope;
        assert_eq!(state.paired_phone().await.unwrap().psk, accepted.psk);
        if !drop_pair_complete {
            let complete_env = PasshkeyEnvelope::from_bytes(&complete_env.to_bytes())?;
            assert_eq!(complete_env.header.encapsulation.as_slice(), qr.channel_id);
            self.accept_pair_complete(&mut pairing, &complete_env)
                .await?;
        }
        Ok(accepted.pairing_id)
    }

    async fn handle_tls(&self, env: &PasshkeyEnvelope) -> Result<Option<PasshkeyEnvelope>> {
        self.handle_tls_on(env, ChannelTransport::Ble).await
    }

    async fn handle_tls_on(
        &self,
        env: &PasshkeyEnvelope,
        transport: ChannelTransport,
    ) -> Result<Option<PasshkeyEnvelope>> {
        ensure!(
            env.header.is(EnvelopeKind::Operational),
            "operational traffic must use TLS"
        );
        self.packet_count.fetch_add(1, Ordering::SeqCst);
        let mut pairing = self.pairing.lock().await;
        let paired = pairing
            .as_mut()
            .ok_or_else(|| anyhow!("phone not paired"))?;
        ensure!(
            env.header.route_handle == paired.id,
            "unknown pairing route"
        );

        let digest = env.digest_sha512();
        let mut runtime = self.runtime.lock().await;
        let (inner, hybrid) = match runtime.server.receive(env, &paired.psk, transport)? {
            Arrival::Reply(reply) => return Ok(Some(reply)),
            Arrival::Duplicate => {
                if runtime.pending.values().any(|d| *d == digest) {
                    self.duplicate_arrived.notify_one();
                }
                return Ok(None);
            }
            Arrival::Request { inner, hybrid } => (*inner, hybrid),
        };
        let label = match &inner.payload {
            InnerPayload::SignRequest(_) => Some("sign"),
            InnerPayload::KeySyncRequest { .. } => Some("sync"),
            InnerPayload::KeyImportRequest(KeyImportRequest::PrepareImport { .. }) => {
                Some("prepare_import")
            }
            InnerPayload::KeyImportRequest(KeyImportRequest::InstallWrapped { .. }) => {
                Some("install_wrapped")
            }
            InnerPayload::KeyImportRequest(KeyImportRequest::InstallSplitHybrid { .. }) => {
                Some("install_split_hybrid")
            }
            InnerPayload::KeyImportRequest(KeyImportRequest::ReplaceCertificate { .. }) => {
                Some("replace_cert")
            }
            _ => None,
        };
        if let Some(label) = label {
            self.observed_hybrid.lock().await.push((label, hybrid));
        }

        // Recover a pending pairing only once application data authenticates.
        assert_eq!(inner.pairing_id, paired.id);
        paired.active = true;
        drop(pairing);

        let key = (inner.pairing_id, inner.request_id);
        if !matches!(&inner.payload, InnerPayload::CancelRequest(_)) {
            assert!(inner.reply_handle.is_some());
            self.request_count.fetch_add(1, Ordering::SeqCst);
        }

        let response = match inner.payload {
            InnerPayload::CancelRequest(cancel) => {
                assert_eq!(cancel.target_request_id, inner.request_id);
                self.cancel_count.fetch_add(1, Ordering::SeqCst);
                if runtime.pending.remove(&key).is_some() {
                    self.dismiss_count.fetch_add(1, Ordering::SeqCst);
                }
                return Ok(None);
            }
            InnerPayload::KeyImportRequest(
                KeyImportRequest::PrepareImport { .. }
                | KeyImportRequest::ReplaceCertificate { .. },
            ) if !self.reply_imports_immediately.load(Ordering::SeqCst) => {
                assert!(runtime.pending.insert(key, digest).is_none());
                drop(runtime);
                self.prompt_opened_notify.notify_one();
                return std::future::pending().await;
            }
            InnerPayload::KeyImportRequest(_) => {
                InnerPayload::KeyImportReply(KeyImportReply::Rejected)
            }
            InnerPayload::KeySyncRequest { page } => {
                let (rev, keys) = match self.sync_override.lock().await.clone() {
                    Some(pair) => pair,
                    None => (
                        self.sync_revision.load(Ordering::SeqCst),
                        self.sync_keys.clone(),
                    ),
                };
                InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&keys, rev, page)?)
            }
            InnerPayload::SignRequest(req) => {
                let parsed = parse_sign_payload(&req.ssh_data)?;
                if let ParsedSignPayload::UserAuth(ref ua) = parsed
                    && let Some(ref proof) = req.session_bind
                {
                    verify_session_bind(
                        proof,
                        &ua.session_id,
                        ua.hostbound_server_key_blob.as_deref(),
                    )?;
                }
                assert!(runtime.pending.insert(key, digest).is_none());
                let gate = self.hold_gate.lock().await.take();
                drop(runtime);
                *self.last_sign_request.lock().await = Some(req.clone());
                self.prompt_count.fetch_add(1, Ordering::SeqCst);
                self.prompt_opened_notify.notify_one();

                if let Some(gate) = gate {
                    gate.notified().await;
                }

                runtime = self.runtime.lock().await;
                if runtime.pending.remove(&key).is_none() {
                    return Ok(None);
                }
                let response = match self.next_denial.lock().await.take() {
                    Some(reason) => SignResponsePayload::Denied {
                        reason: reason.into(),
                    },
                    None => SignResponsePayload::Approved {
                        ssh_signature_blob: self.ssh_kp.sign_ssh(&req.ssh_data)?,
                    },
                };
                InnerPayload::SignResponse(response)
            }
            _ => bail!("unexpected phone application payload"),
        };
        Ok(Some(runtime.server.respond(digest, response)?))
    }
}

/// Simulated transport that routes envelopes to the phone matching `phone.pairing_id` with
/// configurable latency to simulate racing BLE against the relay.
struct SimTransport {
    changes: tokio::sync::watch::Sender<Id>,
    exchanges: AtomicUsize,
    hello_exchanges: AtomicUsize,
    background_exchanges: AtomicUsize,
    cancel_sends: AtomicUsize,
    drop_next_data_reply: AtomicBool,
    wakes_started: std::sync::Mutex<Vec<Id>>,
    seen_exchanges: std::sync::Mutex<Vec<(bool, Exchange)>>,
    wake_delay: std::sync::Mutex<Duration>,
    name: &'static str,
    delay: Duration,
    phones: Arc<Mutex<Vec<Arc<SimulatedPhone>>>>,
}

impl SimTransport {
    fn new(
        name: &'static str,
        delay: Duration,
        phones: Arc<Mutex<Vec<Arc<SimulatedPhone>>>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            changes: tokio::sync::watch::channel([0; 16]).0,
            exchanges: AtomicUsize::new(0),
            hello_exchanges: AtomicUsize::new(0),
            background_exchanges: AtomicUsize::new(0),
            cancel_sends: AtomicUsize::new(0),
            drop_next_data_reply: AtomicBool::new(false),
            wakes_started: std::sync::Mutex::new(Vec::new()),
            seen_exchanges: std::sync::Mutex::new(Vec::new()),
            wake_delay: std::sync::Mutex::new(Duration::ZERO),
            name,
            delay,
            phones,
        })
    }

    async fn find_phone(&self, pairing_id: [u8; 16]) -> Result<Arc<SimulatedPhone>> {
        let list = self.phones.lock().await;
        for p in list.iter() {
            if p.pairing
                .lock()
                .await
                .as_ref()
                .is_some_and(|p| p.id == pairing_id)
            {
                return Ok(Arc::clone(p));
            }
        }
        Err(anyhow!("no simulated phone for pairing_id"))
    }
}

impl PhoneTransport for SimTransport {
    fn key_changes(&self) -> Option<tokio::sync::watch::Receiver<[u8; 16]>> {
        Some(self.changes.subscribe())
    }
    fn name(&self) -> &'static str {
        self.name
    }

    fn wake_started(&self, reply_handle: Id) -> bool {
        self.wakes_started.lock().unwrap().contains(&reply_handle)
    }

    fn send_and_wait<'a>(
        &'a self,
        phone: &'a PairedPhone,
        request: &'a PasshkeyEnvelope,
        reply_handle: Id,
        exchange: Exchange,
    ) -> BoxFuture<'a, Result<PasshkeyEnvelope>> {
        let hello = is_handshake(request);
        self.exchanges.fetch_add(1, Ordering::SeqCst);
        self.seen_exchanges.lock().unwrap().push((hello, exchange));
        if hello {
            self.hello_exchanges.fetch_add(1, Ordering::SeqCst);
        }
        if exchange == Exchange::BackgroundSync {
            self.background_exchanges.fetch_add(1, Ordering::SeqCst);
        }
        let triggers_wake = self.name == "relay"
            && matches!(
                exchange,
                Exchange::Sign | Exchange::Import | Exchange::Sync { page: 0 }
            );
        let wake_delay = *self.wake_delay.lock().unwrap();
        if triggers_wake && wake_delay.is_zero() {
            self.wakes_started.lock().unwrap().push(reply_handle);
        }
        let channel_transport = if self.name == "relay" {
            ChannelTransport::Relay
        } else {
            ChannelTransport::Ble
        };
        Box::pin(async move {
            if triggers_wake && !wake_delay.is_zero() {
                tokio::time::sleep(wake_delay).await;
                self.wakes_started.lock().unwrap().push(reply_handle);
            }
            tokio::time::sleep(self.delay).await;
            let target = self.find_phone(phone.pairing_id).await?;
            let reply = target.handle_tls_on(request, channel_transport).await;
            if !is_handshake(request) && self.drop_next_data_reply.swap(false, Ordering::SeqCst) {
                return std::future::pending().await;
            }
            match reply? {
                Some(resp) => {
                    assert_eq!(resp.header.kind, EnvelopeKind::Operational);
                    assert_eq!(resp.header.route_handle, reply_handle);
                    Ok(resp)
                }
                None => Err(anyhow!("duplicate or cancelled on {}", self.name)),
            }
        })
    }

    fn send_cancel<'a>(
        &'a self,
        phone: &'a PairedPhone,
        cancel: &'a PasshkeyEnvelope,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.cancel_sends.fetch_add(1, Ordering::SeqCst);
            let target = self.find_phone(phone.pairing_id).await?;
            assert!(target.handle_tls(cancel).await?.is_none());
            Ok(())
        })
    }
}

async fn start_pairing(state: &Arc<AgentState>, hostname: &str) -> Result<PairingSession> {
    PairingSession::start_with_policy(state, hostname.into(), None, true, true).await
}

fn sign_request(key_blob: Vec<u8>, ssh_data: Vec<u8>) -> SignRequestPayload {
    SignRequestPayload {
        key_blob,
        ssh_data,
        flags: 0,
        session_bind: None,
        forwarding_binds: Vec::new(),
        desktop_hostname: "atlas".into(),
        unverified_context: Default::default(),
    }
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let p = std::env::temp_dir().join(format!("passhkey_acc_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
    p
}

#[tokio::test]
async fn paginated_sync_replaces_the_cache_only_after_a_complete_snapshot() {
    use passhkey_protocol::key_sync::{KeySyncPages, KeySyncSnapshot};

    let state = AgentState::in_memory().unwrap();
    let mut phone = SimulatedPhone::new("many-keys", None);
    let keys: Vec<_> = (0..5)
        .map(|i| {
            let algorithm = SshKeyAlgorithm::MlDsa87P384;
            let pk = SoftwareKeyPair::generate(algorithm)
                .unwrap()
                .public_key()
                .unwrap();
            PublicKeySummary {
                key_id: format!("k_{i}"),
                algorithm,
                ssh_public_key_blob: pk.to_ssh_blob(),
                fingerprint_sha256: pk.fingerprint_sha256(),
                ..phone.key_summary.clone()
            }
        })
        .collect();
    Arc::get_mut(&mut phone).unwrap().sync_keys = keys.clone();
    let mut session = start_pairing(&state, "atlas").await.unwrap();
    phone.pair_with(&mut session, &state, false).await.unwrap();
    assert!(
        state.cached_keys().await.is_empty(),
        "large initial cache should be deferred"
    );
    let phones = Arc::new(Mutex::new(vec![phone.clone()]));
    let transport = SimTransport::new("test", Duration::ZERO, phones);
    let coord = SignCoordinator::new(state.clone(), vec![transport], Duration::from_secs(5));
    assert_eq!(coord.sync_keys().await.unwrap(), keys);
    let full_sync_requests = phone.request_count.swap(0, Ordering::SeqCst);
    assert!(full_sync_requests > 1);
    assert_eq!(state.cached_keys().await, keys);

    // Even an unchanged cache must be freshly authenticated by the phone.
    assert_eq!(coord.sync_keys().await.unwrap(), keys);
    assert_eq!(phone.request_count.swap(0, Ordering::SeqCst), 1);

    // A change at the end of the list requires the full snapshot again.
    let mut stale = keys.clone();
    stale.last_mut().unwrap().label.push_str("-stale");
    let pairing_id = state.paired_phone().await.unwrap().pairing_id;
    assert_eq!(
        state
            .update_cached_keys(pairing_id, 1, stale)
            .await
            .unwrap(),
        CacheUpdate::Applied
    );
    phone.sync_revision.store(2, Ordering::SeqCst);
    assert_eq!(coord.sync_keys().await.unwrap(), keys);
    assert_eq!(
        phone.request_count.load(Ordering::SeqCst),
        full_sync_requests
    );
    assert_eq!(state.cached_keys().await, keys);

    let first = KeySyncPayload::for_page(&keys, 1, 0).unwrap();
    assert!(first.more);
    let mut pages = KeySyncPages::default();
    assert!(pages.push(first.clone()).unwrap().is_none());
    assert!(pages.push(first.clone()).is_err());
    assert!(
        pages
            .push(KeySyncPayload::for_page(&keys[..1], 1, 1).unwrap())
            .is_err()
    );
    let mut truncated = first;
    truncated.more = false;
    assert!(KeySyncPages::default().push(truncated).is_err());
    let empty = KeySyncPayload::for_page(&[], 1, 0).unwrap();
    assert_eq!(
        KeySyncPages::default().push(empty).unwrap(),
        Some(KeySyncSnapshot {
            revision: 1,
            keys: vec![],
        })
    );
}

#[tokio::test]
async fn sync_fails_if_pairing_is_replaced_while_waiting() {
    let state = AgentState::in_memory().unwrap();
    let old = SimulatedPhone::new("old", None);
    let mut session = start_pairing(&state, "atlas").await.unwrap();
    old.pair_with(&mut session, &state, false).await.unwrap();
    let phones = Arc::new(Mutex::new(vec![old]));
    let transport = SimTransport::new("test", Duration::from_secs(30), phones);
    let coord = SignCoordinator::new(state.clone(), vec![transport], Duration::from_secs(5));
    let sync = coord.sync_keys();
    tokio::pin!(sync);
    tokio::select! {
        biased;
        _ = &mut sync => panic!("sync completed before the replacement"),
        _ = tokio::task::yield_now() => {}
    }
    let new = SimulatedPhone::new("new", None);
    let mut session = start_pairing(&state, "atlas").await.unwrap();
    new.pair_with(&mut session, &state, false).await.unwrap();
    assert!(
        sync.await
            .unwrap_err()
            .to_string()
            .contains("pairing replaced")
    );
    assert_eq!(
        state.cached_keys().await,
        std::slice::from_ref(&new.key_summary)
    );
}

#[tokio::test]
async fn startup_sync_refreshes_the_cached_keys_without_prompting() {
    let state = AgentState::in_memory().unwrap();
    let phone = SimulatedPhone::new("pixel-startup", None);
    let mut session = start_pairing(&state, "atlas").await.unwrap();
    let pairing_id = phone.pair_with(&mut session, &state, false).await.unwrap();
    state
        .update_cached_keys(pairing_id, 0, Vec::new())
        .await
        .unwrap();

    let phones = Arc::new(Mutex::new(vec![Arc::clone(&phone)]));
    let transport = SimTransport::new("test", Duration::from_millis(1), Arc::clone(&phones));
    let coord = SignCoordinator::new(Arc::clone(&state), vec![transport], Duration::from_secs(5));
    coord.sync_keys_on_startup().await;
    assert_eq!(
        state.cached_keys().await,
        std::slice::from_ref(&phone.key_summary)
    );
    assert_eq!(phone.request_count.load(Ordering::SeqCst), 1);
    assert_eq!(phone.prompt_count.load(Ordering::SeqCst), 0);

    phones.lock().await.clear(); // The phone is now unreachable.
    coord.sync_keys_on_startup().await;
    assert_eq!(
        state.cached_keys().await,
        std::slice::from_ref(&phone.key_summary)
    );
}

#[tokio::test]
async fn startup_and_change_hints_sync_without_an_explicit_wake() {
    let state = AgentState::in_memory().unwrap();
    let phone = SimulatedPhone::new("remote-only", None);
    let mut session = start_pairing(&state, "atlas").await.unwrap();
    let pairing_id = phone.pair_with(&mut session, &state, false).await.unwrap();
    state
        .update_cached_keys(pairing_id, 0, Vec::new())
        .await
        .unwrap();

    let phones = Arc::new(Mutex::new(vec![Arc::clone(&phone)]));
    let relay = SimTransport::new("relay", Duration::ZERO, phones);
    let coordinator = Arc::new(
        SignCoordinator::new(Arc::clone(&state), vec![], Duration::from_secs(5))
            .with_remote_transport(relay.clone()),
    );
    coordinator.watch_key_changes();
    coordinator.sync_keys_on_startup().await;
    assert_eq!(
        state.cached_keys().await.as_slice(),
        std::slice::from_ref(&phone.key_summary)
    );
    // The single HELLO and its application flight both avoid a wake.
    assert_eq!(relay.exchanges.load(Ordering::SeqCst), 2);
    assert_eq!(relay.hello_exchanges.load(Ordering::SeqCst), 1);
    assert_eq!(relay.background_exchanges.load(Ordering::SeqCst), 2);
    state
        .update_cached_keys(pairing_id, 1, vec![])
        .await
        .unwrap();
    phone.sync_revision.store(2, Ordering::SeqCst);

    let sign = coordinator.request_signature(sign_request(
        phone.key_summary.ssh_public_key_blob.clone(),
        sample_sshsig(0x01),
    ));
    assert!(
        sign.await
            .unwrap_err()
            .to_string()
            .contains("passhkey sync")
    );
    // An SSH cache miss itself still does not initiate a remote refresh.
    assert_eq!(phone.request_count.load(Ordering::SeqCst), 1);
    relay.changes.send_replace(pairing_id);
    tokio::time::timeout(Duration::from_secs(3), async {
        while state.cached_keys().await.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        state.cached_keys().await.as_slice(),
        std::slice::from_ref(&phone.key_summary)
    );
    assert_eq!(relay.exchanges.load(Ordering::SeqCst), 3);
    assert_eq!(relay.background_exchanges.load(Ordering::SeqCst), 3);
    assert_eq!(
        coordinator.sync_keys().await.unwrap().as_slice(),
        std::slice::from_ref(&phone.key_summary)
    );
    assert_eq!(relay.exchanges.load(Ordering::SeqCst), 4);
    assert_eq!(relay.background_exchanges.load(Ordering::SeqCst), 3);
    assert_eq!(phone.request_count.load(Ordering::SeqCst), 3);
    assert_eq!(phone.prompt_count.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate2_list_identities_silent_and_dual_transport_real_openssh_sign_verify() {
    let dir = temp_dir("dual_race");
    let sock = dir.join("agent.sock");
    let state = AgentState::in_memory().unwrap();

    let hold_gate = Arc::new(Notify::new());
    let phone = SimulatedPhone::new("pixel", Some(hold_gate.clone()));
    let mut session = start_pairing(&state, "atlas").await.unwrap();
    phone.pair_with(&mut session, &state, false).await.unwrap();

    let phones = Arc::new(Mutex::new(vec![Arc::clone(&phone)]));
    // Race BLE (5ms) and the relay (25ms) to the same phone.
    let ble = SimTransport::new("ble", Duration::from_millis(5), Arc::clone(&phones));
    let relay = SimTransport::new("relay", Duration::from_millis(25), Arc::clone(&phones));

    let coord = Arc::new(
        SignCoordinator::new(
            Arc::clone(&state),
            vec![ble.clone()],
            Duration::from_secs(10),
        )
        .with_remote_transport(relay.clone()),
    );

    let sock_c = sock.clone();
    let server = tokio::spawn(async move {
        let _ = serve_unix_socket(&sock_c, "atlas".into(), coord).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // `ssh-add -L` lists cached identity without waking the phone.
    let list_out = Command::new("ssh-add")
        .arg("-L")
        .env("SSH_AUTH_SOCK", &sock)
        .output()
        .expect("run ssh-add -L");
    assert!(
        list_out.status.success(),
        "ssh-add -L failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let listed = String::from_utf8_lossy(&list_out.stdout);
    assert!(listed.contains("ssh-mldsa44-ed25519"), "got: {listed}");
    assert_eq!(
        phone.packet_count.load(Ordering::SeqCst),
        0,
        "ssh-add -L must never wake the phone"
    );

    let pub_path = dir.join("id.pub");
    let allowed_path = dir.join("allowed_signers");
    let msg_path = dir.join("msg.txt");
    let pk = SshPublicKey::from_ssh_blob(&phone.key_summary.ssh_public_key_blob).unwrap();
    let pub_line = pk.to_authorized_key(Some("pixel-mldsa44")).unwrap();
    std::fs::write(&pub_path, format!("{pub_line}\n")).unwrap();
    std::fs::write(&allowed_path, format!("jmgao {pub_line}\n")).unwrap();
    std::fs::write(
        &msg_path,
        b"signed via passhkey-agent over dual transport!\n",
    )
    .unwrap();

    let sign_out = tokio::task::spawn_blocking({
        let sock = sock.clone();
        let pub_path = pub_path.clone();
        let msg_path = msg_path.clone();
        move || {
            Command::new("ssh-keygen")
                .args([
                    "-Y",
                    "sign",
                    "-f",
                    pub_path.to_str().unwrap(),
                    "-n",
                    "passhkey-e2e",
                    msg_path.to_str().unwrap(),
                ])
                .env("SSH_AUTH_SOCK", &sock)
                .output()
                .expect("run ssh-keygen -Y sign")
        }
    });
    // Keep the phone prompt live until both paths deliver the same TLS request.
    tokio::time::timeout(Duration::from_secs(3), phone.duplicate_arrived.notified())
        .await
        .expect("losing path should deliver a duplicate TLS application request");
    hold_gate.notify_one();
    let sign_out = sign_out.await.unwrap();

    assert!(
        sign_out.status.success(),
        "ssh-keygen -Y sign failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sign_out.stdout),
        String::from_utf8_lossy(&sign_out.stderr)
    );

    // Both paths race the HELLO and then the application request carrying Finished.
    assert_eq!(ble.exchanges.load(Ordering::SeqCst), 2);
    assert_eq!(relay.exchanges.load(Ordering::SeqCst), 2);
    assert_eq!(ble.hello_exchanges.load(Ordering::SeqCst), 1);
    assert_eq!(relay.hello_exchanges.load(Ordering::SeqCst), 1);
    // Only the first flight can request a wake.
    assert_eq!(ble.background_exchanges.load(Ordering::SeqCst), 1);
    assert_eq!(relay.background_exchanges.load(Ordering::SeqCst), 1);

    // A verified reply does not send a cancellation on either path.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(ble.cancel_sends.load(Ordering::SeqCst), 0);
    assert_eq!(relay.cancel_sends.load(Ordering::SeqCst), 0);
    assert_eq!(phone.request_count.load(Ordering::SeqCst), 1);

    // The phone must show exactly one prompt even though both transports raced.
    assert_eq!(
        phone.prompt_count.load(Ordering::SeqCst),
        1,
        "dual transport race must produce exactly ONE prompt"
    );

    let sig_path = dir.join("msg.txt.sig");
    let mut verifier = Command::new("ssh-keygen")
        .args([
            "-Y",
            "verify",
            "-f",
            allowed_path.to_str().unwrap(),
            "-I",
            "jmgao",
            "-n",
            "passhkey-e2e",
            "-s",
            sig_path.to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    verifier
        .stdin
        .take()
        .unwrap()
        .write_all(b"signed via passhkey-agent over dual transport!\n")
        .unwrap();
    let vout = verifier.wait_with_output().unwrap();
    assert!(
        vout.status.success(),
        "ssh-keygen -Y verify failed: {}",
        String::from_utf8_lossy(&vout.stderr)
    );

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Real sshd in inetd mode over a local pipe (no listening port or system config changes).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires OpenSSH 10.6+ sshd permitting login by the current user"]
async fn certificate_agent_login() {
    use passhkey_crypto::openssh::UserCertificate;
    let dir = temp_dir("cert_login");
    let sock = dir.join("agent.sock");
    let state = AgentState::in_memory().unwrap();
    let mut phone = SimulatedPhone::new("cert-phone", None);
    let user = std::env::var("USER").unwrap();
    let keygen = |args: &[&str]| {
        assert!(
            Command::new("ssh-keygen")
                .current_dir(&dir)
                .args(args)
                .status()
                .unwrap()
                .success()
        )
    };
    for key in ["host", "ca1", "ca2", "untrusted"] {
        keygen(&["-q", "-t", "ed25519", "-N", "", "-f", key]);
    }
    std::fs::write(
        dir.join("user.pub"),
        phone
            .ssh_kp
            .public_key()
            .unwrap()
            .to_authorized_key(None)
            .unwrap(),
    )
    .unwrap();
    for ca in ["ca1", "ca2"] {
        keygen(&[
            "-q", "-s", ca, "-I", ca, "-n", &user, "-V", "-1m:+1h", "user.pub",
        ]);
        let cert =
            UserCertificate::parse(&std::fs::read_to_string(dir.join("user-cert.pub")).unwrap())
                .unwrap();
        Arc::get_mut(&mut phone)
            .unwrap()
            .key_summary
            .certificates
            .push(cert);
    }
    let paired_phone = Arc::get_mut(&mut phone).unwrap();
    paired_phone.sync_keys[0] = paired_phone.key_summary.clone();
    let mut session = start_pairing(&state, "atlas").await.unwrap();
    phone.pair_with(&mut session, &state, false).await.unwrap();
    let transport = SimTransport::new(
        "ble",
        Duration::from_millis(1),
        Arc::new(Mutex::new(vec![phone.clone()])),
    );
    let coord = Arc::new(SignCoordinator::new(
        state,
        vec![transport],
        Duration::from_secs(10),
    ));
    let server_sock = sock.clone();
    let server =
        tokio::spawn(async move { serve_unix_socket(&server_sock, "atlas".into(), coord).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let path = dir.display();
    std::fs::write(dir.join("sshd.conf"), format!("HostKey {path}/host\nStrictModes no\nAuthorizedKeysFile {path}/authorized_keys\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\n")).unwrap();
    let sshd = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|p| p.join("sshd"))
        .find(|p| p.is_file())
        .unwrap();
    for (ca, accepted) in [("ca2", true), ("ca1", true), ("untrusted", false)] {
        let pubkey = std::fs::read_to_string(dir.join(format!("{ca}.pub"))).unwrap();
        std::fs::write(
            dir.join("authorized_keys"),
            format!("cert-authority,principals=\"{user}\" {pubkey}"),
        )
        .unwrap();
        let out = Command::new("ssh")
            .args([
                "-F",
                "/dev/null",
                "-oBatchMode=yes",
                "-oIdentityFile=none",
                "-oUserKnownHostsFile=/dev/null",
                "-oStrictHostKeyChecking=no",
                "-oConnectTimeout=8",
                "-o",
                &format!("ProxyCommand={} -i -e -f {path}/sshd.conf", sshd.display()),
                "localhost",
                "true",
            ])
            .env("SSH_AUTH_SOCK", &sock)
            .output()
            .unwrap();
        assert_eq!(
            out.status.success(),
            accepted,
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        if accepted {
            let req = phone.last_sign_request.lock().await.clone().unwrap();
            let ParsedSignPayload::UserAuth(ua) = parse_sign_payload(&req.ssh_data).unwrap() else {
                panic!()
            };
            let host = ua
                .hostbound_server_key_blob
                .as_deref()
                .expect("host-bound login");
            verify_session_bind(
                req.session_bind.as_ref().expect("session binding"),
                &ua.session_id,
                Some(host),
            )
            .unwrap();
            assert!(phone.key_summary.matches_userauth(
                &req.key_blob,
                &ua.public_key_blob,
                &ua.algorithm,
                unix_now()
            ));
            assert!(
                phone
                    .key_summary
                    .certificates
                    .iter()
                    .any(|c| c.blob() == ua.public_key_blob)
            );
        }
    }
    server.abort();
    std::fs::remove_dir_all(dir).unwrap();
}

fn userauth_request(user_pk: &SshPublicKey, sid: &[u8]) -> SignRequestPayload {
    use passhkey_crypto::ssh_wire::SshWriter;
    let mut w = SshWriter::new();
    w.write_bytes(sid);
    w.write_u8(50);
    w.write_str("alice");
    w.write_str("ssh-connection");
    w.write_str("publickey");
    w.write_bool(true);
    w.write_str(user_pk.algorithm_name());
    w.write_bytes(&user_pk.to_ssh_blob());
    sign_request(user_pk.to_ssh_blob(), w.into_bytes())
}

#[tokio::test]
async fn explicit_denial_suppresses_other_keys_only_for_that_login() {
    let state = AgentState::in_memory().unwrap();
    let mut phone = SimulatedPhone::new("pixel", None);
    let primary = phone.ssh_kp.public_key().unwrap();
    let other = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519)
        .unwrap()
        .public_key()
        .unwrap();
    let second = PublicKeySummary {
        key_id: "second".into(),
        label: "second".into(),
        algorithm: SshKeyAlgorithm::Ed25519,
        ssh_public_key_blob: other.to_ssh_blob(),
        fingerprint_sha256: other.fingerprint_sha256(),
        ..phone.key_summary.clone()
    };
    Arc::get_mut(&mut phone).unwrap().sync_keys.push(second);
    let mut session = start_pairing(&state, "atlas").await.unwrap();
    phone.pair_with(&mut session, &state, false).await.unwrap();
    let phones = Arc::new(Mutex::new(vec![Arc::clone(&phone)]));
    let ble = SimTransport::new("ble", Duration::ZERO, phones);
    let coord = SignCoordinator::new(state, vec![ble], Duration::from_secs(5));

    *phone.next_denial.lock().await = Some(SignResponsePayload::USER_DENIED);
    let denied = coord
        .request_signature(userauth_request(&primary, b"login"))
        .await
        .unwrap_err();
    assert!(
        denied
            .to_string()
            .contains(SignResponsePayload::USER_DENIED)
    );
    for key in [&other, &primary] {
        assert!(
            coord
                .request_signature(userauth_request(key, b"login"))
                .await
                .is_err()
        );
    }
    assert_eq!(phone.prompt_count.load(Ordering::SeqCst), 1);
    assert_eq!(phone.request_count.load(Ordering::SeqCst), 1);

    // A new exchange hash gets a fresh decision. An automatic rejection of
    // one identity must not veto the next identity in that exchange.
    *phone.next_denial.lock().await = Some("key unavailable");
    let rejected = coord
        .request_signature(userauth_request(&other, b"new"))
        .await
        .unwrap_err();
    assert!(rejected.to_string().contains("key unavailable"));
    coord
        .request_signature(userauth_request(&primary, b"new"))
        .await
        .unwrap();
    assert_eq!(phone.prompt_count.load(Ordering::SeqCst), 3);
}

fn sample_sshsig(fill: u8) -> Vec<u8> {
    let mut w = passhkey_crypto::ssh_wire::SshWriter::new();
    w.write_raw(b"SSHSIG");
    w.write_str("file");
    w.write_bytes(b"");
    w.write_str("sha512");
    w.write_bytes(&[fill; 64]);
    w.into_bytes()
}

async fn cold_client(state: &AgentState, phone: &SimulatedPhone) -> Result<Client> {
    let paired = state.paired_phone().await.unwrap();
    let pool = ClientPool::default();
    let mut client = pool.checkout(paired.pairing_id, &paired.psk)?;
    let (hello, handle) = client
        .handshake(None)?
        .expect("cold client must send HELLO");
    assert!(is_handshake(&hello));
    let reply = phone
        .handle_tls(&hello)
        .await?
        .expect("HELLO must receive a reply");
    assert_eq!(reply.header.route_handle, handle);
    assert!(client.handshake(Some(&reply))?.is_none());
    Ok(client)
}

#[tokio::test]
async fn tls_requires_the_pairing_psk_and_finished_before_dispatch() -> Result<()> {
    let state = AgentState::in_memory()?;
    let phone = SimulatedPhone::new("psk-auth", None);
    let mut pairing = start_pairing(&state, "atlas").await?;
    let pairing_id = phone.pair_with(&mut pairing, &state, true).await?;
    let paired = state.paired_phone().await.unwrap();

    // The public route and a PSK of the right length are not enough.
    let mut wrong = *paired.psk.as_bytes();
    wrong[0] ^= 1;
    let pool = ClientPool::default();
    let mut wrong_client = pool.checkout(pairing_id, &PairingPsk::from_bytes(wrong))?;
    let (hello, _) = wrong_client.handshake(None)?.unwrap();
    match phone.handle_tls(&hello).await {
        Err(_) => {}
        Ok(Some(alert)) => assert!(wrong_client.handshake(Some(&alert)).is_err()),
        Ok(None) => panic!("first HELLO with wrong PSK was silently dropped"),
    }

    let mut client = cold_client(&state, &phone).await?;
    assert_eq!(phone.request_count.load(Ordering::SeqCst), 0);
    assert!(!phone.pairing.lock().await.as_ref().unwrap().active);

    let (request, _) = client.request(
        state.next_request_id(pairing_id).await?,
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    assert!(
        !is_handshake(&request),
        "Finished is carried by the first DATA"
    );
    let reply = phone.handle_tls(&request).await?.unwrap();
    assert_eq!(
        client.response(&reply)?,
        InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&phone.sync_keys, 1, 0)?)
    );
    assert_eq!(phone.request_count.load(Ordering::SeqCst), 1);
    assert!(phone.pairing.lock().await.as_ref().unwrap().active);
    Ok(())
}

#[tokio::test]
async fn tls_cancellation_both_arrival_orders_across_transports() -> Result<()> {
    let state = AgentState::in_memory()?;
    let hold_gate = Arc::new(Notify::new());
    let phone = SimulatedPhone::new("pixel", Some(hold_gate.clone()));
    let mut session = start_pairing(&state, "atlas").await?;
    let pairing_id = phone.pair_with(&mut session, &state, false).await?;
    let paired = state.paired_phone().await.unwrap();
    let phones = Arc::new(Mutex::new(vec![phone.clone()]));
    let ble = SimTransport::new("ble", Duration::ZERO, phones.clone());
    let relay = SimTransport::new("relay", Duration::ZERO, phones);

    let mut client = cold_client(&state, &phone).await?;
    let request_id = state.next_request_id(pairing_id).await?;
    let (sign, handle) = client.request(
        request_id,
        unix_now() + 60,
        InnerPayload::SignRequest(userauth_request(&phone.ssh_kp.public_key()?, b"cancel")),
    )?;

    let sign_task = tokio::spawn({
        let ble = ble.clone();
        let sign = sign.clone();
        let paired = paired.clone();
        async move {
            ble.send_and_wait(&paired, &sign, handle, Exchange::Sign)
                .await
        }
    });
    tokio::time::timeout(
        Duration::from_secs(3),
        phone.prompt_opened_notify.notified(),
    )
    .await?;
    assert_eq!(phone.prompt_count.load(Ordering::SeqCst), 1);

    let cancel = client.cancel("client disconnected".into())?;
    relay.send_cancel(&paired, &cancel).await?;
    assert_eq!(phone.cancel_count.load(Ordering::SeqCst), 1);
    assert_eq!(phone.dismiss_count.load(Ordering::SeqCst), 1);

    hold_gate.notify_one();
    let err = sign_task.await?.unwrap_err();
    assert!(
        err.to_string().contains("duplicate or cancelled"),
        "{err:#}"
    );
    assert!(
        relay
            .send_and_wait(&paired, &sign, handle, Exchange::Sign)
            .await
            .is_err(),
        "a replay of the cancelled ciphertext must not be approved"
    );
    assert_eq!(phone.prompt_count.load(Ordering::SeqCst), 1);

    // The relay can deliver cancellation ahead of a sign already issued on BLE.
    // A cold channel can't authenticate the cancellation until DATA supplies Finished.
    let mut client = cold_client(&state, &phone).await?;
    let (delayed_sign, handle) = client.request(
        state.next_request_id(pairing_id).await?,
        unix_now() + 60,
        InnerPayload::SignRequest(userauth_request(&phone.ssh_kp.public_key()?, b"reordered")),
    )?;
    let cancel = client.cancel("client disconnected".into())?;
    relay.send_cancel(&paired, &cancel).await?;
    assert_eq!(phone.cancel_count.load(Ordering::SeqCst), 1);
    let err = ble
        .send_and_wait(&paired, &delayed_sign, handle, Exchange::Sign)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("duplicate or cancelled"),
        "{err:#}"
    );
    assert_eq!(phone.cancel_count.load(Ordering::SeqCst), 2);
    assert_eq!(phone.dismiss_count.load(Ordering::SeqCst), 1);
    assert_eq!(phone.prompt_count.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn tls_pairing_rejects_wrong_qr_pin_token_and_tampered_hello() -> Result<()> {
    let state = AgentState::in_memory()?;
    let mut session = start_pairing(&state, "atlas").await?;
    let now = unix_now();

    let mut wrong_pin = session.qr.clone();
    wrong_pin.agent_pk_hash[0] ^= 1;
    assert!(PhonePairing::start(&session.hello, &wrong_pin, now).is_err());

    // Another valid ClientHello under the same QR secret must not inherit this signature.
    let (_, replacement) =
        DesktopPairing::start(&session.qr, &state.agent_identity().await?, true)?;
    let mut altered_hello = session.hello.clone();
    assert_ne!(altered_hello.client_hello, replacement.client_hello);
    altered_hello.client_hello = replacement.client_hello;
    assert!(PhonePairing::start(&altered_hello, &session.qr, now).is_err());

    let mut wrong_token = session.qr.clone();
    wrong_token.seed[0] ^= 1;
    if let Ok((_, server)) = PhonePairing::start(&session.hello, &wrong_token, now) {
        assert!(session.continue_handshake(&server, now).is_err());
    }
    assert!(state.paired_phone().await.is_none());
    Ok(())
}

#[tokio::test]
async fn gate2_dropped_pair_complete_recovery_and_idempotent_retry() {
    let state = AgentState::in_memory().unwrap();
    let phone_a = SimulatedPhone::new("phone-a", None);
    let phone_intruder = SimulatedPhone::new("intruder", None);
    let mut session = start_pairing(&state, "atlas").await.unwrap();
    let now = unix_now();

    let qr = PairingQrUri::from_uri(&session.qr.to_uri().unwrap()).unwrap();
    let (mut pairing, server) = PhonePairing::start(&session.hello, &qr, now).unwrap();
    let (mut competing, competing_server) = PhonePairing::start(&session.hello, &qr, now).unwrap();
    let finished = session.continue_handshake(&server, now).unwrap();

    // The client may only retransmit the original Finished, not switch to another TLS peer.
    assert_eq!(session.continue_handshake(&server, now).unwrap(), finished);
    assert!(session.continue_handshake(&competing_server, now).is_err());
    assert!(
        competing
            .verify_finished(&finished, &phone_intruder.id_kp.public_key().unwrap(), now)
            .is_err(),
        "the other server flight cannot use this TLS client's Finished"
    );

    let accepted = phone_a
        .acknowledge_pairing(&mut pairing, &finished, None, now)
        .await
        .unwrap();
    let retry = pairing
        .acknowledge(
            &finished,
            &phone_a.id_kp,
            phone_a.name.clone(),
            vec![],
            None,
            phone_a.sync_keys.clone(),
            now,
        )
        .unwrap();
    assert_eq!(retry.ack, accepted.ack);
    assert_eq!(retry.pairing_id, accepted.pairing_id);
    assert_eq!(retry.transcript, accepted.transcript);
    assert_eq!(retry.psk, accepted.psk);

    // An exact ACK retry returns the original PairComplete. An altered ACK cannot confirm it.
    session.verify_ack(&accepted.ack, now).unwrap();
    let complete = session
        .commit_verified_ack(&state, now)
        .await
        .unwrap()
        .complete_envelope;
    let mut altered = accepted.ack.clone();
    *altered.bytes.last_mut().unwrap() ^= 1;
    assert!(session.verify_ack(&altered, now).is_err());
    session.verify_ack(&accepted.ack, now).unwrap();
    assert_eq!(
        session
            .commit_verified_ack(&state, now)
            .await
            .unwrap()
            .complete_envelope,
        complete
    );
    assert_eq!(state.paired_phone().await.unwrap().psk, accepted.psk);
    assert_eq!(session.qr.seed, [0; 32]);

    // Lose PairComplete and the phone's live pairing TLS state, but keep the pending PSK.
    assert!(!phone_a.pairing.lock().await.as_ref().unwrap().active);
    drop(pairing);
    // The first authenticated operational request still promotes the pending pairing.
    let phones = Arc::new(Mutex::new(vec![Arc::clone(&phone_a)]));
    let t = SimTransport::new("ble", Duration::from_millis(1), phones);
    let coord = SignCoordinator::new(Arc::clone(&state), vec![t], Duration::from_secs(5));

    let sig = coord
        .request_signature(sign_request(
            phone_a.key_summary.ssh_public_key_blob.clone(),
            sample_sshsig(0x42),
        ))
        .await
        .expect("first sign must succeed after dropped PairComplete");
    assert!(!sig.is_empty());
    assert!(phone_a.pairing.lock().await.as_ref().unwrap().active);
}

#[tokio::test]
async fn gate2_replace_pairing_mid_flight_rejects_old_reply_and_switches_cleanly() {
    let state = AgentState::in_memory().unwrap();
    let hold_gate = Arc::new(Notify::new());
    let phone_old = SimulatedPhone::new("old-phone", Some(Arc::clone(&hold_gate)));
    let phone_new = SimulatedPhone::new("backup-phone", None);

    // Pair Old Phone first.
    let mut s1 = start_pairing(&state, "atlas").await.unwrap();
    phone_old.pair_with(&mut s1, &state, false).await.unwrap();

    let phones = Arc::new(Mutex::new(vec![
        Arc::clone(&phone_old),
        Arc::clone(&phone_new),
    ]));
    let t = SimTransport::new("ble", Duration::from_millis(1), Arc::clone(&phones));
    let coord = Arc::new(SignCoordinator::new(
        Arc::clone(&state),
        vec![t],
        Duration::from_secs(10),
    ));

    let sshsig = sample_sshsig(0x77);

    // Start an in-flight sign request to Old Phone (paused on hold_gate).
    let coord_c = Arc::clone(&coord);
    let old_key_blob = phone_old.key_summary.ssh_public_key_blob.clone();
    let sshsig_c = sshsig.clone();
    let inflight = tokio::spawn(async move {
        coord_c
            .request_signature(sign_request(old_key_blob, sshsig_c))
            .await
    });

    tokio::time::timeout(
        Duration::from_secs(3),
        phone_old.prompt_opened_notify.notified(),
    )
    .await
    .expect("old phone should open a prompt");

    // Replace pairing while old request is pending.
    let mut s2 = start_pairing(&state, "atlas").await.unwrap();
    phone_new.pair_with(&mut s2, &state, false).await.unwrap();

    // Releasing the old phone's late reply must not complete the pending request.
    hold_gate.notify_one();
    let old_res = inflight.await.unwrap();
    assert!(
        old_res.is_err(),
        "late reply from replaced phone must not complete pending request"
    );

    let new_sig = coord
        .request_signature(sign_request(
            phone_new.key_summary.ssh_public_key_blob.clone(),
            sshsig.clone(),
        ))
        .await
        .expect("fresh login with replacement phone must succeed");

    let new_pk = SshPublicKey::from_ssh_blob(&phone_new.key_summary.ssh_public_key_blob).unwrap();
    new_pk.verify_ssh_signature(&sshsig, &new_sig).unwrap();
}

#[tokio::test]
async fn import_receives_an_authenticated_tls_reply() -> Result<()> {
    let state = AgentState::in_memory()?;
    let phone = SimulatedPhone::new("import", None);
    let mut pairing = start_pairing(&state, "desktop").await?;
    let pairing_id = phone.pair_with(&mut pairing, &state, false).await?;
    let transport = SimTransport::new(
        "ble",
        Duration::ZERO,
        Arc::new(Mutex::new(vec![phone.clone()])),
    );
    let coord = SignCoordinator::new(state, vec![transport.clone()], Duration::from_secs(5));

    let result = coord
        .import_exchange(
            pairing_id,
            KeyImportRequest::InstallWrapped {
                grant: [0; 16],
                wrapper: vec![1, 2, 3],
            },
            std::future::pending(),
        )
        .await?;
    assert_eq!(result, KeyImportReply::Rejected, "no live import grant");
    assert_eq!(transport.exchanges.load(Ordering::SeqCst), 2);
    assert_eq!(phone.request_count.load(Ordering::SeqCst), 1);
    assert_eq!(transport.cancel_sends.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn certificate_client_disconnect_cancels_the_authenticated_request() -> Result<()> {
    use passhkey::control_ipc::{ControlRequest, ControlServerState, call_control, serve_control};
    use passhkey_protocol::types::KeyImportRequest;
    use ssh_key::{PrivateKey, certificate::Builder, private::Ed25519Keypair};

    let dir = temp_dir("cert_cancel");
    let socket = dir.join("control.sock");
    let state = AgentState::in_memory()?;
    let phone = SimulatedPhone::new("phone", None);
    let mut pairing = start_pairing(&state, "desktop").await?;
    phone.pair_with(&mut pairing, &state, false).await?;
    let pairing_id = state.paired_phone().await.unwrap().pairing_id;
    let transport = SimTransport::new(
        "relay",
        Duration::ZERO,
        Arc::new(Mutex::new(vec![phone.clone()])),
    );
    let coord = Arc::new(SignCoordinator::new(
        state.clone(),
        vec![transport],
        Duration::from_secs(30),
    ));
    let ctrl = Arc::new(ControlServerState::new(state, "desktop".into()).with_coordinator(coord));
    let path = socket.clone();
    let server = tokio::spawn(async move { serve_control(&path, ctrl).await });
    let ca = PrivateKey::new(Ed25519Keypair::from_seed(&[1; 32]).into(), "")?;
    let mut builder = Builder::new(vec![1; 32], ca.public_key().key_data().clone(), 0, u64::MAX)?;
    builder.valid_principal("alice")?;
    let certificate =
        passhkey_crypto::openssh::UserCertificate::parse(&builder.sign(&ca)?.to_openssh()?)?;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !socket.exists() {
            tokio::task::yield_now().await;
        }
        let client = tokio::spawn(async move {
            call_control(
                &socket,
                &ControlRequest::ImportKey {
                    pairing_id,
                    operation: KeyImportRequest::ReplaceCertificate { certificate },
                },
            )
            .await
        });
        phone.prompt_opened_notify.notified().await;
        client.abort();
        while phone.dismiss_count.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(phone.cancel_count.load(Ordering::SeqCst), 1);
    })
    .await?;
    server.abort();
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn gate2_control_ipc_replace_and_zero_cancel_latency_on_offline_transport() {
    use passhkey::control_ipc::{
        ControlRequest, ControlResponse, ControlServerState, call_control, serve_control,
    };

    async fn continue_pairing(
        socket: &std::path::Path,
        channel_id_hex: &str,
        server: PairFlight,
    ) -> PairFlight {
        let ControlResponse::PairingContinued { finished } = call_control(
            socket,
            &ControlRequest::ContinuePairing {
                channel_id_hex: channel_id_hex.into(),
                server,
            },
        )
        .await
        .unwrap() else {
            panic!("expected PairingContinued");
        };
        finished
    }

    let dir = temp_dir("ctrl_ipc");
    let ctrl_sock = dir.join("control.sock");
    let state = AgentState::load_or_create_exclusive(dir.join("state.json")).unwrap();
    let ctrl = Arc::new(
        ControlServerState::new(Arc::clone(&state), "atlas".into()).with_wake_broker_id([1; 32]),
    );

    let ctrl_sock_c = ctrl_sock.clone();
    let ctrl_task = tokio::spawn(async move {
        let _ = serve_control(&ctrl_sock_c, ctrl).await;
    });
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Start two competing invitations while unpaired; only the first may commit without `--replace`.
    let hold_gate = Arc::new(Notify::new());
    let phone_a = SimulatedPhone::new("phone-a", Some(Arc::clone(&hold_gate)));
    let phone_b = SimulatedPhone::new("phone-b", None);

    let ControlResponse::PairStarted {
        channel_id_hex,
        qr_uri,
        hello,
        ..
    } = call_control(
        &ctrl_sock,
        &ControlRequest::StartPair {
            replace: false,
            remote: Some(RelayOffer::new([1; 32], [2; 32]).unwrap()),
            skip_attestation: true,
        },
    )
    .await
    .unwrap()
    else {
        panic!("expected PairStarted");
    };
    let ControlResponse::PairStarted {
        channel_id_hex: competing_ch,
        qr_uri: competing_qr_uri,
        hello: competing_hello,
        ..
    } = call_control(
        &ctrl_sock,
        &ControlRequest::StartPair {
            replace: false,
            remote: None,
            skip_attestation: true,
        },
    )
    .await
    .unwrap()
    else {
        panic!("expected competing PairStarted");
    };
    let qr = PairingQrUri::from_uri(&qr_uri).unwrap();
    let invite = qr.remote.as_ref().unwrap();
    assert_eq!(invite.broker, [1; 32]);
    assert_eq!(invite.target.channel, [2; 32]);
    let now = unix_now();
    let wake = Credentials::issue(&phone_a.id_kp, &hello.agent_id_pk, invite, 0, now).unwrap();
    let (mut pairing_a, server_a) = PhonePairing::start(&hello, &qr, now).unwrap();
    let finished_a = continue_pairing(&ctrl_sock, &channel_id_hex, server_a).await;
    let accepted_a = phone_a
        .acknowledge_pairing(&mut pairing_a, &finished_a, Some(wake.clone()), now)
        .await
        .unwrap();
    let pid_a = accepted_a.pairing_id;
    let psk_a = accepted_a.psk.clone();

    // Also produce a valid ACK on the competing invitation before either one commits.
    let competing_qr = PairingQrUri::from_uri(&competing_qr_uri).unwrap();
    let (mut competing, competing_server) =
        PhonePairing::start(&competing_hello, &competing_qr, now).unwrap();
    let competing_finished = continue_pairing(&ctrl_sock, &competing_ch, competing_server).await;
    let accepted_competing = phone_b
        .acknowledge_pairing(&mut competing, &competing_finished, None, now)
        .await
        .unwrap();

    let verified = call_control(
        &ctrl_sock,
        &ControlRequest::VerifyPairAck {
            channel_id_hex: channel_id_hex.clone(),
            ack: accepted_a.ack,
        },
    )
    .await
    .unwrap();
    let ControlResponse::PairAckVerified {
        phone_name,
        phone_fingerprint,
        key_count,
        ..
    } = verified
    else {
        panic!("expected PairAckVerified before commit");
    };
    assert_eq!(phone_name, phone_a.name);
    assert_eq!(key_count, phone_a.sync_keys.len());
    assert_eq!(
        phone_fingerprint,
        passhkey::pairing_flow::phone_identity_short_fp(&phone_a.id_kp.public_key().unwrap())
    );
    assert!(state.paired_phone().await.is_none());
    assert!(!phone_a.pairing.lock().await.as_ref().unwrap().active);
    let committed = call_control(&ctrl_sock, &ControlRequest::CommitPair { channel_id_hex })
        .await
        .unwrap();
    let ControlResponse::PairCommitted {
        pair_complete_bytes,
        ..
    } = committed
    else {
        panic!("expected PairCommitted");
    };
    let complete = PasshkeyEnvelope::from_bytes(&pair_complete_bytes).unwrap();
    let persisted = AgentState::load_readonly(dir.join("state.json"))
        .unwrap()
        .paired_phone()
        .await
        .unwrap();
    let persisted_wake = persisted.wake.expect("expected TLS-exported wake grant");
    let phone_wake = accepted_a.wake.expect("expected phone wake grant");
    assert_eq!(persisted_wake.credentials, wake);
    assert_eq!(persisted_wake.bearer.phone_bearer(), phone_wake.bearer);
    assert_eq!(persisted.pairing_id, pid_a);
    assert_eq!(persisted.psk, psk_a);
    phone_a
        .accept_pair_complete(&mut pairing_a, &complete)
        .await
        .unwrap();
    phone_a
        .accept_pair_complete(&mut pairing_a, &complete)
        .await
        .unwrap();

    // Even a valid ACK cannot commit a competing invitation after Phone A commits.
    let competing_resp = call_control(
        &ctrl_sock,
        &ControlRequest::VerifyPairAck {
            channel_id_hex: competing_ch,
            ack: accepted_competing.ack,
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(competing_resp, ControlResponse::Error { .. }),
        "competing invitation must not bypass --replace"
    );
    assert_eq!(state.paired_phone().await.unwrap().pairing_id, pid_a);

    // Start an in-flight sign request with a hanging transport to verify non-blocking cancel.
    #[derive(Default)]
    struct HangingCancelTransport {
        cancel_started: Notify,
    }
    impl PhoneTransport for HangingCancelTransport {
        fn name(&self) -> &'static str {
            "offline-ble"
        }
        fn send_and_wait<'a>(
            &'a self,
            _: &'a PairedPhone,
            _: &'a PasshkeyEnvelope,
            _: [u8; 16],
            _exchange: Exchange,
        ) -> BoxFuture<'a, Result<PasshkeyEnvelope>> {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Err(anyhow!("offline"))
            })
        }
        fn send_cancel<'a>(
            &'a self,
            _: &'a PairedPhone,
            _: &'a PasshkeyEnvelope,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async {
                self.cancel_started.notify_one();
                std::future::pending().await
            })
        }
    }

    let phones = Arc::new(Mutex::new(vec![Arc::clone(&phone_a), Arc::clone(&phone_b)]));
    let fast_t = SimTransport::new("fast", Duration::from_millis(5), phones);
    let hanging = Arc::new(HangingCancelTransport::default());
    let coord = Arc::new(SignCoordinator::new(
        Arc::clone(&state),
        vec![fast_t, hanging.clone()],
        Duration::from_secs(10),
    ));

    let sshsig = sample_sshsig(0x55);

    let coord_c = Arc::clone(&coord);
    let key_a = phone_a.key_summary.ssh_public_key_blob.clone();
    let sshsig_c = sshsig.clone();
    let inflight = tokio::spawn(async move {
        coord_c
            .request_signature(sign_request(key_a, sshsig_c))
            .await
    });
    tokio::time::timeout(
        Duration::from_secs(3),
        phone_a.prompt_opened_notify.notified(),
    )
    .await
    .expect("Phone A should open a prompt");

    let initial_agent_pk = state.agent_identity().await.unwrap().public_key().unwrap();
    // Replace pairing via `control.sock` IPC while request is in flight.
    let ControlResponse::PairStarted {
        channel_id_hex: ch2,
        qr_uri: qr2_uri,
        hello: hello2,
        ..
    } = call_control(
        &ctrl_sock,
        &ControlRequest::StartPair {
            replace: true,
            remote: None,
            skip_attestation: true,
        },
    )
    .await
    .unwrap()
    else {
        panic!("expected PairStarted for replace");
    };
    assert_ne!(hello2.agent_id_pk, initial_agent_pk);
    assert_eq!(
        state.agent_identity().await.unwrap().public_key().unwrap(),
        initial_agent_pk,
        "identity must not rotate before CommitPair"
    );
    let qr2 = PairingQrUri::from_uri(&qr2_uri).unwrap();
    let now = unix_now();
    let (mut pairing_b, server_b) = PhonePairing::start(&hello2, &qr2, now).unwrap();
    let finished_b = continue_pairing(&ctrl_sock, &ch2, server_b).await;
    let accepted_b = phone_b
        .acknowledge_pairing(&mut pairing_b, &finished_b, None, now)
        .await
        .unwrap();
    let pid_b = accepted_b.pairing_id;
    let psk_b = accepted_b.psk;

    assert!(matches!(
        call_control(
            &ctrl_sock,
            &ControlRequest::VerifyPairAck {
                channel_id_hex: ch2.clone(),
                ack: accepted_b.ack,
            },
        )
        .await
        .unwrap(),
        ControlResponse::PairAckVerified { .. }
    ));
    let resp2 = call_control(
        &ctrl_sock,
        &ControlRequest::CommitPair {
            channel_id_hex: ch2,
        },
    )
    .await
    .unwrap();
    let ControlResponse::PairCommitted {
        pair_complete_bytes,
        replaced,
        ..
    } = resp2
    else {
        panic!("expected replacement PairCommitted");
    };
    assert_eq!(replaced, ReplacedPairing::DifferentPhone);
    assert_eq!(
        state.agent_identity().await.unwrap().public_key().unwrap(),
        hello2.agent_id_pk
    );
    let complete = PasshkeyEnvelope::from_bytes(&pair_complete_bytes).unwrap();
    phone_b
        .accept_pair_complete(&mut pairing_b, &complete)
        .await
        .unwrap();

    let active = state.paired_phone().await.unwrap();
    assert_eq!(active.pairing_id, pid_b);
    assert_eq!(active.psk, psk_b);
    assert!(active.wake.is_none());

    // Replacement interrupts the application request without waiting for the offline cancel.
    assert!(
        tokio::time::timeout(Duration::from_secs(2), inflight)
            .await
            .expect("replacement must not wait for cancellation")
            .unwrap()
            .is_err()
    );
    tokio::time::timeout(Duration::from_secs(2), hanging.cancel_started.notified())
        .await
        .expect("the already-dispatched request should be cancelled");
    tokio::time::timeout(Duration::from_secs(2), async {
        while phone_a.dismiss_count.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the reachable path should dismiss Phone A's prompt");
    hold_gate.notify_one();

    // Fresh signing with Phone B still works while the other cancellation hangs.
    let t0 = std::time::Instant::now();
    let sig_b = coord
        .request_signature(sign_request(
            phone_b.key_summary.ssh_public_key_blob.clone(),
            sshsig.clone(),
        ))
        .await
        .expect("fresh sign with phone B succeeds");
    assert!(
        t0.elapsed() < Duration::from_secs(4),
        "cancellation must not block SSH result; elapsed={:?}",
        t0.elapsed()
    );
    assert!(!sig_b.is_empty());

    ctrl_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn gate2_offline_phone_fails_fast_at_reachability_timeout() {
    #[derive(Default)]
    struct OfflineHangingTransport {
        handshakes: AtomicUsize,
        cancels: AtomicUsize,
    }

    impl PhoneTransport for OfflineHangingTransport {
        fn name(&self) -> &'static str {
            "offline"
        }
        fn send_and_wait<'a>(
            &'a self,
            _phone: &'a PairedPhone,
            request: &'a PasshkeyEnvelope,
            _reply_handle: Id,
            _exchange: Exchange,
        ) -> BoxFuture<'a, Result<PasshkeyEnvelope>> {
            assert!(is_handshake(request));
            self.handshakes.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending())
        }
        fn send_cancel<'a>(
            &'a self,
            _phone: &'a PairedPhone,
            _cancel: &'a PasshkeyEnvelope,
        ) -> BoxFuture<'a, Result<()>> {
            self.cancels.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }
    }

    let state = AgentState::in_memory().unwrap();
    let phone = SimulatedPhone::new("offline-phone", None);
    let mut session = start_pairing(&state, "atlas").await.unwrap();
    phone.pair_with(&mut session, &state, false).await.unwrap();

    // A compiled-in relay must not enter a BLE-only race and mask its timeout.
    #[cfg(feature = "relay")]
    let relay =
        Arc::new(passhkey::relay::Transport::new(state.clone(), "https://127.0.0.1:1").unwrap());
    #[cfg(feature = "relay")]
    assert!(!relay.supports_pairing(&state.paired_phone().await.unwrap()));

    // Short reachability timeout (250ms) vs long sign timeout (60s):
    let offline = Arc::new(OfflineHangingTransport::default());
    let coord = SignCoordinator::with_reachability_timeout(
        state,
        vec![offline.clone()],
        Duration::from_millis(250),
        Duration::from_secs(60),
    );

    #[cfg(feature = "relay")]
    let coord = coord.with_remote_transport(relay);

    // Explicit `sync_keys()` and cache-miss `request_signature()` fail fast at reachability timeout.
    let t0 = std::time::Instant::now();
    let error = coord.sync_keys().await.unwrap_err().to_string();
    assert!(
        error.contains("timed out") && error.contains("waiting for offline"),
        "{error}"
    );
    assert!(!error.contains("BLE-only pairing"), "{error}");
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "sync_keys should fail fast at reachability timeout; elapsed={:?}",
        t0.elapsed()
    );

    let sshsig = sample_sshsig(0x11);

    // Cache-miss key triggers sync_keys() and fails fast at reachability timeout.
    let other_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
    let t1 = std::time::Instant::now();
    let res = coord
        .request_signature(sign_request(
            other_kp.public_key().unwrap().to_ssh_blob(),
            sshsig,
        ))
        .await;
    assert!(res.is_err());
    assert!(
        res.unwrap_err().to_string().contains("unreachable"),
        "expected unreachable error on cache miss"
    );
    assert!(
        t1.elapsed() < Duration::from_secs(2),
        "cache-miss request should fail fast at reachability timeout; elapsed={:?}",
        t1.elapsed()
    );

    assert_eq!(offline.handshakes.load(Ordering::SeqCst), 2);

    let request = userauth_request(&phone.ssh_kp.public_key().unwrap(), b"offline-sign");
    let error = tokio::time::timeout(Duration::from_secs(2), coord.request_signature(request))
        .await
        .expect("cached-key HELLO must not wait for the signing timeout")
        .unwrap_err();
    assert!(error.to_string().contains("timed out"), "{error:#}");
    assert_eq!(offline.handshakes.load(Ordering::SeqCst), 3);

    // A cached-key sign disconnected during the handshake has no application request to cancel.
    let (disconnect, disconnected) = tokio::sync::oneshot::channel();
    let sign = tokio::spawn({
        let pk = phone.ssh_kp.public_key().unwrap();
        async move {
            coord
                .request_signature_cancellable(
                    userauth_request(&pk, b"offline"),
                    Some(disconnected),
                )
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        while offline.handshakes.load(Ordering::SeqCst) < 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("sign should start a cold TLS handshake");
    disconnect.send(()).unwrap();
    let err = sign.await.unwrap().unwrap_err();
    assert!(err.to_string().contains("client disconnected"), "{err:#}");
    tokio::task::yield_now().await;
    assert_eq!(offline.cancels.load(Ordering::SeqCst), 0);

    // A cached key skips KeySync on the application path.
    let state2 = AgentState::in_memory().unwrap();
    let online_phone = SimulatedPhone::new("online-phone", None);
    let mut s2 = start_pairing(&state2, "atlas").await.unwrap();
    online_phone
        .pair_with(&mut s2, &state2, false)
        .await
        .unwrap();
    let phones = Arc::new(Mutex::new(vec![Arc::clone(&online_phone)]));
    let t = SimTransport::new("ble", Duration::from_millis(1), phones);
    let coord2 = SignCoordinator::new(Arc::clone(&state2), vec![t], Duration::from_secs(5));

    let sig = coord2
        .request_signature(sign_request(
            online_phone.key_summary.ssh_public_key_blob.clone(),
            sample_sshsig(0x22),
        ))
        .await
        .unwrap();
    assert!(!sig.is_empty());
    assert_eq!(
        online_phone.request_count.load(Ordering::SeqCst),
        1,
        "cached-key sign must not perform a pre-flight KeySync round-trip"
    );
}

#[tokio::test]
async fn gate2_session_bind_and_forwarding_bind_over_ssh_agent() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let state = AgentState::in_memory().unwrap();
    let phone = SimulatedPhone::new("pixel-bind", None);
    let mut session = start_pairing(&state, "atlas").await.unwrap();
    phone.pair_with(&mut session, &state, false).await.unwrap();

    let phones = Arc::new(Mutex::new(vec![Arc::clone(&phone)]));
    let ble = SimTransport::new("ble", Duration::from_millis(2), Arc::clone(&phones));
    let coord = Arc::new(SignCoordinator::new(
        Arc::clone(&state),
        vec![ble],
        Duration::from_secs(5),
    ));

    let dir = temp_dir("bind");
    let sock = dir.join("agent.sock");
    let sock_srv = sock.clone();
    let server = tokio::spawn(async move {
        let _ = serve_unix_socket(&sock_srv, "atlas".into(), coord).await;
    });
    for _ in 0..40 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    async fn send_agent_msg(stream: &mut tokio::net::UnixStream, payload: &[u8]) -> Vec<u8> {
        let len = (payload.len() as u32).to_be_bytes();
        stream.write_all(&len).await.unwrap();
        stream.write_all(payload).await.unwrap();
        stream.flush().await.unwrap();
        let mut rlen = [0u8; 4];
        stream.read_exact(&mut rlen).await.unwrap();
        let n = u32::from_be_bytes(rlen) as usize;
        let mut out = vec![0u8; n];
        stream.read_exact(&mut out).await.unwrap();
        out
    }

    fn build_session_bind_ext(
        host_kp: &SoftwareKeyPair,
        session_id: &[u8],
        is_forwarding: bool,
    ) -> Vec<u8> {
        let host_pk = host_kp.public_key().unwrap();
        let sig = host_kp.sign_ssh(session_id).unwrap();
        let mut w = passhkey_crypto::ssh_wire::SshWriter::new();
        w.write_u8(27); // SSH_AGENTC_EXTENSION
        w.write_str("session-bind@openssh.com");
        w.write_bytes(&host_pk.to_ssh_blob());
        w.write_bytes(session_id);
        w.write_bytes(&sig);
        w.write_u8(u8::from(is_forwarding));
        w.into_bytes()
    }

    fn build_sign_req(
        user_pk: &SshPublicKey,
        host_pk: &SshPublicKey,
        session_id: &[u8],
    ) -> Vec<u8> {
        let mut tbs = passhkey_crypto::ssh_wire::SshWriter::new();
        tbs.write_bytes(session_id);
        tbs.write_u8(50);
        tbs.write_str("jmgao");
        tbs.write_str("ssh-connection");
        tbs.write_str("publickey-hostbound-v00@openssh.com");
        tbs.write_bool(true);
        tbs.write_str(user_pk.algorithm_name());
        tbs.write_bytes(&user_pk.to_ssh_blob());
        tbs.write_bytes(&host_pk.to_ssh_blob());
        let tbs_bytes = tbs.into_bytes();

        let mut msg = passhkey_crypto::ssh_wire::SshWriter::new();
        msg.write_u8(13); // SSH_AGENTC_SIGN_REQUEST
        msg.write_bytes(&user_pk.to_ssh_blob());
        msg.write_bytes(&tbs_bytes);
        msg.write_u32(0);
        msg.into_bytes()
    }

    let user_pk = phone.ssh_kp.public_key().unwrap();
    let target_host_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
    let target_host_pk = target_host_kp.public_key().unwrap();
    let jump_host_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
    let jump_host_pk = jump_host_kp.public_key().unwrap();

    // 1. Direct login: session-bind (is_forwarding = false) + hostbound SIGN_REQUEST
    {
        let mut stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let sid = b"direct-session-id-1234";
        let ext_resp = send_agent_msg(
            &mut stream,
            &build_session_bind_ext(&target_host_kp, sid, false),
        )
        .await;
        assert_eq!(
            ext_resp[0], 6,
            "SSH_AGENT_SUCCESS expected for session-bind"
        );

        let sign_resp =
            send_agent_msg(&mut stream, &build_sign_req(&user_pk, &target_host_pk, sid)).await;
        assert_eq!(sign_resp[0], 14, "SSH_AGENT_SIGN_RESPONSE expected");

        let last = phone.last_sign_request.lock().await.clone().unwrap();
        let sb = last
            .session_bind
            .expect("session_bind must be forwarded to phone");
        assert_eq!(sb.host_key_blob, target_host_pk.to_ssh_blob());
        assert_eq!(sb.session_id, sid);
        assert!(!sb.is_forwarding_reported);
        assert!(last.forwarding_binds.is_empty());
    }

    // 2. Forwarded agent login: jump-host session-bind (is_forwarding = true) followed by
    //    target-host hostbound SIGN_REQUEST (from remote jump host without a matching local bind)
    {
        let mut stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let jump_sid = b"jump-session-id-5678";
        let target_sid = b"target-session-id-9999";

        let ext_resp = send_agent_msg(
            &mut stream,
            &build_session_bind_ext(&jump_host_kp, jump_sid, true),
        )
        .await;
        assert_eq!(
            ext_resp[0], 6,
            "SSH_AGENT_SUCCESS expected for forwarding session-bind"
        );

        let sign_resp = send_agent_msg(
            &mut stream,
            &build_sign_req(&user_pk, &target_host_pk, target_sid),
        )
        .await;
        assert_eq!(sign_resp[0], 14, "SSH_AGENT_SIGN_RESPONSE expected");

        let last = phone.last_sign_request.lock().await.clone().unwrap();
        assert!(last.session_bind.is_none());
        assert_eq!(last.forwarding_binds.len(), 1);
        assert_eq!(
            last.forwarding_binds[0].host_key_blob,
            jump_host_pk.to_ssh_blob()
        );
        assert_eq!(last.forwarding_binds[0].session_id, jump_sid);
        assert!(last.forwarding_binds[0].is_forwarding_reported);
    }

    // Modern forwarded agent login: jump-host forwarding bind + target-host bind both arrive.
    {
        let mut stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let jump_sid = b"jump-session-id-modern";
        let target_sid = b"target-session-id-modern";

        let r1 = send_agent_msg(
            &mut stream,
            &build_session_bind_ext(&jump_host_kp, jump_sid, true),
        )
        .await;
        assert_eq!(r1[0], 6);
        let r2 = send_agent_msg(
            &mut stream,
            &build_session_bind_ext(&target_host_kp, target_sid, false),
        )
        .await;
        assert_eq!(r2[0], 6);

        let sign_resp = send_agent_msg(
            &mut stream,
            &build_sign_req(&user_pk, &target_host_pk, target_sid),
        )
        .await;
        assert_eq!(sign_resp[0], 14);

        let last = phone.last_sign_request.lock().await.clone().unwrap();
        let sb = last.session_bind.expect("target session_bind expected");
        assert_eq!(sb.host_key_blob, target_host_pk.to_ssh_blob());
        assert_eq!(last.forwarding_binds.len(), 1);
        assert_eq!(
            last.forwarding_binds[0].host_key_blob,
            jump_host_pk.to_ssh_blob()
        );
    }

    // A fifth distinct forwarding hop would truncate the chain; reject with
    // SSH_AGENT_EXTENSION_FAILURE (28) and taint all subsequent requests.
    {
        let mut stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
        for i in [1, 2, 3, 4, 5] {
            let sid = format!("jump-session-id-{i:04}");
            let response = send_agent_msg(
                &mut stream,
                &build_session_bind_ext(&jump_host_kp, sid.as_bytes(), true),
            )
            .await;
            assert_eq!(response[0], if i == 5 { 28 } else { 6 });
        }
        let before = phone.prompt_count.load(Ordering::SeqCst);
        assert_eq!(send_agent_msg(&mut stream, &[11]).await[0], 5);
        let response = send_agent_msg(
            &mut stream,
            &build_sign_req(&user_pk, &target_host_pk, b"target-session-id"),
        )
        .await;
        assert_eq!(response[0], 5);
        assert_eq!(phone.prompt_count.load(Ordering::SeqCst), before);
    }

    // Repeating a forwarding session_id fails with SSH_AGENT_EXTENSION_FAILURE (28) and taints.
    {
        let mut stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let bind = build_session_bind_ext(&jump_host_kp, b"dup-jump-session-id", true);
        assert_eq!(send_agent_msg(&mut stream, &bind).await[0], 6);
        assert_eq!(send_agent_msg(&mut stream, &bind).await[0], 28);
        assert_eq!(send_agent_msg(&mut stream, &[11]).await[0], 5);
    }

    // Only one non-forwarding (terminal) session-bind is allowed per connection; a second fails
    // with SSH_AGENT_EXTENSION_FAILURE (28) and taints the connection.
    {
        let mut stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let r1 = send_agent_msg(
            &mut stream,
            &build_session_bind_ext(&target_host_kp, b"cap-session-id-0000", false),
        )
        .await;
        assert_eq!(r1[0], 6, "first non-forwarding session-bind should succeed");
        let r2 = send_agent_msg(
            &mut stream,
            &build_session_bind_ext(&target_host_kp, b"cap-session-id-0001", false),
        )
        .await;
        assert_eq!(
            r2[0], 28,
            "second session-bind after terminal bind must return SSH_AGENT_EXTENSION_FAILURE"
        );
        // Subsequent identity/sign requests on the tainted connection must fail without waking phone.
        assert_eq!(send_agent_msg(&mut stream, &[11]).await[0], 5);
        let before_prompts = phone.prompt_count.load(Ordering::SeqCst);
        let sign_resp = send_agent_msg(
            &mut stream,
            &build_sign_req(&user_pk, &target_host_pk, b"cap-session-id-0000"),
        )
        .await;
        assert_eq!(sign_resp[0], 5, "sign on tainted connection must fail");
        assert_eq!(phone.prompt_count.load(Ordering::SeqCst), before_prompts);
    }

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn security_f04_client_disconnect_sends_cancel_request_to_phone() {
    use passhkey_crypto::ssh_wire::SshWriter;
    use tokio::io::AsyncWriteExt;

    let dir = temp_dir("f04_disconnect_cancel");
    let sock = dir.join("agent.sock");
    let state = AgentState::in_memory().unwrap();

    // Hold phone approval indefinitely so the client can disconnect mid-flight.
    let hold_gate = Arc::new(Notify::new());
    let phone = SimulatedPhone::new("pixel", Some(Arc::clone(&hold_gate)));
    let mut session = start_pairing(&state, "atlas").await.unwrap();
    phone.pair_with(&mut session, &state, false).await.unwrap();

    let phones = Arc::new(Mutex::new(vec![Arc::clone(&phone)]));
    let ble = SimTransport::new("ble", Duration::from_millis(5), Arc::clone(&phones));
    let coord = Arc::new(SignCoordinator::new(
        Arc::clone(&state),
        vec![ble],
        Duration::from_secs(30),
    ));

    let sock_c = sock.clone();
    let server = tokio::spawn(async move {
        let _ = serve_unix_socket(&sock_c, "atlas".into(), coord).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let user_pk = phone.ssh_kp.public_key().unwrap();
    let host_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
    let host_pk = host_kp.public_key().unwrap();

    let mut ua = SshWriter::new();
    ua.write_bytes(b"disconnect-session-id");
    ua.write_u8(50);
    ua.write_str("alice");
    ua.write_str("ssh-connection");
    ua.write_str("publickey-hostbound-v00@openssh.com");
    ua.write_bool(true);
    ua.write_str(user_pk.algorithm_name());
    ua.write_bytes(&user_pk.to_ssh_blob());
    ua.write_bytes(&host_pk.to_ssh_blob());

    let mut req = SshWriter::new();
    req.write_u8(13); // SSH_AGENTC_SIGN_REQUEST
    req.write_bytes(&user_pk.to_ssh_blob());
    req.write_bytes(&ua.into_bytes());
    req.write_u32(0);
    let body = req.into_bytes();

    // Connect, send sign request, wait until the phone prompt is live, then close the client socket.
    let prompt_waiter = phone.prompt_opened_notify.notified();
    let mut stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
    stream
        .write_all(&(body.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&body).await.unwrap();
    stream.flush().await.unwrap();

    tokio::time::timeout(Duration::from_secs(3), prompt_waiter)
        .await
        .expect("phone prompt should open");
    assert_eq!(phone.cancel_count.load(Ordering::SeqCst), 0);

    // Simulate user pressing Ctrl-C on `ssh` (closing the Unix socket).
    drop(stream);

    // The desktop agent must detect EOF and dismiss the prompt via an authenticated TLS cancel.
    tokio::time::timeout(Duration::from_secs(3), async {
        while phone.dismiss_count.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("client disconnect must dismiss the phone prompt");
    assert_eq!(phone.cancel_count.load(Ordering::SeqCst), 1);

    hold_gate.notify_one();
    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn security_f12_ensure_private_dir_rejects_dangling_symlink() {
    let dir = temp_dir("f12_dangling_symlink");
    let dangling_target = dir.join("nonexistent_target");
    let symlink_parent = dir.join("planted_link");
    std::os::unix::fs::symlink(&dangling_target, &symlink_parent).unwrap();

    let nested = symlink_parent.join("sub");
    let res = passhkey::ipc_security::ensure_private_dir(&nested);
    assert!(
        res.is_err(),
        "ensure_private_dir must reject traversing a dangling symlink"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn concurrent_signs_use_independent_tls_sessions_and_reuse_the_finished_session() -> Result<()>
{
    let state = AgentState::in_memory()?;
    let hold_gate = Arc::new(Notify::new());
    let phone = SimulatedPhone::new("parallel", Some(hold_gate.clone()));
    let pk = phone.ssh_kp.public_key()?;
    let mut pairing = start_pairing(&state, "atlas").await?;
    phone.pair_with(&mut pairing, &state, false).await?;

    let phones = Arc::new(Mutex::new(vec![phone.clone()]));
    let transport = SimTransport::new("ble", Duration::ZERO, phones);
    let coordinator = Arc::new(SignCoordinator::new(
        state,
        vec![transport.clone()],
        Duration::from_secs(5),
    ));

    let first = userauth_request(&pk, b"first");
    let first_task = tokio::spawn({
        let first = first.clone();
        let coordinator = coordinator.clone();
        async move { coordinator.request_signature(first).await }
    });
    tokio::time::timeout(
        Duration::from_secs(3),
        phone.prompt_opened_notify.notified(),
    )
    .await?;
    assert_eq!(transport.exchanges.load(Ordering::SeqCst), 2);

    // While the first channel is awaiting approval, the next login needs its own channel.
    let second = userauth_request(&pk, b"second");
    let signature = coordinator.request_signature(second.clone()).await?;
    pk.verify_ssh_signature(&second.ssh_data, &signature)?;
    assert_eq!(transport.exchanges.load(Ordering::SeqCst), 4);

    // A valid reply checks the second channel back in; key sync needs no new handshake.
    assert_eq!(coordinator.sync_keys().await?, phone.sync_keys);
    assert_eq!(transport.exchanges.load(Ordering::SeqCst), 5);
    assert_eq!(transport.hello_exchanges.load(Ordering::SeqCst), 2);

    // The delayed reply still authenticates on the first channel.
    hold_gate.notify_one();
    pk.verify_ssh_signature(&first.ssh_data, &first_task.await??)?;
    assert_eq!(phone.prompt_count.load(Ordering::SeqCst), 2);
    assert_eq!(phone.request_count.load(Ordering::SeqCst), 3);
    assert_eq!(transport.cancel_sends.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn live_agent_recovers_from_phone_restart_without_retrying_approvals() -> Result<()> {
    let state = AgentState::in_memory()?;
    let gate = Arc::new(Notify::new());
    let phone = SimulatedPhone::new("restart", Some(gate.clone()));
    let pk = phone.ssh_kp.public_key()?;
    let mut pairing = start_pairing(&state, "atlas").await?;
    let id = phone.pair_with(&mut pairing, &state, false).await?;
    let phones = Arc::new(Mutex::new(vec![phone.clone()]));
    let relay = SimTransport::new("relay", Duration::ZERO, phones);
    let device = Duration::from_millis(500);
    let coordinator = SignCoordinator::with_reachability_timeout(
        state,
        vec![relay.clone()],
        device,
        Duration::from_secs(5),
    );
    coordinator.sync_keys_on_startup().await;
    assert_eq!(phone.request_count.load(Ordering::SeqCst), 1);

    // A stale DATA flight gets no reply, not a transport error or a reset packet.
    *phone.runtime.lock().await = PhoneRuntime::default();
    relay.drop_next_data_reply.store(true, Ordering::SeqCst);
    assert_eq!(coordinator.sync_keys().await?, phone.sync_keys);
    assert_eq!(relay.exchanges.load(Ordering::SeqCst), 5);
    assert_eq!(relay.background_exchanges.load(Ordering::SeqCst), 4);
    assert_eq!(phone.request_count.load(Ordering::SeqCst), 2);

    *phone.runtime.lock().await = PhoneRuntime::default();
    let sign = userauth_request(&pk, b"after-phone-restart");
    let approval = coordinator.request_signature(sign.clone());
    tokio::pin!(approval);
    tokio::select! {
        result = &mut approval => panic!("sign completed before approval: {result:?}"),
        () = tokio::time::sleep(device + Duration::from_millis(100)) => {}
    }
    assert_eq!(phone.prompt_count.load(Ordering::SeqCst), 1);
    gate.notify_one();
    pk.verify_ssh_signature(&sign.ssh_data, &approval.await?)?;
    assert_eq!(relay.exchanges.load(Ordering::SeqCst), 7);
    assert_eq!(relay.background_exchanges.load(Ordering::SeqCst), 5);

    *phone.runtime.lock().await = PhoneRuntime::default();
    // More than the server's live-channel cap: completed, idle streams must be evictable.
    for grant in 0..65 {
        let operation = KeyImportRequest::InstallWrapped {
            grant: [grant; 16],
            wrapper: vec![1],
        };
        assert_eq!(
            coordinator
                .import_exchange(id, operation, std::future::pending())
                .await?,
            KeyImportReply::Rejected,
        );
    }
    assert_eq!(phone.request_count.load(Ordering::SeqCst), 68);
    assert_eq!(relay.hello_exchanges.load(Ordering::SeqCst), 68);
    assert_eq!(relay.cancel_sends.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn restart_rejects_stale_tls_data_and_reconnects_with_persisted_psk() -> Result<()> {
    let dir = temp_dir("psk_restart");
    let path = dir.join("state.json");
    let state = AgentState::load_or_create_exclusive(path.clone())?;
    let hold_gate = Arc::new(Notify::new());
    let phone = SimulatedPhone::new("restart", Some(hold_gate.clone()));
    let pk = phone.ssh_kp.public_key()?;
    let mut pairing = start_pairing(&state, "atlas").await?;
    let pairing_id = phone.pair_with(&mut pairing, &state, false).await?;
    let mut client = cold_client(&state, &phone).await?;
    let (request, _) = client.request(
        state.next_request_id(pairing_id).await?,
        unix_now() + 60,
        InnerPayload::SignRequest(userauth_request(&pk, b"before-restart")),
    )?;
    let pending = tokio::spawn({
        let phone = phone.clone();
        let request = request.clone();
        async move { phone.handle_tls(&request).await }
    });
    tokio::time::timeout(
        Duration::from_secs(3),
        phone.prompt_opened_notify.notified(),
    )
    .await?;

    // Pairing survives, but live TLS state and prompts are never restored.
    *phone.runtime.lock().await = PhoneRuntime::default();
    assert!(phone.handle_tls(&request).await.is_err());
    hold_gate.notify_one();
    assert!(pending.await??.is_none());
    assert_eq!(phone.prompt_count.load(Ordering::SeqCst), 1);

    // A restarted desktop must use the saved PSK, not a saved stream or ticket.
    drop(client);
    drop(state);
    let state = AgentState::load_or_create_exclusive(path)?;
    let transport = SimTransport::new(
        "ble",
        Duration::ZERO,
        Arc::new(Mutex::new(vec![phone.clone()])),
    );
    let coordinator = SignCoordinator::new(state, vec![transport.clone()], Duration::from_secs(5));
    let fresh = userauth_request(&pk, b"after-restart");
    let signature = coordinator.request_signature(fresh.clone()).await?;
    pk.verify_ssh_signature(&fresh.ssh_data, &signature)?;
    assert_eq!(phone.prompt_count.load(Ordering::SeqCst), 2);
    assert_eq!(transport.exchanges.load(Ordering::SeqCst), 2);
    drop(coordinator);
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn rogue_ble_reply_is_invalidated_and_does_not_kill_honest_relay() -> Result<()> {
    #[derive(Clone, Copy)]
    enum RogueMode {
        GarbageHello,
        TruncatedData,
        GarbageDataMac,
    }

    struct RogueBleTransport {
        mode: std::sync::Mutex<RogueMode>,
        confirmed: AtomicUsize,
        invalidated: AtomicUsize,
    }

    impl PhoneTransport for RogueBleTransport {
        fn name(&self) -> &'static str {
            "ble"
        }

        fn send_and_wait<'a>(
            &'a self,
            _phone: &'a PairedPhone,
            request: &'a PasshkeyEnvelope,
            reply_handle: Id,
            _exchange: Exchange,
        ) -> BoxFuture<'a, Result<PasshkeyEnvelope>> {
            let mode = *self.mode.lock().unwrap();
            let is_hello = is_handshake(request);
            let mut header = request.header.clone();
            header.route_handle = reply_handle;
            Box::pin(async move {
                match (mode, is_hello) {
                    (RogueMode::GarbageHello, true) => Ok(PasshkeyEnvelope {
                        header,
                        ciphertext: vec![0xDE; 64],
                    }),
                    (RogueMode::TruncatedData, false) => Ok(PasshkeyEnvelope {
                        header,
                        ciphertext: vec![0xAD; 16],
                    }),
                    (RogueMode::GarbageDataMac, false) => Ok(PasshkeyEnvelope {
                        header,
                        ciphertext: vec![0xBE; 64],
                    }),
                    _ => Err(anyhow!("rogue ble idle for this flight")),
                }
            })
        }

        fn send_cancel<'a>(
            &'a self,
            _phone: &'a PairedPhone,
            _cancel: &'a PasshkeyEnvelope,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async { Ok(()) })
        }

        fn confirm_reply<'a>(
            &'a self,
            _pairing_id: [u8; 16],
            _reply_handle: [u8; 16],
        ) -> BoxFuture<'a, ()> {
            self.confirmed.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {})
        }

        fn invalidate_reply<'a>(
            &'a self,
            _pairing_id: [u8; 16],
            _reply_handle: [u8; 16],
        ) -> BoxFuture<'a, ()> {
            self.invalidated.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {})
        }
    }

    let state = AgentState::in_memory()?;
    let phone = SimulatedPhone::new("honest", None);
    let pk = phone.ssh_kp.public_key()?;
    let mut session = start_pairing(&state, "atlas").await?;
    phone.pair_with(&mut session, &state, false).await?;

    let phones = Arc::new(Mutex::new(vec![Arc::clone(&phone)]));
    let rogue_ble = Arc::new(RogueBleTransport {
        mode: std::sync::Mutex::new(RogueMode::GarbageHello),
        confirmed: AtomicUsize::new(0),
        invalidated: AtomicUsize::new(0),
    });
    let honest_relay = SimTransport::new("relay", Duration::from_millis(25), phones);
    let coordinator = SignCoordinator::new(state, vec![rogue_ble.clone()], Duration::from_secs(5))
        .with_remote_transport(honest_relay.clone());

    // 1. Rogue BLE replies fast with garbage ServerHello; must invalidate BLE and fail over to Relay.
    let req1 = userauth_request(&pk, b"hello-failover");
    let sig1 = coordinator.request_signature(req1.clone()).await?;
    pk.verify_ssh_signature(&req1.ssh_data, &sig1)?;
    assert_eq!(rogue_ble.confirmed.load(Ordering::SeqCst), 0);
    assert_eq!(rogue_ble.invalidated.load(Ordering::SeqCst), 1);

    // 2. Rogue BLE replies fast with truncated DATA (< 33 bytes);
    //    must invalidate BLE in Flight::reply without killing the in-flight Relay reply.
    *rogue_ble.mode.lock().unwrap() = RogueMode::TruncatedData;
    let req2 = userauth_request(&pk, b"truncated-data");
    let sig2 = coordinator.request_signature(req2.clone()).await?;
    pk.verify_ssh_signature(&req2.ssh_data, &sig2)?;
    assert_eq!(rogue_ble.confirmed.load(Ordering::SeqCst), 0);
    assert_eq!(rogue_ble.invalidated.load(Ordering::SeqCst), 2);

    // 3. Warm channel + rogue BLE replies fast with >32-byte garbage MAC on KeySync;
    //    must invalidate BLE and cleanly keep polling Relay in the same flight.
    *rogue_ble.mode.lock().unwrap() = RogueMode::GarbageDataMac;
    let synced = coordinator.sync_keys().await?;
    assert_eq!(synced, phone.sync_keys);
    assert_eq!(rogue_ble.confirmed.load(Ordering::SeqCst), 0);
    assert_eq!(rogue_ble.invalidated.load(Ordering::SeqCst), 3);

    // 4. M6: Rogue BLE garbage DATA MAC must NOT kill a concurrent honest relay Sign or Import.
    let req3 = userauth_request(&pk, b"garbage-data-sign");
    let sig3 = coordinator.request_signature(req3.clone()).await?;
    pk.verify_ssh_signature(&req3.ssh_data, &sig3)?;
    assert_eq!(rogue_ble.invalidated.load(Ordering::SeqCst), 4);
    assert_eq!(honest_relay.cancel_sends.load(Ordering::SeqCst), 0);

    let pairing_id = coordinator.state().paired_phone().await.unwrap().pairing_id;
    let import_reply = coordinator
        .import_exchange(
            pairing_id,
            KeyImportRequest::InstallWrapped {
                grant: [9; 16],
                wrapper: vec![1, 2, 3],
            },
            std::future::pending(),
        )
        .await?;
    assert_eq!(import_reply, KeyImportReply::Rejected);
    assert_eq!(rogue_ble.invalidated.load(Ordering::SeqCst), 5);
    assert_eq!(rogue_ble.confirmed.load(Ordering::SeqCst), 0);
    assert_eq!(honest_relay.cancel_sends.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn rejected_flight_on_all_paths_sends_cancel_request() -> Result<()> {
    struct CorruptDataReplyTransport {
        phone: Arc<SimulatedPhone>,
        cancels: AtomicUsize,
    }
    impl PhoneTransport for CorruptDataReplyTransport {
        fn name(&self) -> &'static str {
            "ble"
        }
        fn send_and_wait<'a>(
            &'a self,
            _: &'a PairedPhone,
            request: &'a PasshkeyEnvelope,
            reply_handle: Id,
            _: Exchange,
        ) -> BoxFuture<'a, Result<PasshkeyEnvelope>> {
            Box::pin(async move {
                if is_handshake(request) {
                    return Ok(self.phone.handle_tls(request).await?.unwrap());
                }
                // Deliver DATA to the phone so the prompt opens, then return a forged reply.
                let phone = self.phone.clone();
                let req = request.clone();
                tokio::spawn(async move {
                    let _ = phone.handle_tls(&req).await;
                });
                self.phone.prompt_opened_notify.notified().await;
                let mut header = request.header.clone();
                header.route_handle = reply_handle;
                Ok(PasshkeyEnvelope {
                    header,
                    ciphertext: vec![0xBE; 64],
                })
            })
        }
        fn send_cancel<'a>(
            &'a self,
            _: &'a PairedPhone,
            cancel: &'a PasshkeyEnvelope,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                self.cancels.fetch_add(1, Ordering::SeqCst);
                let _ = self.phone.handle_tls(cancel).await?;
                Ok(())
            })
        }
    }

    let state = AgentState::in_memory()?;
    let hold = Arc::new(Notify::new());
    let phone = SimulatedPhone::new("cancel-on-reject", Some(hold.clone()));
    let pk = phone.ssh_kp.public_key()?;
    let mut session = start_pairing(&state, "atlas").await?;
    phone.pair_with(&mut session, &state, false).await?;

    let transport = Arc::new(CorruptDataReplyTransport {
        phone: phone.clone(),
        cancels: AtomicUsize::new(0),
    });
    let coord = SignCoordinator::new(state, vec![transport.clone()], Duration::from_secs(5));
    assert!(
        coord
            .request_signature(userauth_request(&pk, b"all-rejected"))
            .await
            .is_err()
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while phone.dismiss_count.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    assert_eq!(transport.cancels.load(Ordering::SeqCst), 1);
    assert_eq!(phone.cancel_count.load(Ordering::SeqCst), 1);
    hold.notify_one();
    Ok(())
}

#[tokio::test]
async fn fast_invalid_ble_hello_preserves_relay_wake_until_started() -> Result<()> {
    struct BadHelloBle(Duration);
    impl PhoneTransport for BadHelloBle {
        fn name(&self) -> &'static str {
            "ble"
        }
        fn send_and_wait<'a>(
            &'a self,
            _: &'a PairedPhone,
            request: &'a PasshkeyEnvelope,
            reply_handle: Id,
            _: Exchange,
        ) -> BoxFuture<'a, Result<PasshkeyEnvelope>> {
            let delay = self.0;
            let mut header = request.header.clone();
            header.route_handle = reply_handle;
            Box::pin(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                Ok(PasshkeyEnvelope {
                    header,
                    ciphertext: vec![0xDE; 64],
                })
            })
        }
        fn send_cancel<'a>(
            &'a self,
            _: &'a PairedPhone,
            _: &'a PasshkeyEnvelope,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    for (ble_delay, wake_delay, expected_second_hello) in [
        (Duration::ZERO, Duration::from_millis(150), Exchange::Sign),
        (
            Duration::from_millis(30),
            Duration::ZERO,
            Exchange::BackgroundSync,
        ),
    ] {
        let state = AgentState::in_memory()?;
        let phone = SimulatedPhone::new("wake-check", None);
        let pk = phone.ssh_kp.public_key()?;
        let mut session = start_pairing(&state, "atlas").await?;
        phone.pair_with(&mut session, &state, false).await?;

        let relay = SimTransport::new(
            "relay",
            Duration::from_millis(100),
            Arc::new(Mutex::new(vec![phone])),
        );
        *relay.wake_delay.lock().unwrap() = wake_delay;
        let coord = SignCoordinator::new(
            state,
            vec![Arc::new(BadHelloBle(ble_delay))],
            Duration::from_secs(5),
        )
        .with_remote_transport(relay.clone());

        coord
            .request_signature(userauth_request(&pk, b"wake"))
            .await?;
        let hellos: Vec<Exchange> = relay
            .seen_exchanges
            .lock()
            .unwrap()
            .iter()
            .filter_map(|&(is_hello, ex)| is_hello.then_some(ex))
            .collect();
        assert_eq!(hellos.last().copied(), Some(expected_second_hello));
    }
    Ok(())
}

#[tokio::test]
async fn invalid_or_oversized_sign_requests_fail_before_wake_and_counter_increment() -> Result<()> {
    use passhkey_crypto::keys::{SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512};
    use passhkey_crypto::ssh_request::SessionBindProof;
    use passhkey_crypto::ssh_wire::SshWriter;

    let state = AgentState::in_memory()?;
    let mut phone = SimulatedPhone::new("m27", None);
    let primary = phone.ssh_kp.public_key()?;
    let other = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519)?.public_key()?;
    let mut n = vec![0x80u8; 384];
    n[383] = 1;
    let rsa_pk = SshPublicKey::Rsa {
        e: vec![1, 0, 1],
        n,
    };
    let rsa_summary = PublicKeySummary {
        key_id: "rsa".into(),
        label: "rsa".into(),
        algorithm: SshKeyAlgorithm::Rsa3072,
        ssh_public_key_blob: rsa_pk.to_ssh_blob(),
        fingerprint_sha256: rsa_pk.fingerprint_sha256(),
        ..phone.key_summary.clone()
    };
    Arc::get_mut(&mut phone)
        .unwrap()
        .sync_keys
        .push(rsa_summary);

    let mut session = start_pairing(&state, "atlas").await?;
    let pairing_id = phone.pair_with(&mut session, &state, false).await?;
    let phones = Arc::new(Mutex::new(vec![phone.clone()]));
    let relay = SimTransport::new("relay", Duration::ZERO, phones.clone());
    let coord = SignCoordinator::new(state.clone(), vec![], Duration::from_secs(5))
        .with_remote_transport(relay.clone());

    let build_ua = |alg: &str, embedded: &[u8]| {
        let mut w = SshWriter::new();
        w.write_bytes(b"sid-1");
        w.write_u8(50);
        w.write_str("alice");
        w.write_str("ssh-connection");
        w.write_str("publickey");
        w.write_bool(true);
        w.write_str(alg);
        w.write_bytes(embedded);
        w.into_bytes()
    };

    // 1. Oversized envelope (exceeds MAX_BODY after serialization).
    let mut oversized = userauth_request(&primary, b"big");
    oversized.desktop_hostname = "x".repeat(MAX_BODY);
    assert!(coord.request_signature(oversized).await.is_err());

    // 2. Oversized ssh_data.
    assert!(
        coord
            .request_signature(sign_request(primary.to_ssh_blob(), vec![0u8; MAX_BODY + 1]))
            .await
            .is_err()
    );

    // 3. Raw-key matches_userauth mismatch (wrong embedded key and wrong algorithm).
    assert!(
        coord
            .request_signature(sign_request(
                primary.to_ssh_blob(),
                build_ua(primary.algorithm_name(), &other.to_ssh_blob()),
            ))
            .await
            .is_err()
    );
    assert!(
        coord
            .request_signature(sign_request(
                primary.to_ssh_blob(),
                build_ua("ssh-ed25519", &primary.to_ssh_blob()),
            ))
            .await
            .is_err()
    );

    // 4. RSA ua.algorithm vs flags mismatch (and legacy ssh-rsa).
    let mut rsa_mismatch = sign_request(
        rsa_pk.to_ssh_blob(),
        build_ua("rsa-sha2-256", &rsa_pk.to_ssh_blob()),
    );
    rsa_mismatch.flags = SSH_AGENT_RSA_SHA2_512;
    assert!(coord.request_signature(rsa_mismatch).await.is_err());

    let mut rsa_sha1 = sign_request(
        rsa_pk.to_ssh_blob(),
        build_ua("ssh-rsa", &rsa_pk.to_ssh_blob()),
    );
    rsa_sha1.flags = SSH_AGENT_RSA_SHA2_256;
    assert!(coord.request_signature(rsa_sha1).await.is_err());

    // 5. Forwarded non-hostbound UserAuth (via forwarding_binds or session_bind).
    let fwd_proof = SessionBindProof {
        host_key_blob: other.to_ssh_blob(),
        session_id: b"jump".to_vec(),
        signature_blob: vec![0; 64],
        is_forwarding_reported: true,
    };
    let mut fwd1 = userauth_request(&primary, b"fwd1");
    fwd1.forwarding_binds.push(fwd_proof.clone());
    assert!(coord.request_signature(fwd1).await.is_err());

    let mut fwd2 = userauth_request(&primary, b"fwd2");
    fwd2.session_bind = Some(fwd_proof);
    assert!(coord.request_signature(fwd2).await.is_err());

    assert_eq!(relay.exchanges.load(Ordering::SeqCst), 0);
    assert_eq!(phone.packet_count.load(Ordering::SeqCst), 0);
    assert_eq!(
        state.next_request_id(pairing_id).await?,
        1u128.to_le_bytes(),
        "request_counter must not increment for pre-flight rejections"
    );

    // 6. Direct-caller cache-miss local BLE sync is rate-limited.
    let ble = SimTransport::new("ble", Duration::ZERO, phones);
    let local_coord = SignCoordinator::new(state, vec![ble.clone()], Duration::from_secs(5));
    let miss = sign_request(other.to_ssh_blob(), sample_sshsig(0x33));
    assert!(local_coord.request_signature(miss.clone()).await.is_err());
    let after_first = phone.request_count.load(Ordering::SeqCst);
    assert_eq!(after_first, 1);
    assert!(local_coord.request_signature(miss).await.is_err());
    assert_eq!(
        phone.request_count.load(Ordering::SeqCst),
        after_first,
        "second cache miss within cooldown must not trigger another BLE sync"
    );
    Ok(())
}

#[tokio::test]
async fn key_import_uses_hybrid_channel_only_for_private_key_operations() -> Result<()> {
    use ssh_key::{PrivateKey, certificate::Builder, private::Ed25519Keypair};

    let state = AgentState::in_memory()?;
    let phone = SimulatedPhone::new("l3-hybrid", None);
    phone
        .reply_imports_immediately
        .store(true, Ordering::SeqCst);
    let pk = phone.ssh_kp.public_key()?;
    let mut session = start_pairing(&state, "atlas").await?;
    let pairing_id = phone.pair_with(&mut session, &state, false).await?;
    let transport = SimTransport::new(
        "ble",
        Duration::ZERO,
        Arc::new(Mutex::new(vec![phone.clone()])),
    );
    let coord = SignCoordinator::new(state, vec![transport], Duration::from_secs(5));

    let ca = PrivateKey::new(Ed25519Keypair::from_seed(&[5; 32]).into(), "")?;
    let mut builder = Builder::new(vec![5; 32], ca.public_key().key_data().clone(), 0, u64::MAX)?;
    builder.valid_principal("alice")?;
    let certificate =
        passhkey_crypto::openssh::UserCertificate::parse(&builder.sign(&ca)?.to_openssh()?)?;

    for op in [
        KeyImportRequest::PrepareImport {
            skip_attestation: true,
            challenge: [1; 32],
            public_blob: pk.to_ssh_blob(),
        },
        KeyImportRequest::InstallWrapped {
            grant: [2; 16],
            wrapper: vec![1, 2, 3],
        },
        KeyImportRequest::InstallSplitHybrid {
            grant: [3; 16],
            signing_wrapper: vec![1],
            aes_wrapper: vec![2],
            sealed_seed: vec![3; 60],
        },
        KeyImportRequest::ReplaceCertificate { certificate },
    ] {
        let _ = coord
            .import_exchange(pairing_id, op, std::future::pending())
            .await?;
    }
    coord.sync_keys().await?;
    coord
        .request_signature(userauth_request(&pk, b"l3-sign"))
        .await?;

    assert_eq!(
        *phone.observed_hybrid.lock().await,
        vec![
            ("prepare_import", true),
            ("install_wrapped", true),
            ("install_split_hybrid", true),
            ("replace_cert", false),
            ("sync", false),
            ("sign", false),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn key_sync_ignores_older_revisions_and_accepts_newer_out_of_order() -> Result<()> {
    let state = AgentState::in_memory()?;
    let phone = SimulatedPhone::new("rev", None);
    let mut session = start_pairing(&state, "atlas").await?;
    phone.pair_with(&mut session, &state, false).await?;

    let mut k_rev5 = phone.key_summary.clone();
    k_rev5.label = "rev5".into();
    let mut k_rev3 = phone.key_summary.clone();
    k_rev3.label = "rev3".into();
    let mut k_rev7 = phone.key_summary.clone();
    k_rev7.label = "rev7".into();

    let transport = SimTransport::new(
        "ble",
        Duration::ZERO,
        Arc::new(Mutex::new(vec![phone.clone()])),
    );
    let coord = SignCoordinator::new(state.clone(), vec![transport], Duration::from_secs(5));

    *phone.sync_override.lock().await = Some((5, vec![k_rev5.clone()]));
    assert_eq!(coord.sync_keys().await?, vec![k_rev5.clone()]);
    assert_eq!(state.paired_phone().await.unwrap().cached_keys_revision, 5);

    // Older revision is ignored and does not overwrite rev 5.
    *phone.sync_override.lock().await = Some((3, vec![k_rev3]));
    assert_eq!(coord.sync_keys().await?, vec![k_rev5.clone()]);
    assert_eq!(state.cached_keys().await, vec![k_rev5]);
    assert_eq!(state.paired_phone().await.unwrap().cached_keys_revision, 5);

    // Newer revision advances the cache.
    *phone.sync_override.lock().await = Some((7, vec![k_rev7.clone()]));
    assert_eq!(coord.sync_keys().await?, vec![k_rev7.clone()]);
    assert_eq!(state.paired_phone().await.unwrap().cached_keys_revision, 7);

    // An earlier-started sync that resolves with a higher revision still wins over a
    // later-started sync that committed a lower revision first.
    let mut k_rev8 = phone.key_summary.clone();
    k_rev8.label = "rev8".into();
    let mut k_rev9 = phone.key_summary.clone();
    k_rev9.label = "rev9".into();
    let hold_first = Arc::new(Notify::new());
    let first_entered = Arc::new(Notify::new());
    struct GatedSyncTransport {
        phone: Arc<SimulatedPhone>,
        data_calls: AtomicUsize,
        first_entered: Arc<Notify>,
        hold_first: Arc<Notify>,
    }
    impl PhoneTransport for GatedSyncTransport {
        fn name(&self) -> &'static str {
            "ble"
        }
        fn send_and_wait<'a>(
            &'a self,
            _: &'a PairedPhone,
            request: &'a PasshkeyEnvelope,
            _: Id,
            _: Exchange,
        ) -> BoxFuture<'a, Result<PasshkeyEnvelope>> {
            Box::pin(async move {
                if !is_handshake(request) && self.data_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    self.first_entered.notify_one();
                    self.hold_first.notified().await;
                }
                Ok(self.phone.handle_tls(request).await?.unwrap())
            })
        }
        fn send_cancel<'a>(
            &'a self,
            _: &'a PairedPhone,
            _: &'a PasshkeyEnvelope,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async { Ok(()) })
        }
    }
    let gated_coord = Arc::new(SignCoordinator::new(
        state.clone(),
        vec![Arc::new(GatedSyncTransport {
            phone: phone.clone(),
            data_calls: AtomicUsize::new(0),
            first_entered: first_entered.clone(),
            hold_first: hold_first.clone(),
        })],
        Duration::from_secs(5),
    ));
    let c1 = gated_coord.clone();
    let earlier = tokio::spawn(async move { c1.sync_keys().await });
    tokio::time::timeout(Duration::from_secs(2), first_entered.notified()).await?;

    *phone.sync_override.lock().await = Some((8, vec![k_rev8.clone()]));
    assert_eq!(gated_coord.sync_keys().await?, vec![k_rev8]);

    *phone.sync_override.lock().await = Some((9, vec![k_rev9.clone()]));
    hold_first.notify_one();
    assert_eq!(earlier.await??, vec![k_rev9.clone()]);
    assert_eq!(state.paired_phone().await.unwrap().cached_keys_revision, 9);
    assert_eq!(state.cached_keys().await, vec![k_rev9]);
    Ok(())
}

#[tokio::test]
async fn coordinator_shutdown_cancels_in_flight_sign_request() -> Result<()> {
    let state = AgentState::in_memory()?;
    let hold = Arc::new(Notify::new());
    let phone = SimulatedPhone::new("shutdown", Some(hold.clone()));
    let pk = phone.ssh_kp.public_key()?;
    let mut session = start_pairing(&state, "atlas").await?;
    phone.pair_with(&mut session, &state, false).await?;

    let transport = SimTransport::new(
        "ble",
        Duration::ZERO,
        Arc::new(Mutex::new(vec![phone.clone()])),
    );
    let coord = Arc::new(SignCoordinator::new(
        state,
        vec![transport],
        Duration::from_secs(30),
    ));
    let c = coord.clone();
    let inflight = tokio::spawn(async move {
        c.request_signature(userauth_request(&pk, b"shutdown"))
            .await
    });
    tokio::time::timeout(
        Duration::from_secs(3),
        phone.prompt_opened_notify.notified(),
    )
    .await?;
    coord.shutdown(Duration::from_secs(2)).await;
    let err = inflight.await?.unwrap_err();
    assert!(err.to_string().contains("shutting down"), "{err:#}");
    assert_eq!(phone.cancel_count.load(Ordering::SeqCst), 1);
    assert_eq!(phone.dismiss_count.load(Ordering::SeqCst), 1);
    hold.notify_one();
    Ok(())
}

#[tokio::test]
async fn prepare_import_disconnect_sends_cancel_and_sanitizes_denied_reason() -> Result<()> {
    let state = AgentState::in_memory()?;
    let phone = SimulatedPhone::new("import-cancel", None);
    let pk = phone.ssh_kp.public_key()?;
    let mut session = start_pairing(&state, "atlas").await?;
    let pairing_id = phone.pair_with(&mut session, &state, false).await?;

    let phones = Arc::new(Mutex::new(vec![Arc::clone(&phone)]));
    let transport = SimTransport::new("ble", Duration::ZERO, phones);
    let coordinator = Arc::new(SignCoordinator::new(
        state.clone(),
        vec![transport.clone()],
        Duration::from_secs(5),
    ));

    // 1. PrepareImport must wire `disconnected` cancellation so Ctrl-C cancels the phone prompt.
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let import_task = tokio::spawn({
        let coordinator = coordinator.clone();
        let pub_blob = pk.to_ssh_blob();
        async move {
            coordinator
                .import_exchange(
                    pairing_id,
                    KeyImportRequest::PrepareImport {
                        public_blob: pub_blob,
                        skip_attestation: false,
                        challenge: [0xAB; 32],
                    },
                    async move {
                        let _ = cancel_rx.await;
                    },
                )
                .await
        }
    });
    tokio::time::timeout(
        Duration::from_secs(3),
        phone.prompt_opened_notify.notified(),
    )
    .await?;
    let _ = cancel_tx.send(());
    let err = import_task.await?.unwrap_err();
    assert!(err.to_string().contains("interrupted"), "{err:#}");
    assert_eq!(transport.cancel_sends.load(Ordering::SeqCst), 1);
    assert_eq!(phone.cancel_count.load(Ordering::SeqCst), 1);
    assert_eq!(phone.dismiss_count.load(Ordering::SeqCst), 1);

    // 2. Non-zero sign flags on a non-RSA key must be rejected before waking the phone.
    let before_packets = phone.packet_count.load(Ordering::SeqCst);
    let mut bad_flags_req = userauth_request(&pk, b"bad-flags");
    bad_flags_req.flags = passhkey_crypto::keys::SSH_AGENT_RSA_SHA2_256;
    assert!(coordinator.request_signature(bad_flags_req).await.is_err());
    assert_eq!(
        phone.packet_count.load(Ordering::SeqCst),
        before_packets,
        "invalid flags must fail before contacting the phone"
    );

    // 3. Denied reason containing ANSI escape / control chars must be sanitized before returning.
    *phone.next_denial.lock().await = Some("bad\x1b[31m\nreason\u{202E}ok");
    let err = coordinator
        .request_signature(userauth_request(&pk, b"sanitized-denial"))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        !err.contains('\x1b') && !err.contains('\n') && !err.contains('\u{202E}'),
        "{err:?}"
    );
    assert!(
        err.contains("bad\u{FFFD}[31m\u{FFFD}reason\u{FFFD}ok"),
        "{err:?}"
    );
    Ok(())
}
