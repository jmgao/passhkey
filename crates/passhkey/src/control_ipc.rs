//! Local authenticated control IPC (`<agent-socket>.ctl` with `0600` permissions on Unix;
//! `<agent-pipe>-control` named pipe on Windows) owned solely by the running `passhkey agent`.
//!
//! Ensures the daemon is the single writer of `state.json` so `passhkey pair --replace`
//! and `passhkey sync` from a separate CLI process update the live daemon atomically.

use std::collections::HashMap;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use passhkey_protocol::pairing::RelayOffer;
use passhkey_protocol::pairing::{AgentPairHello, PairFlight};
use passhkey_protocol::types::PublicKeySummary;
use passhkey_protocol::unix_now;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, Semaphore, watch};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::config::MAX_SIGNING_TIMEOUT_SECS;
use crate::hardware_attestation::{GRAPHENEOS_MAX_FUTURE_SKEW_SECS, GRAPHENEOS_MIN_TIMESTAMP};
use crate::pairing_flow::{PairingSession, ReplacedPairing, is_rejected_pair_flight};
use crate::state::{AgentState, PairedPhoneStatus, same_state_path};
use crate::transport::SignCoordinator;

pub const CONTROL_VERSION: u16 = 1;
pub const MAX_CONTROL_MSG: usize = 1024 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 64;
/// Reserve half of the connection slots so slow `ImportKey`/`SyncKeys` calls
/// cannot starve `GetStatus`, `Shutdown`, or pairing requests.
const MAX_CONCURRENT_SLOW_OPS: usize = 32;
const MAX_ACTIVE_PAIRING_SESSIONS: usize = 4;
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(10);
const SHORT_CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
const PAIR_STEP_CONTROL_TIMEOUT: Duration = Duration::from_secs(30);
pub const PROBE_CONTROL_TIMEOUT: Duration = Duration::from_secs(3);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Scrub the one-time QR seed from IPC response buffers on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretQrUri(Zeroizing<String>);

impl SecretQrUri {
    pub fn new(uri: String) -> Self {
        Self(Zeroizing::new(uri))
    }
}

impl Deref for SecretQrUri {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.0.as_str()
    }
}

impl std::fmt::Debug for SecretQrUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretQrUri(REDACTED)")
    }
}

impl Serialize for SecretQrUri {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for SecretQrUri {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

#[cfg(unix)]
pub fn control_socket_path(agent_socket: &Path) -> PathBuf {
    let mut path = agent_socket.as_os_str().to_owned();
    path.push(".ctl");
    PathBuf::from(path)
}

#[cfg(windows)]
pub fn control_socket_path(agent_socket: &Path) -> PathBuf {
    PathBuf::from(format!("{}-control", agent_socket.to_string_lossy()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ControlRequest {
    GetStatus,
    SyncKeys,
    ImportKey {
        pairing_id: [u8; 16],
        operation: passhkey_protocol::types::KeyImportRequest,
    },
    StartPair {
        replace: bool,
        #[serde(default)]
        remote: Option<RelayOffer>,
        #[serde(default)]
        skip_attestation: bool,
    },
    ContinuePairing {
        channel_id_hex: String,
        server: PairFlight,
    },
    ResetPairAttempt {
        channel_id_hex: String,
    },
    VerifyPairAck {
        channel_id_hex: String,
        ack: PairFlight,
    },
    CommitPair {
        channel_id_hex: String,
    },
    /// Drop an in-progress or pending-confirmation pairing session immediately (clearing PSK/bearer).
    AbortPair {
        channel_id_hex: String,
    },
    RecordGrapheneOsTimestamp {
        timestamp: u64,
    },
    Shutdown,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ControlResponse {
    Status {
        hostname: String,
        agent_id_fingerprint: String,
        state_path: Option<PathBuf>,
        wake_broker_id: Option<[u8; 32]>,
        min_grapheneos_timestamp: Option<u64>,
        paired_phone: Option<PairedPhoneStatus>,
    },
    KeyImport {
        reply: passhkey_protocol::types::KeyImportReply,
    },
    KeysSynced {
        keys: Vec<PublicKeySummary>,
    },
    PairStarted {
        channel_id_hex: String,
        qr_uri: SecretQrUri,
        short_fingerprint: String,
        expires_at: u64,
        hello: AgentPairHello,
    },
    PairingContinued {
        finished: PairFlight,
    },
    PairAttemptReset {
        hello: AgentPairHello,
    },
    PairAckVerified {
        channel_id_hex: String,
        phone_name: String,
        phone_fingerprint: String,
        key_count: usize,
        attestation_chain: Vec<String>,
        attestation_challenge: [u8; 32],
    },
    /// Returned when `VerifyPairAck` rejected a flight before touching TLS state.
    PairFlightRejected {
        message: String,
    },
    PairCommitted {
        pairing_id_hex: String,
        pair_complete_bytes: Vec<u8>,
        phone_name: String,
        cached_keys: Vec<PublicKeySummary>,
        replaced: ReplacedPairing,
    },
    PairAborted,
    GrapheneOsTimestampRecorded {
        min_timestamp: u64,
    },
    ShuttingDown,
    Error {
        message: String,
    },
}

/// Snapshot returned by [`probe_daemon_status`].
#[derive(Debug, Clone)]
pub struct DaemonStatus {
    pub hostname: String,
    pub agent_id_fingerprint: String,
    pub state_path: Option<PathBuf>,
    pub wake_broker_id: Option<[u8; 32]>,
    pub min_grapheneos_timestamp: Option<u64>,
    pub paired_phone: Option<PairedPhoneStatus>,
}

pub struct ControlServerState {
    pub state: Arc<AgentState>,
    pub hostname: String,
    pub coordinator: Option<Arc<SignCoordinator>>,
    pub sessions: Arc<Mutex<HashMap<String, PairingSession>>>,
    wake_broker_id: Option<[u8; 32]>,
    slow_ops: Semaphore,
    shutdown_tx: Option<watch::Sender<bool>>,
}

impl ControlServerState {
    pub fn new(state: Arc<AgentState>, hostname: String) -> Self {
        Self {
            state,
            hostname,
            coordinator: None,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            wake_broker_id: None,
            slow_ops: Semaphore::new(MAX_CONCURRENT_SLOW_OPS),
            shutdown_tx: None,
        }
    }

    pub fn with_coordinator(mut self, coordinator: Arc<SignCoordinator>) -> Self {
        self.coordinator = Some(coordinator);
        self
    }

    pub fn with_wake_broker_id(mut self, broker_id: [u8; 32]) -> Self {
        self.wake_broker_id = Some(broker_id);
        self
    }

    pub fn with_shutdown(mut self, shutdown_tx: watch::Sender<bool>) -> Self {
        self.shutdown_tx = Some(shutdown_tx);
        self
    }

    pub(crate) fn subscribe_shutdown(&self) -> Option<watch::Receiver<bool>> {
        self.shutdown_tx.as_ref().map(watch::Sender::subscribe)
    }

    pub(crate) fn trigger_shutdown(&self) {
        if let Some(ref tx) = self.shutdown_tx {
            let _ = tx.send(true);
        }
    }

    async fn handle_until(
        &self,
        req: ControlRequest,
        disconnected: impl Future<Output = ()>,
    ) -> ControlResponse {
        match self.try_handle_until(req, disconnected).await {
            Ok(resp) => resp,
            Err(err) => ControlResponse::Error {
                message: err.to_string(),
            },
        }
    }

    async fn try_handle_until(
        &self,
        req: ControlRequest,
        disconnected: impl Future<Output = ()>,
    ) -> Result<ControlResponse> {
        match req {
            ControlRequest::GetStatus => {
                let (agent_id_fingerprint, paired_phone, min_grapheneos_timestamp) =
                    self.state.status_snapshot().await;
                Ok(ControlResponse::Status {
                    hostname: self.hostname.clone(),
                    agent_id_fingerprint,
                    state_path: self.state.path().map(Path::to_path_buf),
                    wake_broker_id: self.wake_broker_id,
                    min_grapheneos_timestamp,
                    paired_phone,
                })
            }
            ControlRequest::ImportKey {
                pairing_id,
                operation,
            } => {
                let _slow_permit = self.slow_ops.try_acquire().map_err(|_| {
                    anyhow::anyhow!("too many concurrent agent operations; retry shortly")
                })?;
                let coordinator = self
                    .coordinator
                    .as_ref()
                    .context("agent transport coordinator unavailable")?;
                let reply = coordinator
                    .import_exchange(pairing_id, operation, disconnected)
                    .await?;
                Ok(ControlResponse::KeyImport { reply })
            }
            ControlRequest::SyncKeys => {
                let _slow_permit = self.slow_ops.try_acquire().map_err(|_| {
                    anyhow::anyhow!("too many concurrent agent operations; retry shortly")
                })?;
                let coordinator = self
                    .coordinator
                    .as_ref()
                    .context("agent transport coordinator unavailable")?;
                let keys = coordinator.sync_keys().await?;
                Ok(ControlResponse::KeysSynced { keys })
            }
            ControlRequest::StartPair {
                replace,
                remote,
                skip_attestation,
            } => {
                if let Some(ref invite) = remote {
                    let Some(expected_broker) = self.wake_broker_id else {
                        bail!(
                            "running agent is not configured with a relay wake service; restart it with relay enabled or pass --ble-only"
                        );
                    };
                    ensure!(
                        invite.broker == expected_broker,
                        "pairing relay wake_url does not match the running agent's configured wake_url; restart the agent or use a matching --config"
                    );
                }
                let session = PairingSession::start_with_policy(
                    &self.state,
                    self.hostname.clone(),
                    remote,
                    replace,
                    skip_attestation,
                )
                .await?;
                let ch_hex = hex::encode(session.hello.channel_id);
                let qr_uri = SecretQrUri::new(session.qr.to_uri()?);
                let resp = ControlResponse::PairStarted {
                    channel_id_hex: ch_hex.clone(),
                    qr_uri,
                    short_fingerprint: session.qr.short_fingerprint(),
                    expires_at: session.hello.expires_at,
                    hello: session.hello.clone(),
                };
                let expires = session.hello.expires_at;
                let now = unix_now();
                {
                    let mut map = self.sessions.lock().await;
                    map.retain(|_, s| s.hello.expires_at > now);
                    ensure!(
                        map.len() < MAX_ACTIVE_PAIRING_SESSIONS,
                        "too many concurrent pairing sessions active (limit {MAX_ACTIVE_PAIRING_SESSIONS})"
                    );
                    ensure!(
                        !map.contains_key(&ch_hex) && expires > now,
                        "pairing invitation could not be registered; start again"
                    );
                    map.insert(ch_hex.clone(), session);
                }
                // Drop an unused TLS stream/PSK even if the CLI disappears
                // and no later pairing command arrives. The timer does not
                // keep the server or any session alive on shutdown.
                let sessions = Arc::downgrade(&self.sessions);
                let deadline = tokio::time::Instant::now() + Duration::from_secs(expires - now);
                tokio::spawn(async move {
                    tokio::time::sleep_until(deadline).await;
                    if let Some(sessions) = sessions.upgrade() {
                        let mut map = sessions.lock().await;
                        if map
                            .get(&ch_hex)
                            .is_some_and(|s| s.hello.expires_at == expires)
                        {
                            map.remove(&ch_hex);
                        }
                    }
                });
                Ok(resp)
            }
            ControlRequest::ContinuePairing {
                channel_id_hex,
                server,
            } => {
                let mut map = self.sessions.lock().await;
                let session = map
                    .get_mut(&channel_id_hex)
                    .context("unknown or expired pairing channel")?;
                let finished = session.continue_handshake(&server, unix_now())?;
                Ok(ControlResponse::PairingContinued { finished })
            }
            ControlRequest::ResetPairAttempt { channel_id_hex } => {
                let mut map = self.sessions.lock().await;
                let session = map
                    .get_mut(&channel_id_hex)
                    .context("unknown or expired pairing channel")?;
                let hello = session.reset_attempt()?;
                Ok(ControlResponse::PairAttemptReset { hello })
            }
            ControlRequest::VerifyPairAck {
                channel_id_hex,
                ack,
            } => {
                let mut map = self.sessions.lock().await;
                let session = map
                    .get_mut(&channel_id_hex)
                    .context("unknown or expired pairing channel")?;
                match session.verify_ack(&ack, unix_now()) {
                    Ok(verified) => Ok(ControlResponse::PairAckVerified {
                        channel_id_hex,
                        phone_name: verified.phone_name,
                        phone_fingerprint: verified.phone_fingerprint,
                        key_count: verified.key_count,
                        attestation_chain: verified.attestation_chain,
                        attestation_challenge: verified.attestation_challenge,
                    }),
                    Err(err) if is_rejected_pair_flight(&err) => {
                        Ok(ControlResponse::PairFlightRejected {
                            message: err.to_string(),
                        })
                    }
                    Err(err) => Err(err),
                }
            }
            ControlRequest::CommitPair { channel_id_hex } => {
                self.commit_pair(&channel_id_hex).await
            }
            ControlRequest::AbortPair { channel_id_hex } => {
                self.sessions.lock().await.remove(&channel_id_hex);
                Ok(ControlResponse::PairAborted)
            }
            ControlRequest::RecordGrapheneOsTimestamp { timestamp } => {
                let max_allowed = unix_now().saturating_add(GRAPHENEOS_MAX_FUTURE_SKEW_SECS);
                ensure!(
                    (GRAPHENEOS_MIN_TIMESTAMP..=max_allowed).contains(&timestamp),
                    "GrapheneOS attestation timestamp {timestamp} is outside the valid range"
                );
                let min_timestamp = self.state.record_grapheneos_timestamp(timestamp).await?;
                Ok(ControlResponse::GrapheneOsTimestampRecorded { min_timestamp })
            }
            ControlRequest::Shutdown => {
                ensure!(
                    self.shutdown_tx.is_some(),
                    "this agent does not support shutdown over control IPC"
                );
                Ok(ControlResponse::ShuttingDown)
            }
        }
    }

    async fn commit_pair(&self, channel_id_hex: &str) -> Result<ControlResponse> {
        let (committed, phone) = {
            let mut map = self.sessions.lock().await;
            let session = map
                .get_mut(channel_id_hex)
                .context("unknown or expired pairing channel")?;
            let committed = session.commit_verified_ack(&self.state, unix_now()).await?;
            // Invalidate competing invitations on commit; keep this session for retries.
            map.retain(|k, _| k == channel_id_hex);
            let phone = self.state.paired_phone().await;
            (committed, phone)
        };
        if let Some(ref coordinator) = self.coordinator {
            coordinator.notify_pairing_changed().await;
        }
        Ok(ControlResponse::PairCommitted {
            pairing_id_hex: hex::encode(committed.complete_envelope.header.route_handle),
            pair_complete_bytes: committed.complete_envelope.to_bytes(),
            phone_name: phone
                .as_ref()
                .map(|p| p.phone_name.clone())
                .unwrap_or_default(),
            cached_keys: phone.map(|p| p.cached_keys).unwrap_or_default(),
            replaced: committed.replaced,
        })
    }
}

#[derive(Deserialize)]
struct ControlVersionProbe {
    version: u16,
}

#[derive(Serialize, Deserialize)]
struct ControlFrame<T> {
    version: u16,
    message: T,
}

fn encode_control(message: &impl Serialize) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(serde_json::to_vec(&ControlFrame {
        version: CONTROL_VERSION,
        message,
    })?))
}

fn decode_control<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T> {
    let probe: ControlVersionProbe = serde_json::from_slice(body)?;
    ensure!(
        probe.version == CONTROL_VERSION,
        "unsupported control IPC version {} (expected {CONTROL_VERSION})",
        probe.version
    );
    let frame: ControlFrame<T> = serde_json::from_slice(body)?;
    Ok(frame.message)
}

async fn dispatch_control(
    stream: &mut (impl AsyncRead + Unpin),
    ctrl: &ControlServerState,
    body: &[u8],
) -> ControlResponse {
    match decode_control(body) {
        Ok(req) => {
            ctrl.handle_until(req, async {
                // Exactly one command per connection. EOF, errors or trailing data
                // mean the CLI is no longer waiting for this operation.
                let _ = stream.read_u8().await;
            })
            .await
        }
        Err(e) => ControlResponse::Error {
            message: format!("invalid control request: {e}"),
        },
    }
}

async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> Result<Zeroizing<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    ensure!(
        (1..=MAX_CONTROL_MSG).contains(&len),
        "invalid control frame length {len}"
    );
    let mut body = Zeroizing::new(vec![0u8; len]);
    stream.read_exact(&mut body).await?;
    Ok(body)
}

async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), body: &[u8]) -> Result<()> {
    ensure!(
        (1..=MAX_CONTROL_MSG).contains(&body.len()),
        "invalid control frame length {} (expected 1..={MAX_CONTROL_MSG})",
        body.len()
    );
    let len = (body.len() as u32).to_le_bytes();
    tokio::time::timeout(CONTROL_IO_TIMEOUT, async {
        stream.write_all(&len).await?;
        stream.write_all(body).await?;
        stream.flush().await?;
        Ok::<_, std::io::Error>(())
    })
    .await
    .context("control IPC write timed out")??;
    Ok(())
}

async fn handle_control_stream<S>(
    mut stream: S,
    ctrl: Arc<ControlServerState>,
    verify_peer: impl FnOnce(&S) -> Result<()>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Ok(Ok(body)) = tokio::time::timeout(CONTROL_IO_TIMEOUT, read_frame(&mut stream)).await
    else {
        return;
    };
    if let Err(e) = verify_peer(&stream) {
        warn!("rejected unauthorized control IPC client: {e:#}");
        return;
    }
    let resp = dispatch_control(&mut stream, &ctrl, &body).await;
    drop(body);
    let should_shutdown = matches!(resp, ControlResponse::ShuttingDown);
    if let Ok(out) = encode_control(&resp) {
        if out.len() <= MAX_CONTROL_MSG {
            let _ = write_frame(&mut stream, &out).await;
        } else {
            warn!(
                len = out.len(),
                max = MAX_CONTROL_MSG,
                "control IPC response exceeded maximum frame size"
            );
            let err_resp = ControlResponse::Error {
                message: format!(
                    "control IPC response too large ({} > {MAX_CONTROL_MSG} bytes)",
                    out.len()
                ),
            };
            if let Ok(err_out) = encode_control(&err_resp) {
                let _ = write_frame(&mut stream, &err_out).await;
            }
        }
    }
    drop(stream);
    if should_shutdown {
        info!("received authenticated Shutdown request via control IPC");
        ctrl.trigger_shutdown();
    }
    debug!("handled control IPC call");
}

async fn exchange_control_request<S>(mut stream: S, req: &ControlRequest) -> Result<ControlResponse>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let body = encode_control(req)?;
    write_frame(&mut stream, &body).await?;
    drop(body);
    let resp_buf = read_frame(&mut stream).await?;
    decode_control(&resp_buf)
}

pub async fn serve_control(control_path: &Path, ctrl: Arc<ControlServerState>) -> Result<()> {
    #[cfg(unix)]
    {
        serve_control_unix(control_path, ctrl).await
    }
    #[cfg(windows)]
    {
        serve_control_windows(control_path, ctrl).await
    }
}

/// Probe the running daemon and return its status snapshot, or `Ok(None)` only if the
/// control socket/pipe is definitively absent or refused. When `expected_state_path`
/// is supplied, fails loudly if the live daemon manages a different `state.json`.
pub async fn probe_daemon_status(
    control_path: &Path,
    expected_state_path: Option<&Path>,
) -> Result<Option<DaemonStatus>> {
    match call_control_timeout(
        control_path,
        &ControlRequest::GetStatus,
        PROBE_CONTROL_TIMEOUT,
    )
    .await
    {
        Ok(ControlResponse::Status {
            hostname,
            agent_id_fingerprint,
            state_path,
            wake_broker_id,
            min_grapheneos_timestamp,
            paired_phone,
        }) => {
            if let Some(expected) = expected_state_path {
                let Some(ref daemon_path) = state_path else {
                    bail!(
                        "running passhkey agent at {} uses in-memory state, not {}",
                        control_path.display(),
                        expected.display()
                    );
                };
                if !same_state_path(daemon_path, expected)? {
                    bail!(
                        "running passhkey agent at {} uses state file {}, not {}; stop that agent or pass a matching --state / --config",
                        control_path.display(),
                        daemon_path.display(),
                        expected.display()
                    );
                }
            }
            Ok(Some(DaemonStatus {
                hostname,
                agent_id_fingerprint,
                state_path,
                wake_broker_id,
                min_grapheneos_timestamp,
                paired_phone,
            }))
        }
        Ok(ControlResponse::Error { message }) => {
            bail!("agent status request failed: {message}")
        }
        Ok(_) => bail!("unexpected agent status response"),
        Err(err) => {
            if is_daemon_not_running_error(&err) {
                Ok(None)
            } else {
                Err(err).context("agent control IPC probe failed unexpectedly")
            }
        }
    }
}

/// Probe whether the daemon control IPC is live.
/// Returns `Ok(true)` if the daemon answered `GetStatus`, `Ok(false)` only if the control
/// socket/pipe is definitively absent or refused, and `Err` on any other failure so callers
/// never silently fall back to a competing standalone state writer.
pub async fn probe_daemon_running(control_path: &Path) -> Result<bool> {
    Ok(probe_daemon_status(control_path, None).await?.is_some())
}

pub(crate) fn is_daemon_not_running_error(err: &anyhow::Error) -> bool {
    err.chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|ioe| {
            matches!(
                ioe.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) || {
                #[cfg(windows)]
                {
                    // ERROR_FILE_NOT_FOUND for non-existent named pipe
                    ioe.raw_os_error() == Some(2)
                }
                #[cfg(not(windows))]
                {
                    false
                }
            }
        })
}

fn default_request_timeout(req: &ControlRequest) -> Duration {
    match req {
        ControlRequest::GetStatus
        | ControlRequest::Shutdown
        | ControlRequest::AbortPair { .. }
        | ControlRequest::RecordGrapheneOsTimestamp { .. } => SHORT_CONTROL_TIMEOUT,
        ControlRequest::StartPair { .. }
        | ControlRequest::ContinuePairing { .. }
        | ControlRequest::ResetPairAttempt { .. }
        | ControlRequest::VerifyPairAck { .. }
        | ControlRequest::CommitPair { .. } => PAIR_STEP_CONTROL_TIMEOUT,
        ControlRequest::ImportKey { .. } | ControlRequest::SyncKeys => {
            Duration::from_secs(MAX_SIGNING_TIMEOUT_SECS + 30)
        }
    }
}

pub async fn call_control(control_path: &Path, req: &ControlRequest) -> Result<ControlResponse> {
    call_control_timeout(control_path, req, default_request_timeout(req)).await
}

pub async fn call_control_timeout(
    control_path: &Path,
    req: &ControlRequest,
    timeout: Duration,
) -> Result<ControlResponse> {
    tokio::time::timeout(timeout, async {
        #[cfg(unix)]
        {
            call_control_unix(control_path, req).await
        }
        #[cfg(windows)]
        {
            call_control_windows(control_path, req).await
        }
    })
    .await
    .with_context(|| {
        format!(
            "control IPC call to {} timed out after {timeout:?}",
            control_path.display()
        )
    })?
}

async fn wait_shutdown(shutdown_rx: &mut Option<watch::Receiver<bool>>) {
    match shutdown_rx.as_mut() {
        Some(rx) => {
            let _ = rx.wait_for(|&v| v).await;
        }
        None => std::future::pending().await,
    }
}

#[cfg(unix)]
async fn serve_control_unix(control_path: &Path, ctrl: Arc<ControlServerState>) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    crate::ipc_security::ensure_private_socket_dir(control_path)?;
    crate::ipc_security::remove_stale_unix_socket(control_path)?;
    let listener = UnixListener::bind(control_path)
        .with_context(|| format!("binding control socket {}", control_path.display()))?;
    std::fs::set_permissions(control_path, std::fs::Permissions::from_mode(0o600))?;
    info!(socket = %control_path.display(), "passhkey control IPC listening");

    let mut shutdown_rx = ctrl.subscribe_shutdown();
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    loop {
        let permit = tokio::select! {
            permit = Arc::clone(&conn_limit).acquire_owned() => match permit {
                Ok(p) => p,
                Err(_) => break,
            },
            () = wait_shutdown(&mut shutdown_rx) => break,
        };
        let accepted = tokio::select! {
            res = listener.accept() => Some(res),
            () = wait_shutdown(&mut shutdown_rx) => None,
        };
        let Some(accepted) = accepted else {
            break;
        };
        let (stream, _) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                warn!("transient control IPC accept error: {e}");
                drop(permit);
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        if let Err(e) = crate::ipc_security::verify_unix_peer_same_user(&stream) {
            warn!("rejected unauthorized control IPC peer: {e:#}");
            continue;
        }
        let ctrl = Arc::clone(&ctrl);
        tokio::spawn(async move {
            let _permit = permit;
            handle_control_stream(stream, ctrl, |_| Ok(())).await;
        });
    }

    drop(listener);
    let _ = crate::ipc_security::remove_stale_unix_socket(control_path);
    Ok(())
}

#[cfg(unix)]
async fn call_control_unix(control_path: &Path, req: &ControlRequest) -> Result<ControlResponse> {
    use tokio::net::UnixStream;

    let stream = UnixStream::connect(control_path).await.with_context(|| {
        format!(
            "connecting to agent control socket {}",
            control_path.display()
        )
    })?;
    crate::ipc_security::verify_unix_peer_same_user(&stream)?;
    exchange_control_request(stream, req).await
}

#[cfg(windows)]
async fn serve_control_windows(pipe_path: &Path, ctrl: Arc<ControlServerState>) -> Result<()> {
    let pipe_name = pipe_path.to_string_lossy().to_string();
    let mut server =
        crate::ipc_security::windows_ipc::create_current_user_pipe_server(&pipe_name, true)?;
    info!(pipe = %pipe_name, "passhkey control IPC listening on Windows named pipe");

    let mut shutdown_rx = ctrl.subscribe_shutdown();
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    loop {
        let permit = tokio::select! {
            permit = Arc::clone(&conn_limit).acquire_owned() => match permit {
                Ok(p) => p,
                Err(_) => break,
            },
            () = wait_shutdown(&mut shutdown_rx) => break,
        };
        let connected = tokio::select! {
            res = server.connect() => Some(res),
            () = wait_shutdown(&mut shutdown_rx) => None,
        };
        let Some(connected) = connected else {
            break;
        };
        if let Err(e) = connected {
            warn!("transient control IPC pipe accept error: {e}");
            drop(permit);
            tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
            continue;
        }
        let connected = server;
        server = match crate::ipc_security::windows_ipc::create_current_user_pipe_server(
            &pipe_name, false,
        ) {
            Ok(next) => next,
            Err(e) => {
                warn!("failed creating next control IPC pipe instance: {e:#}");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                crate::ipc_security::windows_ipc::create_current_user_pipe_server(
                    &pipe_name, false,
                )?
            }
        };
        let ctrl = Arc::clone(&ctrl);
        // On Windows, `ImpersonateNamedPipeClient` requires at least one read from the pipe
        // before querying the client SID; verify after reading the bounded frame and before dispatch.
        tokio::spawn(async move {
            let _permit = permit;
            handle_control_stream(
                connected,
                ctrl,
                crate::ipc_security::windows_ipc::verify_windows_pipe_client_same_user,
            )
            .await;
        });
    }

    drop(server);
    Ok(())
}

#[cfg(windows)]
async fn call_control_windows(pipe_path: &Path, req: &ControlRequest) -> Result<ControlResponse> {
    use std::time::Instant;
    use tokio::net::windows::named_pipe::ClientOptions;

    crate::config::validate_windows_pipe_path(pipe_path)?;
    const ERROR_PIPE_BUSY: i32 = 231;
    let pipe_name = pipe_path.to_string_lossy().to_string();
    let deadline = Instant::now() + Duration::from_secs(2);

    let client = loop {
        match ClientOptions::new()
            .security_qos_flags(
                crate::ipc_security::windows_ipc::SECURITY_SQOS_PRESENT
                    | crate::ipc_security::windows_ipc::SECURITY_IDENTIFICATION,
            )
            .open(&pipe_name)
        {
            Ok(client) => break client,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("connecting to agent control pipe {pipe_name}"));
            }
        }
    };

    crate::ipc_security::windows_ipc::verify_windows_pipe_server_owner(&client)?;
    exchange_control_request(client, req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use passhkey_crypto::identity::DeviceIdentityKeyPair;
    use passhkey_protocol::envelope::{EnvelopeKind, PasshkeyEnvelope};
    use passhkey_protocol::pairing::{PairingQrUri, PhonePairing};

    #[test]
    fn control_frames_check_version_before_deserializing() -> Result<()> {
        let bytes = encode_control(&ControlRequest::GetStatus)?;
        let frame: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(frame["version"], 1);
        assert!(matches!(
            decode_control::<ControlRequest>(&bytes)?,
            ControlRequest::GetStatus
        ));

        for version in [0, 2, 3] {
            let unsupported = serde_json::json!({
                "version": version,
                "message": {"cmd": "unknown_future"}
            });
            let raw = serde_json::to_vec(&unsupported)?;
            let err = decode_control::<ControlRequest>(&raw).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!("unsupported control IPC version {version} (expected 1)")
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn write_frame_enforces_bounds() {
        let mut sink = Vec::new();
        assert!(write_frame(&mut sink, &[]).await.is_err());
        assert!(
            write_frame(&mut sink, &vec![0u8; MAX_CONTROL_MSG + 1])
                .await
                .is_err()
        );
        assert!(sink.is_empty());
        write_frame(&mut sink, b"ok").await.unwrap();
        assert_eq!(&sink[..4], &2u32.to_le_bytes());
        assert_eq!(&sink[4..], b"ok");
    }

    #[tokio::test]
    async fn daemon_keeps_pairing_tls_until_explicit_commit() -> Result<()> {
        let state = AgentState::in_memory()?;
        let ctrl = ControlServerState::new(state.clone(), "desktop".into());
        let request = async |req| ctrl.handle_until(req, std::future::pending()).await;
        let ControlResponse::PairStarted {
            channel_id_hex,
            qr_uri,
            hello,
            ..
        } = request(ControlRequest::StartPair {
            replace: false,
            remote: None,
            skip_attestation: true,
        })
        .await
        else {
            bail!("pairing invitation not started");
        };
        assert!(matches!(
            request(ControlRequest::CommitPair {
                channel_id_hex: channel_id_hex.clone()
            })
            .await,
            ControlResponse::Error { .. }
        ));
        let now = unix_now();
        let qr = PairingQrUri::from_uri(&qr_uri)?;
        let (mut phone, server) = PhonePairing::start(&hello, &qr, now)?;
        let mut wrong_channel = server.clone();
        wrong_channel.channel_id[0] ^= 1;
        assert!(matches!(
            request(ControlRequest::ContinuePairing {
                channel_id_hex: channel_id_hex.clone(),
                server: wrong_channel
            })
            .await,
            ControlResponse::Error { .. }
        ));
        let ControlResponse::PairingContinued { finished } =
            request(ControlRequest::ContinuePairing {
                channel_id_hex: channel_id_hex.clone(),
                server: server.clone(),
            })
            .await
        else {
            bail!("pairing handshake not continued");
        };
        assert!(matches!(request(ControlRequest::ContinuePairing {
            channel_id_hex: channel_id_hex.clone(), server,
        }).await, ControlResponse::PairingContinued { finished: retry } if retry == finished));
        let phone_id = DeviceIdentityKeyPair::generate()?;
        phone.verify_finished(&finished, &phone_id.public_key()?, now)?;
        let accepted = phone.acknowledge(
            &finished,
            &phone_id,
            "phone".into(),
            vec![],
            None,
            vec![],
            unix_now(),
        )?;
        // Tampered outer-HMAC ACK yields PairFlightRejected without poisoning TLS.
        let mut tampered = accepted.ack.clone();
        *tampered.bytes.last_mut().unwrap() ^= 0x80;
        assert!(matches!(
            request(ControlRequest::VerifyPairAck {
                channel_id_hex: channel_id_hex.clone(),
                ack: tampered,
            })
            .await,
            ControlResponse::PairFlightRejected { .. }
        ));
        assert!(matches!(request(ControlRequest::VerifyPairAck {
            channel_id_hex: channel_id_hex.clone(), ack: accepted.ack,
        }).await, ControlResponse::PairAckVerified { phone_name, phone_fingerprint, .. }
            if phone_name == "phone" && phone_fingerprint == crate::pairing_flow::phone_identity_short_fp(&phone_id.public_key()?)));
        assert!(
            state.paired_phone().await.is_none(),
            "verification must not commit"
        );
        let ControlResponse::PairCommitted {
            pair_complete_bytes,
            replaced,
            ..
        } = request(ControlRequest::CommitPair { channel_id_hex }).await
        else {
            bail!("verified pairing not committed");
        };
        assert_eq!(replaced, ReplacedPairing::None);
        assert_eq!(
            state
                .paired_phone()
                .await
                .context("expected committed phone")?
                .psk,
            accepted.psk
        );
        let complete = PasshkeyEnvelope::from_bytes(&pair_complete_bytes)?;
        assert_eq!(complete.header.kind, EnvelopeKind::PairComplete);
        assert_eq!(
            phone.open_complete(&complete, unix_now())?.pairing_id,
            accepted.pairing_id
        );
        Ok(())
    }

    #[tokio::test]
    async fn start_pair_rejects_mismatched_or_unconfigured_wake_broker() -> Result<()> {
        let state = AgentState::in_memory()?;
        let invite = |broker| RelayOffer::new(broker, [1; 32]).unwrap();
        let no_relay = ControlServerState::new(state.clone(), "desktop".into());
        assert!(matches!(
            no_relay
                .handle_until(
                    ControlRequest::StartPair {
                        replace: false,
                        remote: Some(invite([9; 32])),
                        skip_attestation: true,
                    },
                    std::future::pending(),
                )
                .await,
            ControlResponse::Error { .. }
        ));

        let with_relay =
            ControlServerState::new(state, "desktop".into()).with_wake_broker_id([7; 32]);
        assert!(matches!(
            with_relay
                .handle_until(
                    ControlRequest::StartPair {
                        replace: false,
                        remote: Some(invite([9; 32])),
                        skip_attestation: true,
                    },
                    std::future::pending(),
                )
                .await,
            ControlResponse::Error { .. }
        ));
        assert!(matches!(
            with_relay
                .handle_until(
                    ControlRequest::StartPair {
                        replace: false,
                        remote: Some(invite([7; 32])),
                        skip_attestation: true,
                    },
                    std::future::pending(),
                )
                .await,
            ControlResponse::PairStarted { .. }
        ));
        Ok(())
    }

    #[tokio::test]
    async fn pairing_sessions_are_capped_and_abort_pair_drops_pending_immediately() -> Result<()> {
        let state = AgentState::in_memory()?;
        let ctrl = ControlServerState::new(state.clone(), "desktop".into());
        let request = async |req| ctrl.handle_until(req, std::future::pending()).await;

        let mut channels = Vec::new();
        for _ in 0..MAX_ACTIVE_PAIRING_SESSIONS {
            let ControlResponse::PairStarted {
                channel_id_hex,
                qr_uri,
                ..
            } = request(ControlRequest::StartPair {
                replace: false,
                remote: None,
                skip_attestation: true,
            })
            .await
            else {
                bail!("expected PairStarted");
            };
            assert!(format!("{qr_uri:?}").contains("REDACTED"));
            channels.push(channel_id_hex);
        }

        // 5th concurrent pairing session must be rejected.
        assert!(matches!(
            request(ControlRequest::StartPair {
                replace: false,
                remote: None,
                skip_attestation: true,
            })
            .await,
            ControlResponse::Error { .. }
        ));

        // Aborting one session immediately removes it and frees its slot.
        let aborted = channels.pop().unwrap();
        assert!(matches!(
            request(ControlRequest::AbortPair {
                channel_id_hex: aborted.clone(),
            })
            .await,
            ControlResponse::PairAborted
        ));
        assert!(matches!(
            request(ControlRequest::CommitPair {
                channel_id_hex: aborted,
            })
            .await,
            ControlResponse::Error { .. }
        ));
        assert!(matches!(
            request(ControlRequest::StartPair {
                replace: false,
                remote: None,
                skip_attestation: true,
            })
            .await,
            ControlResponse::PairStarted { .. }
        ));
        Ok(())
    }

    #[tokio::test]
    async fn record_grapheneos_timestamp_validates_bounds() -> Result<()> {
        let state = AgentState::in_memory()?;
        let ctrl = ControlServerState::new(state, "desktop".into());
        let req = async |timestamp| {
            ctrl.handle_until(
                ControlRequest::RecordGrapheneOsTimestamp { timestamp },
                std::future::pending(),
            )
            .await
        };
        assert!(matches!(
            req(GRAPHENEOS_MIN_TIMESTAMP - 1).await,
            ControlResponse::Error { .. }
        ));
        assert!(matches!(
            req(unix_now() + GRAPHENEOS_MAX_FUTURE_SKEW_SECS + 100).await,
            ControlResponse::Error { .. }
        ));
        let valid = unix_now().max(GRAPHENEOS_MIN_TIMESTAMP);
        assert!(matches!(
            req(valid).await,
            ControlResponse::GrapheneOsTimestampRecorded { min_timestamp } if min_timestamp == valid
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn slow_imports_do_not_starve_status_or_shutdown_and_timeouts_and_state_mismatch_work()
    -> Result<()> {
        use crate::state::PairedPhone;
        use crate::transport::{BoxFuture, Exchange, PhoneTransport};
        use passhkey_protocol::pairing::PairingPsk;
        use passhkey_protocol::types::KeyImportRequest;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct HangingTransport(Arc<AtomicUsize>);
        impl PhoneTransport for HangingTransport {
            fn name(&self) -> &'static str {
                "hang"
            }
            fn send_and_wait<'a>(
                &'a self,
                _: &'a PairedPhone,
                _: &'a PasshkeyEnvelope,
                _: [u8; 16],
                _: Exchange,
            ) -> BoxFuture<'a, Result<PasshkeyEnvelope>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(std::future::pending())
            }
            fn send_cancel<'a>(
                &'a self,
                _: &'a PairedPhone,
                _: &'a PasshkeyEnvelope,
            ) -> BoxFuture<'a, Result<()>> {
                Box::pin(async { Ok(()) })
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "pk_ctl_f2_{}",
            hex::encode(passhkey_crypto::random_bytes::<6>()?)
        ));
        let state_path = dir.join("state.json");
        let sock_path = dir.join("agent.sock.ctl");
        let state = AgentState::load_or_create_exclusive(state_path.clone())?;
        let pairing_id = [0x42; 16];
        state
            .commit_pairing(PairedPhone {
                pairing_id,
                phone_name: "pixel".into(),
                phone_id_pk: DeviceIdentityKeyPair::generate()?.public_key()?,
                psk: PairingPsk::from_bytes([0x11; 48]),
                wake: None,
                cached_keys: vec![],
                cached_keys_revision: 0,
            })
            .await?;

        let started = Arc::new(AtomicUsize::new(0));
        let coordinator = Arc::new(SignCoordinator::with_reachability_timeout(
            state.clone(),
            vec![Arc::new(HangingTransport(started.clone()))],
            Duration::from_secs(30),
            Duration::from_secs(30),
        ));
        let (shutdown_tx, _) = watch::channel(false);
        let ctrl = Arc::new(
            ControlServerState::new(state, "desktop".into())
                .with_coordinator(coordinator.clone())
                .with_shutdown(shutdown_tx),
        );
        let serve_path = sock_path.clone();
        let server = tokio::spawn(async move { serve_control(&serve_path, ctrl).await });
        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // State path mismatch fails loudly; matching path succeeds.
        assert!(
            probe_daemon_status(&sock_path, Some(&dir.join("other.json")))
                .await
                .is_err()
        );
        let status = probe_daemon_status(&sock_path, Some(&state_path))
            .await?
            .context("expected live daemon")?;
        assert_eq!(status.paired_phone.unwrap().phone_name, "pixel");

        // Launch 64 concurrent slow ImportKey calls: 32 block, 32 are rejected immediately.
        let mut tasks = Vec::new();
        for _ in 0..MAX_CONCURRENT_CONNECTIONS {
            let p = sock_path.clone();
            tasks.push(tokio::spawn(async move {
                call_control_timeout(
                    &p,
                    &ControlRequest::ImportKey {
                        pairing_id,
                        operation: KeyImportRequest::PrepareImport {
                            skip_attestation: true,
                            challenge: [0; 32],
                            public_blob: vec![1, 2, 3],
                        },
                    },
                    Duration::from_secs(10),
                )
                .await
            }));
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while started.load(Ordering::SeqCst) < MAX_CONCURRENT_SLOW_OPS {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;

        // GetStatus and Shutdown must still succeed promptly.
        assert!(matches!(
            call_control_timeout(
                &sock_path,
                &ControlRequest::GetStatus,
                Duration::from_secs(2)
            )
            .await?,
            ControlResponse::Status { .. }
        ));
        assert!(matches!(
            call_control_timeout(
                &sock_path,
                &ControlRequest::Shutdown,
                Duration::from_secs(2)
            )
            .await?,
            ControlResponse::ShuttingDown
        ));
        server.await??;
        coordinator.shutdown(Duration::from_millis(200)).await;
        let mut rejected_busy = 0usize;
        for t in tasks {
            if let Ok(Ok(ControlResponse::Error { message })) = t.await
                && message.contains("too many concurrent agent operations")
            {
                rejected_busy += 1;
            }
        }
        assert_eq!(
            rejected_busy,
            MAX_CONCURRENT_CONNECTIONS - MAX_CONCURRENT_SLOW_OPS
        );

        // Client-side timeout preserves tokio::time::error::Elapsed against a silent listener.
        let silent_path = dir.join("silent.ctl");
        let silent = tokio::net::UnixListener::bind(&silent_path)?;
        let accept_task = tokio::spawn(async move {
            let (_s, _) = silent.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let err = call_control_timeout(
            &silent_path,
            &ControlRequest::GetStatus,
            Duration::from_millis(80),
        )
        .await
        .err()
        .unwrap();
        assert!(err.chain().any(|c| c.is::<tokio::time::error::Elapsed>()));
        accept_task.abort();

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
