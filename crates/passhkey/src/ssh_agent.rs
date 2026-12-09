//! Cross-platform OpenSSH Agent protocol server (`draft-miller-ssh-agent` + `session-bind@openssh.com`):
//! - Unix domain socket on Linux/macOS (with `0600` permissions + peer PID/process lookup)
//! - Named pipe on Windows (`tokio::net::windows::named_pipe`)

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(unix)]
use anyhow::Context;
use anyhow::{Result, ensure};
use passhkey_crypto::keys::{ALG_RSA, rsa_signature_algorithm_for_flags};
use passhkey_crypto::ssh_request::{
    ParsedSignPayload, SessionBindProof, parse_session_bind_extension, parse_sign_payload,
    verify_session_bind,
};
use passhkey_crypto::ssh_wire::{SshReader, SshWriter};
use passhkey_protocol::types::{PublicKeySummary, SignRequestPayload, UnverifiedDesktopContext};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, info, warn};

use crate::transport::SignCoordinator;
use crate::util::{sanitize_log_str, sanitize_terminal_str_limited};

// OpenSSH agent message numbers
const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENT_SUCCESS: u8 = 6;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
const SSH_AGENTC_EXTENSION: u8 = 27;
const SSH_AGENT_EXTENSION_FAILURE: u8 = 28;

const MAX_AGENT_MSG_LEN: usize = 256 * 1024;
const MAX_SESSION_ID_LEN: usize = 128;
// Fits ssh-mldsa87-p384 and RSA-16384 host keys plus signatures with headroom.
const MAX_SESSION_BIND_EXT_LEN: usize = 32 * 1024;
const MAX_FORWARDING_BINDS: usize = 4;
const MAX_CONCURRENT_CONNECTIONS: usize = 64;
const MAX_FORWARDED_CONNECTIONS: usize = 16;
const MAX_CONCURRENT_SESSION_BIND_VERIFIES: usize = 8;
const MAX_IDENTITY_LABEL_CHARS: usize = 128;
const MAX_TARGET_HOST_LEN: usize = 255;
#[cfg(target_os = "linux")]
const MAX_PROC_CMDLINE_BYTES: usize = 64 * 1024;
#[cfg(target_os = "linux")]
const MAX_PROC_COMM_BYTES: usize = 256;
const CACHE_MISS_SYNC_COOLDOWN: Duration = Duration::from_secs(10);
const AGENT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const AGENT_FRAME_IO_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

struct AgentLimits {
    forwarded_conns: Arc<Semaphore>,
    session_bind_verifies: Semaphore,
    last_cache_miss_sync: Mutex<Option<(u64, Instant)>>,
}

impl Default for AgentLimits {
    fn default() -> Self {
        Self {
            forwarded_conns: Arc::new(Semaphore::new(MAX_FORWARDED_CONNECTIONS)),
            session_bind_verifies: Semaphore::new(MAX_CONCURRENT_SESSION_BIND_VERIFIES),
            last_cache_miss_sync: Mutex::new(None),
        }
    }
}

impl AgentLimits {
    fn allow_cache_miss_sync(&self, pairing_gen: u64, now: Instant) -> bool {
        let mut guard = self.last_cache_miss_sync.lock().unwrap();
        if let Some((prev_gen, prev_at)) = *guard
            && prev_gen == pairing_gen
            && now.saturating_duration_since(prev_at) < CACHE_MISS_SYNC_COOLDOWN
        {
            return false;
        }
        *guard = Some((pairing_gen, now));
        true
    }
}

#[derive(Debug, Default)]
struct ConnectionState {
    /// At most one verified non-forwarding (`is_forwarding == false`) `session-bind@openssh.com`
    /// proof binding this connection to a single destination SSH session.
    terminal_bind: Option<SessionBindProof>,
    /// Verified forwarding `session-bind@openssh.com` proofs (`is_forwarding == true`) observed on
    /// this connection so requests arriving via `ssh -A` always carry their jump-host chain.
    forwarding_binds: Vec<SessionBindProof>,
    /// Reserves one of `MAX_FORWARDED_CONNECTIONS` once a forwarding bind is seen so `ssh -A`
    /// cannot starve local `ssh` connections.
    forwarded_permit: Option<OwnedSemaphorePermit>,
    /// Set to `true` if a `session-bind@openssh.com` extension or bound-session invariant failed.
    /// All subsequent requests on this connection are rejected.
    session_bind_tainted: bool,
    peer_context: UnverifiedDesktopContext,
}

impl ConnectionState {
    fn has_session_id(&self, session_id: &[u8]) -> bool {
        self.terminal_bind
            .as_ref()
            .is_some_and(|b| b.session_id == session_id)
            || self
                .forwarding_binds
                .iter()
                .any(|b| b.session_id == session_id)
    }
}

struct ExtensionReply {
    frame: Vec<u8>,
    close: bool,
}

impl ExtensionReply {
    fn keep(frame: Vec<u8>) -> Self {
        Self {
            frame,
            close: false,
        }
    }

    fn close(frame: Vec<u8>) -> Self {
        Self { frame, close: true }
    }
}

#[cfg(unix)]
pub async fn serve_unix_socket(
    socket_path: &Path,
    hostname: String,
    coordinator: Arc<SignCoordinator>,
) -> Result<()> {
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    serve_unix_socket_with_shutdown(socket_path, hostname, coordinator, shutdown_rx).await
}

async fn wait_shutdown(shutdown_rx: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = shutdown_rx.wait_for(|&v| v).await;
}

/// Start the SSH agent server on a Unix domain socket, stopping cleanly when `shutdown_rx`
/// transitions to `true`.
#[cfg(unix)]
pub async fn serve_unix_socket_with_shutdown(
    socket_path: &Path,
    hostname: String,
    coordinator: Arc<SignCoordinator>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    crate::ipc_security::ensure_private_socket_dir(socket_path)?;
    crate::ipc_security::remove_stale_unix_socket(socket_path)?;

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("binding SSH agent socket at {}", socket_path.display()))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    info!(socket = %socket_path.display(), "passhkey SSH agent listening");

    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let limits = Arc::new(AgentLimits::default());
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
                warn!(
                    "transient SSH agent accept error: {}",
                    sanitize_log_str(&e.to_string())
                );
                drop(permit);
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        if let Err(e) = crate::ipc_security::verify_unix_peer_same_user(&stream) {
            warn!(
                "rejected unauthorized SSH agent client: {}",
                sanitize_log_str(&format!("{e:#}"))
            );
            continue;
        }
        let peer_context = inspect_unix_peer(&stream);
        let coord = Arc::clone(&coordinator);
        let conn_limits = Arc::clone(&limits);
        let host = hostname.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_connection_with_verifier(
                stream,
                host,
                peer_context,
                coord,
                conn_limits,
                None::<fn(&tokio::net::UnixStream) -> Result<()>>,
            )
            .await
            {
                debug!(
                    "SSH agent client connection closed: {}",
                    sanitize_log_str(&format!("{e:#}"))
                );
            }
        });
    }

    drop(listener);
    let _ = crate::ipc_security::remove_stale_unix_socket(socket_path);
    Ok(())
}

/// Start the SSH agent server on a Windows named pipe (`\\.\pipe\...`) with a current-user-only
/// DACL and per-connection client SID verification, stopping cleanly when `shutdown_rx`
/// transitions to `true`.
#[cfg(windows)]
pub async fn serve_windows_pipe_with_shutdown(
    pipe_path: &Path,
    hostname: String,
    coordinator: Arc<SignCoordinator>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let pipe_name = pipe_path.to_string_lossy().to_string();
    info!(pipe = %pipe_name, "passhkey SSH agent listening on Windows named pipe");

    let mut server =
        crate::ipc_security::windows_ipc::create_current_user_pipe_server(&pipe_name, true)?;
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let limits = Arc::new(AgentLimits::default());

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
            warn!(
                "transient SSH agent pipe accept error: {}",
                sanitize_log_str(&e.to_string())
            );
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
                warn!(
                    "failed creating next SSH agent pipe instance: {}",
                    sanitize_log_str(&format!("{e:#}"))
                );
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                crate::ipc_security::windows_ipc::create_current_user_pipe_server(
                    &pipe_name, false,
                )?
            }
        };
        let coord = Arc::clone(&coordinator);
        let conn_limits = Arc::clone(&limits);
        let host = hostname.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let peer_context = UnverifiedDesktopContext::default();
            // On Windows, `ImpersonateNamedPipeClient` requires at least one read from the pipe
            // before querying the client SID; verify after reading the first bounded frame.
            if let Err(e) = handle_connection_with_verifier(
                connected,
                host,
                peer_context,
                coord,
                conn_limits,
                Some(crate::ipc_security::windows_ipc::verify_windows_pipe_client_same_user),
            )
            .await
            {
                debug!(
                    "SSH agent pipe connection closed: {}",
                    sanitize_log_str(&format!("{e:#}"))
                );
            }
        });
    }

    drop(server);
    Ok(())
}

#[cfg(unix)]
fn inspect_unix_peer(stream: &tokio::net::UnixStream) -> UnverifiedDesktopContext {
    let pid = stream
        .peer_cred()
        .ok()
        .and_then(|c| c.pid())
        .map(|p| p as u32);
    let peer_process_name = pid.and_then(read_process_name);
    let target_host = pid.and_then(read_ssh_target_host);
    UnverifiedDesktopContext {
        peer_process_name,
        peer_pid: pid,
        target_host,
    }
}

#[cfg(target_os = "linux")]
fn read_process_name(pid: u32) -> Option<String> {
    use std::io::Read;

    let file = std::fs::File::open(format!("/proc/{pid}/comm")).ok()?;
    let mut raw = Vec::new();
    file.take(MAX_PROC_COMM_BYTES as u64)
        .read_to_end(&mut raw)
        .ok()?;
    let name = String::from_utf8_lossy(&raw).trim().to_string();
    (!name.is_empty()).then_some(name)
}

#[cfg(target_os = "linux")]
fn read_ssh_target_host(pid: u32) -> Option<String> {
    use std::io::Read;

    let file = std::fs::File::open(format!("/proc/{pid}/cmdline")).ok()?;
    let mut raw = Vec::new();
    file.take(MAX_PROC_CMDLINE_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() > MAX_PROC_CMDLINE_BYTES {
        return None;
    }
    let args = split_proc_cmdline(&raw);
    parse_ssh_target_host(&args)
}

/// Split a NUL-delimited `/proc/<pid>/cmdline`, stripping only the single trailing NUL so empty
/// argv elements (e.g. `ssh -l "" host cmd`) stay aligned with their preceding option flags.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn split_proc_cmdline(raw: &[u8]) -> Vec<String> {
    let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split(|&b| b == 0)
        .map(|slice| String::from_utf8_lossy(slice).into_owned())
        .collect()
}

#[cfg(all(unix, not(target_os = "linux")))]
fn read_process_name(_pid: u32) -> Option<String> {
    None
}

#[cfg(all(unix, not(target_os = "linux")))]
fn read_ssh_target_host(_pid: u32) -> Option<String> {
    None
}

/// Handle a single SSH agent client stream (transport-agnostic for Unix sockets, Windows pipes, and tests).
pub async fn handle_connection<S>(
    stream: S,
    hostname: String,
    peer_context: UnverifiedDesktopContext,
    coordinator: Arc<SignCoordinator>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_connection_with_verifier(
        stream,
        hostname,
        peer_context,
        coordinator,
        Arc::new(AgentLimits::default()),
        None::<fn(&S) -> Result<()>>,
    )
    .await
}

async fn read_agent_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    idle_timeout: Duration,
    frame_timeout: Duration,
) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match tokio::time::timeout(idle_timeout, stream.read(&mut len_buf[..1])).await {
        Ok(Ok(0)) => return Ok(None),
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => anyhow::bail!("SSH agent client idle timeout"),
    }
    tokio::time::timeout(frame_timeout, stream.read_exact(&mut len_buf[1..]))
        .await
        .map_err(|_| anyhow::anyhow!("SSH agent client header read timed out"))??;

    let msg_len = u32::from_be_bytes(len_buf) as usize;
    if msg_len == 0 || msg_len > MAX_AGENT_MSG_LEN {
        return Ok(Some(Vec::new()));
    }

    let mut body = vec![0u8; msg_len];
    tokio::time::timeout(frame_timeout, stream.read_exact(&mut body))
        .await
        .map_err(|_| anyhow::anyhow!("SSH agent client body read timed out"))??;
    Ok(Some(body))
}

async fn handle_connection_with_verifier<S>(
    mut stream: S,
    hostname: String,
    peer_context: UnverifiedDesktopContext,
    coordinator: Arc<SignCoordinator>,
    limits: Arc<AgentLimits>,
    mut verify_first_frame: Option<impl FnOnce(&S) -> Result<()>>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut conn = ConnectionState {
        peer_context,
        ..Default::default()
    };

    loop {
        let Some(body) =
            read_agent_frame(&mut stream, AGENT_IDLE_TIMEOUT, AGENT_FRAME_IO_TIMEOUT).await?
        else {
            return Ok(());
        };
        if body.is_empty() {
            send_frame(&mut stream, &[SSH_AGENT_FAILURE]).await?;
            return Ok(());
        }

        if let Some(verify) = verify_first_frame.take()
            && let Err(e) = verify(&stream)
        {
            warn!(
                "rejected unauthorized SSH agent client: {}",
                sanitize_log_str(&format!("{e:#}"))
            );
            return Ok(());
        }

        let msg_type = body[0];
        let payload = &body[1..];

        let mut close_after_reply = false;
        let reply = if conn.session_bind_tainted && msg_type != SSH_AGENTC_EXTENSION {
            warn!(
                msg_type,
                "rejecting SSH agent request on connection with failed session-bind@openssh.com"
            );
            vec![SSH_AGENT_FAILURE]
        } else {
            match msg_type {
                SSH_AGENTC_REQUEST_IDENTITIES => handle_list_identities(&coordinator).await,
                SSH_AGENTC_SIGN_REQUEST => {
                    match handle_sign_request_monitoring_disconnect(
                        &mut stream,
                        payload,
                        &hostname,
                        &mut conn,
                        &coordinator,
                        &limits,
                    )
                    .await
                    {
                        Some(r) => r,
                        None => return Ok(()),
                    }
                }
                SSH_AGENTC_EXTENSION => {
                    let ext = handle_extension(payload, &mut conn, &limits).await;
                    close_after_reply = ext.close;
                    ext.frame
                }
                other => {
                    debug!("unsupported SSH agent message type {other}");
                    vec![SSH_AGENT_FAILURE]
                }
            }
        };

        send_frame(&mut stream, &reply).await?;
        if close_after_reply {
            return Ok(());
        }
    }
}

async fn send_frame<S: AsyncWrite + Unpin>(stream: &mut S, body: &[u8]) -> Result<()> {
    let len = u32::try_from(body.len())
        .map_err(|_| anyhow::anyhow!("SSH agent response exceeds u32::MAX"))?
        .to_be_bytes();
    tokio::time::timeout(AGENT_FRAME_IO_TIMEOUT, async {
        stream.write_all(&len).await?;
        stream.write_all(body).await?;
        stream.flush().await?;
        Ok::<_, std::io::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("SSH agent frame write timed out"))??;
    Ok(())
}

/// Answer `SSH_AGENTC_REQUEST_IDENTITIES` silently from the active paired phone's cached keys.
/// Zero phone wake-up, zero biometric prompt. Empty if unpaired.
async fn handle_list_identities(coordinator: &SignCoordinator) -> Vec<u8> {
    let keys = coordinator.state().cached_keys().await;
    encode_identities_answer(&keys, passhkey_protocol::unix_now())
}

fn encode_identities_answer(keys: &[PublicKeySummary], now: u64) -> Vec<u8> {
    let mut entries: Vec<(&[u8], String)> = Vec::new();
    let mut total_len = 1usize + 4; // message type + nkeys
    let mut omitted = 0usize;

    for k in keys {
        let label = sanitize_terminal_str_limited(&k.label, MAX_IDENTITY_LABEL_CHARS);
        for cert in k.active_certificates(now) {
            let issuer = sanitize_terminal_str_limited(cert.issuer(), MAX_IDENTITY_LABEL_CHARS);
            let comment = format!("{label} (CA {issuer})");
            let entry_len = 8usize
                .saturating_add(cert.blob().len())
                .saturating_add(comment.len());
            if total_len.saturating_add(entry_len) <= MAX_AGENT_MSG_LEN {
                total_len += entry_len;
                entries.push((cert.blob(), comment));
            } else {
                omitted += 1;
            }
        }
        let entry_len = 8usize
            .saturating_add(k.ssh_public_key_blob.len())
            .saturating_add(label.len());
        if total_len.saturating_add(entry_len) <= MAX_AGENT_MSG_LEN {
            total_len += entry_len;
            entries.push((k.ssh_public_key_blob.as_slice(), label));
        } else {
            omitted += 1;
        }
    }
    if omitted > 0 {
        warn!(
            omitted,
            limit = MAX_AGENT_MSG_LEN,
            "omitted SSH agent identities exceeding maximum response size"
        );
    }

    let mut w = SshWriter::with_capacity(total_len);
    w.write_u8(SSH_AGENT_IDENTITIES_ANSWER);
    w.write_u32(entries.len() as u32);
    for (blob, comment) in entries {
        w.write_bytes(blob);
        w.write_str(&comment);
    }
    w.into_bytes()
}

async fn handle_extension(
    payload: &[u8],
    conn: &mut ConnectionState,
    limits: &AgentLimits,
) -> ExtensionReply {
    let mut r = SshReader::new(payload);
    let Ok(ext_name) = r.read_str() else {
        return ExtensionReply::keep(vec![SSH_AGENT_FAILURE]);
    };

    // Per draft-miller-ssh-agent: unknown extensions return SSH_AGENT_FAILURE (5);
    // supported extensions that fail return SSH_AGENT_EXTENSION_FAILURE (28).
    match ext_name {
        "query" => {
            if conn.session_bind_tainted || r.ensure_eof().is_err() {
                return ExtensionReply::keep(vec![SSH_AGENT_EXTENSION_FAILURE]);
            }
            let mut w = SshWriter::new();
            w.write_u8(SSH_AGENT_SUCCESS);
            w.write_str("session-bind@openssh.com");
            ExtensionReply::keep(w.into_bytes())
        }
        "session-bind@openssh.com" => {
            let rest = &payload[payload.len() - r.remaining()..];
            if conn.session_bind_tainted {
                return ExtensionReply::keep(vec![SSH_AGENT_EXTENSION_FAILURE]);
            }
            if rest.len() > MAX_SESSION_BIND_EXT_LEN {
                warn!(
                    len = rest.len(),
                    limit = MAX_SESSION_BIND_EXT_LEN,
                    "oversized session-bind@openssh.com payload — tainting connection"
                );
                conn.session_bind_tainted = true;
                return ExtensionReply::keep(vec![SSH_AGENT_EXTENSION_FAILURE]);
            }
            if conn.terminal_bind.is_some() {
                warn!(
                    "session-bind@openssh.com received after non-forwarding bind — tainting connection"
                );
                conn.session_bind_tainted = true;
                return ExtensionReply::keep(vec![SSH_AGENT_EXTENSION_FAILURE]);
            }
            let Ok(proof) = parse_session_bind_extension(rest) else {
                warn!("malformed session-bind@openssh.com payload — tainting connection");
                conn.session_bind_tainted = true;
                return ExtensionReply::keep(vec![SSH_AGENT_EXTENSION_FAILURE]);
            };
            if !(1..=MAX_SESSION_ID_LEN).contains(&proof.session_id.len()) {
                warn!(
                    len = proof.session_id.len(),
                    "invalid session-bind@openssh.com session_id length — tainting connection"
                );
                conn.session_bind_tainted = true;
                return ExtensionReply::keep(vec![SSH_AGENT_EXTENSION_FAILURE]);
            }
            if proof.is_forwarding_reported {
                // Never forward the local `ssh -A` jump-host alias as a downstream target hint.
                conn.peer_context.target_host = None;
                if conn.forwarded_permit.is_none() {
                    match Arc::clone(&limits.forwarded_conns).try_acquire_owned() {
                        Ok(permit) => conn.forwarded_permit = Some(permit),
                        Err(_) => {
                            warn!(
                                limit = MAX_FORWARDED_CONNECTIONS,
                                "forwarded SSH agent connection limit exceeded — closing connection"
                            );
                            conn.session_bind_tainted = true;
                            return ExtensionReply::close(vec![SSH_AGENT_EXTENSION_FAILURE]);
                        }
                    }
                }
                if conn.forwarding_binds.len() >= MAX_FORWARDING_BINDS {
                    warn!(
                        limit = MAX_FORWARDING_BINDS,
                        "session-bind forwarding limit exceeded — tainting connection"
                    );
                    conn.session_bind_tainted = true;
                    return ExtensionReply::keep(vec![SSH_AGENT_EXTENSION_FAILURE]);
                }
            }
            if conn.has_session_id(&proof.session_id) {
                warn!("duplicate session-bind@openssh.com session_id — tainting connection");
                conn.session_bind_tainted = true;
                return ExtensionReply::keep(vec![SSH_AGENT_EXTENSION_FAILURE]);
            }

            // Verify host key signature off the async runtime with bounded concurrency; the phone
            // independently re-verifies the raw proof against the signed userauth bytes.
            let Ok(_verify_permit) = limits.session_bind_verifies.acquire().await else {
                conn.session_bind_tainted = true;
                return ExtensionReply::keep(vec![SSH_AGENT_EXTENSION_FAILURE]);
            };
            let verified = tokio::task::spawn_blocking(move || {
                verify_session_bind(&proof, &proof.session_id, None).map(|_| proof)
            })
            .await;
            let proof = match verified {
                Ok(Ok(proof)) => proof,
                Ok(Err(e)) => {
                    warn!(
                        "session-bind@openssh.com verification failed — tainting connection: {}",
                        sanitize_log_str(&e.to_string())
                    );
                    conn.session_bind_tainted = true;
                    return ExtensionReply::keep(vec![SSH_AGENT_EXTENSION_FAILURE]);
                }
                Err(_) => {
                    warn!(
                        "session-bind@openssh.com verification task failed — tainting connection"
                    );
                    conn.session_bind_tainted = true;
                    return ExtensionReply::keep(vec![SSH_AGENT_EXTENSION_FAILURE]);
                }
            };

            if proof.is_forwarding_reported {
                conn.forwarding_binds.push(proof);
            } else {
                conn.terminal_bind = Some(proof);
            }
            ExtensionReply::keep(vec![SSH_AGENT_SUCCESS])
        }
        other => {
            debug!(
                "unsupported SSH agent extension: {}",
                sanitize_log_str(other)
            );
            ExtensionReply::keep(vec![SSH_AGENT_FAILURE])
        }
    }
}

/// Execute an `SSH_AGENTC_SIGN_REQUEST` while concurrently monitoring the client stream for
/// disconnect (`EOF` / error) or unexpected pipelined bytes. If the local SSH client disconnects
/// (e.g., user hits `Ctrl-C`), triggers `cancel_tx` so `SignCoordinator` cleanly exits its wait
/// loop and broadcasts an authenticated `CancelRequest` to the phone.
///
/// Returns `Some(reply)` when the client stayed connected, or `None` if the connection ended.
async fn handle_sign_request_monitoring_disconnect<S: AsyncRead + Unpin>(
    stream: &mut S,
    payload: &[u8],
    hostname: &str,
    conn: &mut ConnectionState,
    coordinator: &SignCoordinator,
    limits: &AgentLimits,
) -> Option<Vec<u8>> {
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let sign_fut = handle_sign_request(payload, hostname, conn, coordinator, limits, cancel_rx);
    tokio::pin!(sign_fut);

    let mut cancel_tx = Some(cancel_tx);
    let mut probe = [0u8; 1];

    let reply = loop {
        tokio::select! {
            r = &mut sign_fut => break r,
            read_res = stream.read(&mut probe), if cancel_tx.is_some() => {
                match read_res {
                    Ok(0) => {
                        debug!("SSH agent client disconnected (EOF) while awaiting phone approval");
                    }
                    Ok(_) => {
                        warn!("SSH agent client sent unexpected bytes during in-flight sign request — cancelling");
                    }
                    Err(e) => {
                        debug!(
                            "SSH agent client stream error during in-flight sign request: {}",
                            sanitize_log_str(&e.to_string())
                        );
                    }
                }
                if let Some(tx) = cancel_tx.take() {
                    let _ = tx.send(());
                }
            }
        }
    };

    cancel_tx.map(|_| reply)
}

fn validate_sign_request_flags(key_blob: &[u8], flags: u32) -> Result<()> {
    let mut kr = SshReader::new(key_blob);
    let alg = kr.read_str()?;
    if alg == ALG_RSA || alg == "ssh-rsa-cert-v01@openssh.com" {
        rsa_signature_algorithm_for_flags(flags)?;
    } else {
        ensure!(
            flags == 0,
            "unexpected agent sign flags 0x{flags:x} for {alg}"
        );
    }
    Ok(())
}

async fn handle_sign_request(
    payload: &[u8],
    hostname: &str,
    conn: &mut ConnectionState,
    coordinator: &SignCoordinator,
    limits: &AgentLimits,
    cancel_rx: tokio::sync::oneshot::Receiver<()>,
) -> Vec<u8> {
    if conn.session_bind_tainted {
        warn!(
            "rejecting SSH_AGENTC_SIGN_REQUEST on connection with failed session-bind@openssh.com"
        );
        return vec![SSH_AGENT_FAILURE];
    }

    let mut r = SshReader::new(payload);
    let Ok(key_blob) = r.read_bytes() else {
        return vec![SSH_AGENT_FAILURE];
    };
    let Ok(data) = r.read_bytes() else {
        return vec![SSH_AGENT_FAILURE];
    };
    let Ok(flags) = r.read_u32() else {
        return vec![SSH_AGENT_FAILURE];
    };
    if r.ensure_eof().is_err() {
        return vec![SSH_AGENT_FAILURE];
    }

    if let Err(e) = validate_sign_request_flags(key_blob, flags) {
        warn!(
            "rejecting invalid SSH agent sign flags before waking phone: {}",
            sanitize_log_str(&e.to_string())
        );
        return vec![SSH_AGENT_FAILURE];
    }

    // Parse payload early so we can attach matching session-bind proof if present
    // (and fail closed on unrecognized payloads without waking the phone).
    let parsed = match parse_sign_payload(data) {
        Ok(p) => p,
        Err(e) => {
            warn!(
                "rejecting unrecognized SSH sign payload: {}",
                sanitize_log_str(&e.to_string())
            );
            return vec![SSH_AGENT_FAILURE];
        }
    };

    let is_forwarded = !conn.forwarding_binds.is_empty();
    let session_bind = match &parsed {
        ParsedSignPayload::UserAuth(ua) => {
            if !(1..=MAX_SESSION_ID_LEN).contains(&ua.session_id.len()) {
                warn!(
                    len = ua.session_id.len(),
                    "rejecting SSH userauth with invalid session_id length"
                );
                return vec![SSH_AGENT_FAILURE];
            }
            if is_forwarded && ua.hostbound_server_key_blob.is_none() {
                // Reject locally so a compromised jump host cannot trigger a silent FCM wake;
                // the phone unconditionally rejects non-hostbound publickey over ssh -A.
                warn!("rejecting non-hostbound publickey sign request over forwarded SSH agent");
                return vec![SSH_AGENT_FAILURE];
            }
            if conn
                .forwarding_binds
                .iter()
                .any(|b| b.session_id == ua.session_id)
            {
                warn!("rejecting userauth targeting a forwarding-hop session_id");
                return vec![SSH_AGENT_FAILURE];
            }
            if let Some(proof) = &conn.terminal_bind {
                if proof.session_id != ua.session_id {
                    warn!(
                        "session-bind lookup miss on bound connection — refusing downgrade to unverified login"
                    );
                    return vec![SSH_AGENT_FAILURE];
                }
                if let Some(hb_key) = &ua.hostbound_server_key_blob
                    && hb_key.as_slice() != proof.host_key_blob.as_slice()
                {
                    warn!("session-bind host key does not match hostbound userauth payload");
                    return vec![SSH_AGENT_FAILURE];
                }
                Some(proof.clone())
            } else {
                // Either no session-bind was sent, or only forwarding-hop session-binds exist on
                // this forwarded socket (e.g. jump host running an older OpenSSH client).
                None
            }
        }
        ParsedSignPayload::SshSig(_) => {
            if conn.terminal_bind.is_some() {
                warn!(
                    "rejecting SSHSIG request after non-forwarding session-bind@openssh.com — tainting connection"
                );
                conn.session_bind_tainted = true;
                return vec![SSH_AGENT_FAILURE];
            }
            None
        }
    };

    let pairing_gen = coordinator.state().current_pairing_gen();
    if let Some(phone) = coordinator.state().paired_phone().await {
        let now = passhkey_protocol::unix_now();
        if !phone
            .cached_keys
            .iter()
            .any(|k| k.matches_identity(key_blob, now))
            && !limits.allow_cache_miss_sync(pairing_gen, Instant::now())
        {
            warn!("rate-limiting SSH agent cache-miss key sync for unknown key");
            return vec![SSH_AGENT_FAILURE];
        }
    }

    let mut unverified_context = conn.peer_context.clone();
    if is_forwarded
        || session_bind
            .as_ref()
            .is_some_and(|b| b.is_forwarding_reported)
    {
        unverified_context.target_host = None;
    }

    let sign_req = SignRequestPayload {
        key_blob: key_blob.to_vec(),
        ssh_data: data.to_vec(),
        flags,
        session_bind,
        forwarding_binds: conn.forwarding_binds.clone(),
        desktop_hostname: hostname.to_string(),
        unverified_context,
    };

    match coordinator
        .request_signature_cancellable(sign_req, Some(cancel_rx))
        .await
    {
        Ok(sig_blob) => {
            let mut w = SshWriter::new();
            w.write_u8(SSH_AGENT_SIGN_RESPONSE);
            w.write_bytes(&sig_blob);
            w.into_bytes()
        }
        Err(e) => {
            warn!(
                "SSH sign request failed: {}",
                sanitize_log_str(&format!("{e:#}"))
            );
            vec![SSH_AGENT_FAILURE]
        }
    }
}

/// Extract the unverified target host alias from an OpenSSH `ssh` command line (e.g., `atlas`
/// from `ssh -p 2222 jmgao@atlas` or `ssh ssh://jmgao@atlas:2222`).
///
/// The mobile app NEVER trusts this alias blindly — it cross-checks `(target_host, verified_host_key)`
/// against its own local `known_hosts` database (TOFU + mismatch detection).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_ssh_target_host(args: &[String]) -> Option<String> {
    let bin = Path::new(args.first()?).file_name()?.to_str()?;
    if bin != "ssh" && !bin.ends_with("-ssh") {
        return None;
    }

    // OpenSSH `ssh(1)` options that take a separate argument.
    const OPTS_WITH_ARG: &[char] = &[
        'B', 'b', 'c', 'D', 'E', 'e', 'F', 'I', 'i', 'J', 'L', 'l', 'm', 'O', 'o', 'P', 'p', 'Q',
        'R', 'S', 'W', 'w',
    ];

    let mut i = 1usize;
    let mut after_double_dash = false;
    while i < args.len() {
        let arg = &args[i];
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !after_double_dash && arg.starts_with('-') && arg.len() > 1 {
            // If an option-taking flag is the last char in a cluster (e.g. `-p` or `-vp`),
            // its argument is the next argv element; otherwise it's attached (e.g. `-p2222`).
            let mut chars = arg[1..].chars();
            let consumes_next =
                chars.any(|ch| OPTS_WITH_ARG.contains(&ch)) && chars.next().is_none();
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        return normalize_ssh_destination(arg);
    }
    None
}

fn normalize_ssh_destination(dest: &str) -> Option<String> {
    let trimmed = dest.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = trimmed.strip_prefix("ssh://").unwrap_or(trimmed);
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or(host_port)
    } else if host_port.matches(':').count() == 1 {
        host_port.split(':').next().unwrap_or(host_port)
    } else {
        host_port
    };
    let clean = host.trim();
    if clean.is_empty() || clean.len() > MAX_TARGET_HOST_LEN {
        None
    } else {
        Some(clean.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn extracts_target_host_from_common_ssh_invocations() {
        assert_eq!(
            parse_ssh_target_host(&s(&["ssh", "jmgao@atlas"])).as_deref(),
            Some("atlas")
        );
        assert_eq!(
            parse_ssh_target_host(&s(&[
                "/usr/bin/ssh",
                "-v4A",
                "-p",
                "2222",
                "-o",
                "SendEnv=LANG",
                "-i",
                "~/.ssh/id",
                "prod.example.com",
                "uptime"
            ]))
            .as_deref(),
            Some("prod.example.com")
        );
        assert_eq!(
            parse_ssh_target_host(&s(&["ssh", "-p2222", "ssh://git@github.com:22/org/repo"]))
                .as_deref(),
            Some("github.com")
        );
        assert_eq!(
            parse_ssh_target_host(&s(&["ssh", "--", "user@[2001:db8::1]:2222"])).as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(
            parse_ssh_target_host(&s(&["ssh-keygen", "-Y", "sign"])),
            None
        );
    }

    #[test]
    fn validates_sign_request_flags_before_waking_phone() {
        use passhkey_crypto::keys::{SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512};

        let key_blob_for = |alg: &str| {
            let mut w = SshWriter::new();
            w.write_str(alg);
            w.into_bytes()
        };

        for rsa_alg in ["ssh-rsa", "ssh-rsa-cert-v01@openssh.com"] {
            let blob = key_blob_for(rsa_alg);
            assert!(validate_sign_request_flags(&blob, SSH_AGENT_RSA_SHA2_256).is_ok());
            assert!(validate_sign_request_flags(&blob, SSH_AGENT_RSA_SHA2_512).is_ok());
            assert!(validate_sign_request_flags(&blob, 0).is_err());
            assert!(
                validate_sign_request_flags(&blob, SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512)
                    .is_err()
            );
            assert!(validate_sign_request_flags(&blob, 0x08).is_err());
            assert!(validate_sign_request_flags(&blob, SSH_AGENT_RSA_SHA2_512 | 0x10).is_err());
        }

        for other_alg in [
            "ssh-ed25519",
            "ssh-ed25519-cert-v01@openssh.com",
            "ecdsa-sha2-nistp384",
            "ssh-mldsa44-ed25519",
        ] {
            let blob = key_blob_for(other_alg);
            assert!(validate_sign_request_flags(&blob, 0).is_ok());
            assert!(validate_sign_request_flags(&blob, SSH_AGENT_RSA_SHA2_256).is_err());
            assert!(validate_sign_request_flags(&blob, SSH_AGENT_RSA_SHA2_512).is_err());
            assert!(validate_sign_request_flags(&blob, 1).is_err());
        }
    }

    #[tokio::test]
    async fn partial_agent_frame_times_out_cleanly() {
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&[0, 0]).await.unwrap();
        let err = read_agent_frame(
            &mut server,
            Duration::from_millis(50),
            Duration::from_millis(30),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err:#}");
    }

    #[test]
    fn split_proc_cmdline_preserves_empty_argv_elements() {
        let args = split_proc_cmdline(b"ssh\0-l\0\0host.example\0secret_cmd\0");
        assert_eq!(args, ["ssh", "-l", "", "host.example", "secret_cmd"]);
        assert_eq!(
            parse_ssh_target_host(&args).as_deref(),
            Some("host.example")
        );

        let trailing_empty = split_proc_cmdline(b"ssh\0-l\0\0");
        assert_eq!(trailing_empty, ["ssh", "-l", ""]);
        assert_eq!(parse_ssh_target_host(&trailing_empty), None);

        assert!(split_proc_cmdline(b"").is_empty());
        assert!(split_proc_cmdline(b"\0").is_empty());
    }

    #[test]
    fn encode_identities_answer_sanitizes_labels_and_caps_total_size() {
        use passhkey_crypto::keys::{
            BiometricAuthPolicy, HardwareSecurityLevel, ProtectionTier, SoftwareKeyPair,
            SshKeyAlgorithm,
        };

        let pk = SoftwareKeyPair::Ed25519 {
            ed25519_seed: [5; 32],
        }
        .public_key()
        .unwrap();
        let make_key = |label: String, blob: Vec<u8>| PublicKeySummary {
            key_id: "k".into(),
            label,
            algorithm: SshKeyAlgorithm::Ed25519,
            fingerprint_sha256: pk.fingerprint_sha256(),
            ssh_public_key_blob: blob,
            certificates: Vec::new(),
            protection_tier: ProtectionTier::HardwareSigningKey,
            security_level: HardwareSecurityLevel::Tee,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        };

        let dirty = make_key(
            format!("work\nssh-ed25519 AAAA\x1b[31m\u{202E}{}", "x".repeat(300)),
            pk.to_ssh_blob(),
        );
        let encoded = encode_identities_answer(&[dirty], 1_700_000_000);
        let mut r = SshReader::new(&encoded);
        assert_eq!(r.read_u8().unwrap(), SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(r.read_u32().unwrap(), 1);
        assert_eq!(r.read_bytes().unwrap(), pk.to_ssh_blob());
        let comment = r.read_str().unwrap();
        assert!(
            !comment.contains('\n') && !comment.contains('\x1b') && !comment.contains('\u{202E}')
        );
        assert_eq!(comment.chars().count(), MAX_IDENTITY_LABEL_CHARS);

        // Many huge blobs cannot push the answer above MAX_AGENT_MSG_LEN.
        let many: Vec<_> = (0..40)
            .map(|i| make_key(format!("key-{i}"), vec![0xAA; 16 * 1024]))
            .collect();
        let capped = encode_identities_answer(&many, 1_700_000_000);
        assert!(capped.len() <= MAX_AGENT_MSG_LEN);
        let mut r = SshReader::new(&capped);
        assert_eq!(r.read_u8().unwrap(), SSH_AGENT_IDENTITIES_ANSWER);
        let count = r.read_u32().unwrap();
        assert!(count > 0 && count < 40);
        for _ in 0..count {
            let _ = r.read_bytes().unwrap();
            let _ = r.read_str().unwrap();
        }
        r.ensure_eof().unwrap();
    }

    fn session_bind_payload(
        host_kp: &passhkey_crypto::keys::SoftwareKeyPair,
        session_id: &[u8],
        is_forwarding: bool,
    ) -> Vec<u8> {
        let host_pk = host_kp.public_key().unwrap();
        let sig = host_kp.sign_ssh(session_id).unwrap();
        let mut w = SshWriter::new();
        w.write_str("session-bind@openssh.com");
        w.write_bytes(&host_pk.to_ssh_blob());
        w.write_bytes(session_id);
        w.write_bytes(&sig);
        w.write_u8(u8::from(is_forwarding));
        w.into_bytes()
    }

    #[tokio::test]
    async fn session_bind_state_machine_limits_and_extension_error_codes() {
        use passhkey_crypto::keys::{SoftwareKeyPair, SshKeyAlgorithm};

        let host_a = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let host_b = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
        let limits = AgentLimits::default();

        // Unknown extension -> SSH_AGENT_FAILURE (5); does not taint.
        let mut conn = ConnectionState::default();
        let mut unknown = SshWriter::new();
        unknown.write_str("unknown\x1b[31m@example.com");
        let resp = handle_extension(&unknown.into_bytes(), &mut conn, &limits).await;
        assert_eq!(resp.frame, [SSH_AGENT_FAILURE]);
        assert!(!conn.session_bind_tainted);

        // Oversized session-bind payload -> SSH_AGENT_EXTENSION_FAILURE (28) and taints.
        let mut huge = SshWriter::new();
        huge.write_str("session-bind@openssh.com");
        huge.write_raw(&vec![0u8; MAX_SESSION_BIND_EXT_LEN + 1]);
        let resp = handle_extension(&huge.into_bytes(), &mut conn, &limits).await;
        assert_eq!(resp.frame, [SSH_AGENT_EXTENSION_FAILURE]);
        assert!(conn.session_bind_tainted);

        // Subsequent valid session-bind on tainted connection is rejected immediately.
        let resp = handle_extension(
            &session_bind_payload(&host_a, b"sid-after-taint", false),
            &mut conn,
            &limits,
        )
        .await;
        assert_eq!(resp.frame, [SSH_AGENT_EXTENSION_FAILURE]);
        assert!(conn.terminal_bind.is_none());

        // Empty and >128-byte session_id are rejected with 28 and taint.
        for bad_sid in [Vec::new(), vec![b'x'; MAX_SESSION_ID_LEN + 1]] {
            let mut c = ConnectionState::default();
            let r = handle_extension(
                &session_bind_payload(&host_a, &bad_sid, false),
                &mut c,
                &limits,
            )
            .await;
            assert_eq!(r.frame, [SSH_AGENT_EXTENSION_FAILURE]);
            assert!(c.session_bind_tainted);
        }

        // Duplicate session_id (forwarding -> forwarding with different host, or forwarding -> terminal).
        let mut c = ConnectionState {
            peer_context: UnverifiedDesktopContext {
                target_host: Some("bastion.example".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            handle_extension(
                &session_bind_payload(&host_a, b"sid-1", true),
                &mut c,
                &limits
            )
            .await
            .frame,
            [SSH_AGENT_SUCCESS]
        );
        assert!(c.peer_context.target_host.is_none());
        assert!(c.terminal_bind.is_none());
        assert_eq!(
            handle_extension(
                &session_bind_payload(&host_b, b"sid-1", false),
                &mut c,
                &limits
            )
            .await
            .frame,
            [SSH_AGENT_EXTENSION_FAILURE]
        );
        assert!(c.session_bind_tainted);
        // Release the tainted forwarded connection's permit before testing the full cap.
        drop(c);

        // Any bind after a terminal (fwd=false) bind is rejected and taints (including re-sending as fwd=true).
        let mut c = ConnectionState::default();
        assert_eq!(
            handle_extension(
                &session_bind_payload(&host_a, b"sid-t", false),
                &mut c,
                &limits
            )
            .await
            .frame,
            [SSH_AGENT_SUCCESS]
        );
        assert_eq!(
            handle_extension(
                &session_bind_payload(&host_a, b"sid-t", true),
                &mut c,
                &limits
            )
            .await
            .frame,
            [SSH_AGENT_EXTENSION_FAILURE]
        );
        assert!(c.session_bind_tainted);

        // Forwarded connection cap reserves the remaining slots for local connections and closes #17.
        let mut held = Vec::new();
        for i in 0..MAX_FORWARDED_CONNECTIONS {
            let mut fc = ConnectionState::default();
            let sid = format!("fwd-{i}");
            let r = handle_extension(
                &session_bind_payload(&host_a, sid.as_bytes(), true),
                &mut fc,
                &limits,
            )
            .await;
            assert_eq!(r.frame, [SSH_AGENT_SUCCESS]);
            assert!(!r.close);
            held.push(fc);
        }
        let mut overflow = ConnectionState::default();
        let r = handle_extension(
            &session_bind_payload(&host_a, b"fwd-overflow", true),
            &mut overflow,
            &limits,
        )
        .await;
        assert_eq!(r.frame, [SSH_AGENT_EXTENSION_FAILURE]);
        assert!(r.close);
        // A local non-forwarding bind still succeeds while forwarded slots are full.
        let mut local = ConnectionState::default();
        let r = handle_extension(
            &session_bind_payload(&host_b, b"local-sid", false),
            &mut local,
            &limits,
        )
        .await;
        assert_eq!(r.frame, [SSH_AGENT_SUCCESS]);
        assert!(!r.close);
        drop(held);
    }

    #[tokio::test]
    async fn sign_request_rejects_sshsig_after_terminal_bind_and_non_hostbound_forwarded() {
        use crate::state::{AgentState, PairedPhone};
        use passhkey_crypto::identity::DeviceIdentityKeyPair;
        use passhkey_crypto::keys::{SoftwareKeyPair, SshKeyAlgorithm};
        use passhkey_protocol::pairing::PairingPsk;

        let state = AgentState::in_memory().unwrap();
        let phone_id = DeviceIdentityKeyPair::generate().unwrap();
        state
            .commit_pairing(PairedPhone {
                pairing_id: [1; 16],
                phone_name: "pixel".into(),
                phone_id_pk: phone_id.public_key().unwrap(),
                psk: PairingPsk::from_bytes([2; 48]),
                wake: None,
                cached_keys: Vec::new(),
                cached_keys_revision: 0,
            })
            .await
            .unwrap();
        let coord = SignCoordinator::new(state, vec![], Duration::from_secs(1));
        let limits = AgentLimits::default();
        let user_pk = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519)
            .unwrap()
            .public_key()
            .unwrap();
        let host_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();

        let sign_frame = |tbs: &[u8]| {
            let mut w = SshWriter::new();
            w.write_bytes(&user_pk.to_ssh_blob());
            w.write_bytes(tbs);
            w.write_u32(0);
            w.into_bytes()
        };

        // SSHSIG after terminal bind fails and taints the connection.
        let mut conn = ConnectionState::default();
        assert_eq!(
            handle_extension(
                &session_bind_payload(&host_kp, b"sid-1", false),
                &mut conn,
                &limits
            )
            .await
            .frame,
            [SSH_AGENT_SUCCESS]
        );
        let mut sshsig = SshWriter::new();
        sshsig.write_raw(b"SSHSIG");
        sshsig.write_str("git");
        sshsig.write_bytes(&[]);
        sshsig.write_str("sha256");
        sshsig.write_bytes(&[0u8; 32]);
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let resp = handle_sign_request(
            &sign_frame(&sshsig.into_bytes()),
            "atlas",
            &mut conn,
            &coord,
            &limits,
            rx,
        )
        .await;
        assert_eq!(resp, [SSH_AGENT_FAILURE]);
        assert!(conn.session_bind_tainted);
        // Rejected before touching the cache-miss sync limiter.
        assert!(limits.last_cache_miss_sync.lock().unwrap().is_none());

        // Non-hostbound publickey over ssh -A fails locally before touching cache-miss/transport.
        let mut fwd = ConnectionState::default();
        assert_eq!(
            handle_extension(
                &session_bind_payload(&host_kp, b"jump-sid", true),
                &mut fwd,
                &limits
            )
            .await
            .frame,
            [SSH_AGENT_SUCCESS]
        );
        let mut plain_ua = SshWriter::new();
        plain_ua.write_bytes(b"target-sid");
        plain_ua.write_u8(50);
        plain_ua.write_str("alice");
        plain_ua.write_str("ssh-connection");
        plain_ua.write_str("publickey");
        plain_ua.write_bool(true);
        plain_ua.write_str(user_pk.algorithm_name());
        plain_ua.write_bytes(&user_pk.to_ssh_blob());
        let (_tx, rx) = tokio::sync::oneshot::channel();
        assert_eq!(
            handle_sign_request(
                &sign_frame(&plain_ua.into_bytes()),
                "atlas",
                &mut fwd,
                &coord,
                &limits,
                rx,
            )
            .await,
            [SSH_AGENT_FAILURE]
        );
        assert!(limits.last_cache_miss_sync.lock().unwrap().is_none());

        // Hostbound userauth targeting the forwarding hop's own session_id is also rejected locally.
        let mut hop_ua = SshWriter::new();
        hop_ua.write_bytes(b"jump-sid");
        hop_ua.write_u8(50);
        hop_ua.write_str("alice");
        hop_ua.write_str("ssh-connection");
        hop_ua.write_str("publickey-hostbound-v00@openssh.com");
        hop_ua.write_bool(true);
        hop_ua.write_str(user_pk.algorithm_name());
        hop_ua.write_bytes(&user_pk.to_ssh_blob());
        hop_ua.write_bytes(&host_kp.public_key().unwrap().to_ssh_blob());
        let (_tx, rx) = tokio::sync::oneshot::channel();
        assert_eq!(
            handle_sign_request(
                &sign_frame(&hop_ua.into_bytes()),
                "atlas",
                &mut fwd,
                &coord,
                &limits,
                rx,
            )
            .await,
            [SSH_AGENT_FAILURE]
        );
        assert!(limits.last_cache_miss_sync.lock().unwrap().is_none());

        // Cache-miss sync rate limiter allows first, blocks within cooldown, resets on new pairing_gen.
        let t0 = Instant::now();
        assert!(limits.allow_cache_miss_sync(1, t0));
        assert!(!limits.allow_cache_miss_sync(1, t0 + Duration::from_secs(1)));
        assert!(limits.allow_cache_miss_sync(1, t0 + CACHE_MISS_SYNC_COOLDOWN));
        assert!(limits.allow_cache_miss_sync(2, t0 + CACHE_MISS_SYNC_COOLDOWN));
    }
}
