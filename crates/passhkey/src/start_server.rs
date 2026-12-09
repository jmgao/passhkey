//! Agent lifecycle helpers: detached start (`start-agent`, including `-q` for OpenSSH
//! `Match exec`), graceful stop (`kill-agent`), and stop-then-start (`restart-agent`).

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use crate::control_ipc::{
    ControlRequest, ControlResponse, call_control, control_socket_path, is_daemon_not_running_error,
};

const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_STOP_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_RPC_TIMEOUT: Duration = Duration::from_secs(2);
const GRACEFUL_STOP_WINDOW: Duration = Duration::from_secs(3);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartOutcome {
    AlreadyRunning,
    Started,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartOutcome {
    Restarted,
    Started,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopOutcome {
    Stopped,
    NotRunning,
}

/// Returns `true` if a Passhkey SSH agent owned by the current user is actively accepting
/// connections on `socket_path`.
#[cfg(unix)]
pub fn is_agent_listening(socket_path: &Path) -> bool {
    crate::ipc_security::connect_unix_socket_timeout(
        socket_path,
        crate::ipc_security::UNIX_SOCKET_PROBE_TIMEOUT,
    )
    .ok()
    .is_some_and(|stream| crate::ipc_security::verify_std_unix_peer_same_user(&stream).is_ok())
}

/// Returns `true` if a Passhkey SSH agent owned by the current user is actively serving
/// the Windows named pipe.
#[cfg(windows)]
pub fn is_agent_listening(socket_path: &Path) -> bool {
    use crate::ipc_security::windows_ipc::{SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT};
    use std::os::windows::fs::OpenOptionsExt;

    if crate::config::validate_windows_pipe_path(socket_path).is_err() {
        return false;
    }

    const ERROR_PIPE_BUSY: i32 = 231;
    for attempt in 0..6 {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(socket_path)
        {
            Ok(file) => {
                return crate::ipc_security::windows_ipc::verify_windows_file_owner(&file).is_ok();
            }
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempt < 5 => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return false,
        }
    }
    false
}

/// Ensure the Passhkey SSH agent is running and accepting connections on `socket_path`.
///
/// - Fast path: if already listening, returns immediately with [`StartOutcome::AlreadyRunning`].
/// - Cold-start path: spawns a detached `passhkey agent` process (forwarding `--config` / `--state`
///   if provided) and waits until `socket_path` and its control socket/pipe are accepting connections.
pub fn start_server(
    socket_path: &Path,
    config_arg: Option<&Path>,
    state_arg: Option<&Path>,
) -> Result<StartOutcome> {
    start_server_with_options(socket_path, config_arg, state_arg, LaunchOptions::default())
}

#[derive(Default)]
pub struct LaunchOptions {
    /// An explicit sync is already about to refresh the keys.
    pub skip_startup_sync: bool,
}

pub fn start_server_with_options(
    socket_path: &Path,
    config_arg: Option<&Path>,
    state_arg: Option<&Path>,
    options: LaunchOptions,
) -> Result<StartOutcome> {
    if is_agent_listening(socket_path) && is_agent_listening(&control_socket_path(socket_path)) {
        return Ok(StartOutcome::AlreadyRunning);
    }

    // Hold the startup lock until both endpoints are ready. In particular, a second
    // Windows child must not race the first child's state lock before its pipes exist.
    let _lock = acquire_start_lock(socket_path, state_arg)?;
    if is_agent_listening(socket_path) {
        if !is_agent_listening(&control_socket_path(socket_path)) {
            bail!(
                "agent endpoint {} is occupied but control IPC is unavailable",
                socket_path.display()
            );
        }
        return Ok(StartOutcome::AlreadyRunning);
    }

    let exe = std::env::current_exe().context("locating passhkey executable")?;
    spawn_and_wait_for_server(
        &exe,
        socket_path,
        config_arg,
        state_arg,
        DEFAULT_STARTUP_TIMEOUT,
        options,
    )
}

pub async fn kill_server(socket_path: &Path, state_path: &Path) -> Result<StopOutcome> {
    let _lock = acquire_start_lock(socket_path, Some(state_path))?;

    let was_running = stop_server_if_running(socket_path, state_path, DEFAULT_STOP_TIMEOUT).await?;
    Ok(if was_running {
        StopOutcome::Stopped
    } else {
        StopOutcome::NotRunning
    })
}

pub async fn restart_server(
    socket_path: &Path,
    state_path: &Path,
    config_arg: Option<&Path>,
    state_arg: Option<&Path>,
) -> Result<RestartOutcome> {
    let exe = std::env::current_exe().context("locating passhkey executable")?;
    let _lock = acquire_start_lock(socket_path, Some(state_path))?;

    let was_running = stop_server_if_running(socket_path, state_path, DEFAULT_STOP_TIMEOUT).await?;
    spawn_and_wait_for_server(
        &exe,
        socket_path,
        config_arg,
        state_arg,
        DEFAULT_STARTUP_TIMEOUT,
        LaunchOptions::default(),
    )?;

    Ok(if was_running {
        RestartOutcome::Restarted
    } else {
        RestartOutcome::Started
    })
}

fn spawn_and_wait_for_server(
    exe: &Path,
    socket_path: &Path,
    config_arg: Option<&Path>,
    state_arg: Option<&Path>,
    timeout: Duration,
    options: LaunchOptions,
) -> Result<StartOutcome> {
    #[cfg(unix)]
    if !socket_path.is_absolute() {
        bail!(
            "agent.socket_path must be an absolute path to start a detached agent: {}",
            socket_path.display()
        );
    }

    let mut cmd = Command::new(exe);
    if let Some(cfg) = config_arg {
        // Resolve relative CLI paths before the detached child changes directory to `/`.
        let abs = std::path::absolute(cfg)
            .with_context(|| format!("resolving config path {}", cfg.display()))?;
        cmd.arg("--config").arg(abs);
    }
    if let Some(state) = state_arg {
        let abs = std::path::absolute(state)
            .with_context(|| format!("resolving state path {}", state.display()))?;
        cmd.arg("--state").arg(abs);
    }
    cmd.arg("agent");
    if options.skip_startup_sync {
        cmd.arg("--skip-startup-sync");
    }

    // Detach stdio completely so OpenSSH `Match exec` never blocks waiting for inherited pipes.
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    configure_detached(&mut cmd);

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning detached passhkey agent ({})", exe.display()))?;

    let ctrl_path = control_socket_path(socket_path);
    let is_ready = || is_agent_listening(socket_path) && is_agent_listening(&ctrl_path);

    let deadline = Instant::now() + timeout;
    loop {
        if is_ready() {
            return Ok(StartOutcome::Started);
        }

        if let Some(status) = child
            .try_wait()
            .context("checking passhkey agent startup status")?
        {
            // A foreground agent may have won the race outside the startup lock.
            if is_ready() {
                return Ok(StartOutcome::AlreadyRunning);
            }
            bail!(
                "passhkey agent exited during startup with {status} (run `passhkey agent` to see error details)"
            );
        }

        if Instant::now() >= deadline {
            if is_ready() {
                return Ok(StartOutcome::Started);
            }
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "timed out waiting for passhkey agent to listen on {}",
                socket_path.display()
            );
        }

        std::thread::sleep(POLL_INTERVAL);
    }
}

#[cfg(unix)]
struct ServerProcHandle {
    pid: Option<u32>,
    #[cfg(target_os = "linux")]
    pidfd: Option<std::os::fd::OwnedFd>,
}

#[cfg(windows)]
struct ServerProcHandle {
    handle: Option<crate::ipc_security::windows_ipc::VerifiedProcessHandle>,
}

#[cfg(target_os = "linux")]
fn open_pidfd(pid: u32) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;

    let raw_pid = libc::pid_t::try_from(pid).ok()?;
    // SAFETY: `pidfd_open` creates a new close-on-exec descriptor pinning `raw_pid`'s exact
    // kernel `struct pid`, or returns -1 on error (e.g. ESRCH, ENOSYS, EPERM).
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, raw_pid, 0 as libc::c_uint) };
    if fd < 0 {
        return None;
    }
    Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as libc::c_int) })
}

#[cfg(target_os = "linux")]
fn strip_deleted_suffix(path: &Path) -> &Path {
    use std::os::unix::ffi::OsStrExt;

    let bytes = path.as_os_str().as_bytes();
    match bytes.strip_suffix(b" (deleted)") {
        Some(stripped) => Path::new(std::ffi::OsStr::from_bytes(stripped)),
        None => path,
    }
}

#[cfg(target_os = "linux")]
fn is_passhkey_process(pid: u32) -> bool {
    let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) else {
        return false;
    };
    let exe = strip_deleted_suffix(&exe);
    if exe.file_name().and_then(|n| n.to_str()) == Some("passhkey") {
        return true;
    }
    std::env::current_exe()
        .ok()
        .is_some_and(|me| strip_deleted_suffix(&me) == exe)
}

fn is_timeout_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.is::<tokio::time::error::Elapsed>()
            || cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::TimedOut)
    })
}

impl ServerProcHandle {
    /// Capture the peer process behind the dedicated control endpoint only; never fall back to
    /// `socket_path`, which could be served by an unrelated same-user SSH agent.
    fn capture(ctrl_path: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            let pid = match crate::ipc_security::verified_unix_socket_peer_pid(ctrl_path) {
                Ok(pid) => pid.filter(|&p| p != std::process::id()),
                Err(err) if is_timeout_error(&err) => None,
                Err(err) => return Err(err),
            };
            #[cfg(target_os = "linux")]
            let pidfd = pid.and_then(|p| {
                let fd = open_pidfd(p)?;
                // Re-check the control socket peer and executable after opening the pidfd so a
                // PID recycled between SO_PEERCRED and pidfd_open cannot be pinned.
                let still_same = crate::ipc_security::verified_unix_socket_peer_pid(ctrl_path)
                    .ok()
                    .flatten()
                    == Some(p);
                (still_same && is_passhkey_process(p)).then_some(fd)
            });
            Ok(Self {
                pid,
                #[cfg(target_os = "linux")]
                pidfd,
            })
        }
        #[cfg(windows)]
        {
            let handle =
                crate::ipc_security::windows_ipc::open_verified_pipe_server_process(ctrl_path)?;
            Ok(Self { handle })
        }
    }

    fn has_exited(&self) -> bool {
        #[cfg(unix)]
        {
            // On Unix a dead agent may remain a zombie briefly if started by another parent,
            // so resource release (sockets + state lock) is the authoritative readiness signal.
            true
        }
        #[cfg(windows)]
        {
            match self.handle {
                Some(ref h) => h.wait_exit(Duration::ZERO),
                None => true,
            }
        }
    }

    fn terminate_fallback(&self, ctrl_path: &Path) -> Result<()> {
        #[cfg(unix)]
        {
            #[cfg(target_os = "linux")]
            if let Some(ref pidfd) = self.pidfd {
                use std::os::fd::AsRawFd;

                // Signal the pinned pidfd directly: avoids PID-reuse TOCTOU and still reaches a
                // daemon that closed its sockets before hanging.
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        pidfd.as_raw_fd(),
                        libc::SIGTERM,
                        std::ptr::null::<libc::siginfo_t>(),
                        0 as libc::c_uint,
                    )
                };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ESRCH) {
                        return Err(err).context("sending SIGTERM to passhkey agent via pidfd");
                    }
                }
                return Ok(());
            }

            // Re-verify the peer PID on the control socket right before signaling.
            let live_pid = crate::ipc_security::verified_unix_socket_peer_pid(ctrl_path)
                .ok()
                .flatten();
            let Some(pid) = live_pid.filter(|&p| p != std::process::id()) else {
                if self.pid.is_some() {
                    // Control socket is already gone; agent likely exited concurrently.
                    return Ok(());
                }
                bail!(
                    "cannot automatically stop passhkey agent without a verified control-socket PID; stop it manually and retry"
                );
            };
            if let Some(expected) = self.pid
                && expected != pid
            {
                bail!("agent PID changed unexpectedly while stopping ({expected} -> {pid})");
            }
            #[cfg(target_os = "linux")]
            if !is_passhkey_process(pid) {
                bail!(
                    "refusing to signal PID {pid} on {}: executable is not passhkey",
                    ctrl_path.display()
                );
            }
            let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ESRCH) {
                    return Err(err)
                        .with_context(|| format!("sending SIGTERM to passhkey agent (PID {pid})"));
                }
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            let _ = ctrl_path;
            let Some(ref h) = self.handle else {
                bail!(
                    "cannot automatically stop passhkey agent (unable to open agent process handle); stop it manually and retry"
                );
            };
            h.terminate()
        }
    }
}

fn is_server_stopped(
    socket_path: &Path,
    ctrl_path: &Path,
    state_path: &Path,
    proc_handle: &ServerProcHandle,
) -> bool {
    proc_handle.has_exited()
        && !is_agent_listening(socket_path)
        && !is_agent_listening(ctrl_path)
        && crate::state::is_state_lock_free(state_path)
}

async fn wait_for_server_stop(
    socket_path: &Path,
    ctrl_path: &Path,
    state_path: &Path,
    proc_handle: &ServerProcHandle,
    deadline: Instant,
) -> bool {
    loop {
        if is_server_stopped(socket_path, ctrl_path, state_path, proc_handle) {
            return true;
        }
        if Instant::now() >= deadline {
            return is_server_stopped(socket_path, ctrl_path, state_path, proc_handle);
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

async fn stop_server_if_running(
    socket_path: &Path,
    state_path: &Path,
    timeout: Duration,
) -> Result<bool> {
    let ctrl_path = control_socket_path(socket_path);
    let proc_handle = ServerProcHandle::capture(&ctrl_path)?;
    let start = Instant::now();
    let final_deadline = start + timeout;
    let rpc_timeout = SHUTDOWN_RPC_TIMEOUT.min(timeout);

    match tokio::time::timeout(
        rpc_timeout,
        call_control(&ctrl_path, &ControlRequest::Shutdown),
    )
    .await
    {
        Ok(Ok(ControlResponse::ShuttingDown)) => {
            let grace_deadline = (start + GRACEFUL_STOP_WINDOW).min(final_deadline);
            if wait_for_server_stop(
                socket_path,
                &ctrl_path,
                state_path,
                &proc_handle,
                grace_deadline,
            )
            .await
            {
                return Ok(true);
            }
            // Escalate if the agent acknowledged Shutdown but hung before releasing sockets/locks.
            let _ = proc_handle.terminate_fallback(&ctrl_path);
        }
        Ok(Ok(ControlResponse::Error { message })) => {
            bail!(
                "failed to stop running passhkey agent: {}",
                crate::util::sanitize_terminal_str(&message)
            );
        }
        Ok(Ok(_)) => bail!("unexpected agent shutdown response"),
        Ok(Err(err)) if is_daemon_not_running_error(&err) => {
            if !is_agent_listening(socket_path) {
                return Ok(false);
            }
            bail!(
                "agent endpoint {} is occupied but control IPC {} is unavailable; refusing to terminate an unverified listener",
                socket_path.display(),
                ctrl_path.display()
            );
        }
        Ok(Err(err)) if is_timeout_error(&err) => {
            proc_handle.terminate_fallback(&ctrl_path)?;
        }
        Ok(Err(err)) => return Err(err).context("requesting passhkey agent shutdown"),
        Err(_) => {
            // Shutdown RPC hung (e.g. wedged daemon or exhausted control-IPC permits); escalate.
            proc_handle.terminate_fallback(&ctrl_path)?;
        }
    }

    if wait_for_server_stop(
        socket_path,
        &ctrl_path,
        state_path,
        &proc_handle,
        final_deadline,
    )
    .await
    {
        return Ok(true);
    }
    bail!(
        "timed out waiting for passhkey agent to stop ({})",
        socket_path.display()
    );
}

/// Mark all file descriptors >= 3 `FD_CLOEXEC` rather than closing them eagerly so `std`'s
/// internal `exec` error-reporting pipe stays open until `execve` succeeds.
///
/// # Safety
/// Uses only async-signal-safe syscalls for invocation from `CommandExt::pre_exec`.
#[cfg(unix)]
unsafe fn mark_stray_fds_cloexec() {
    #[cfg(target_os = "linux")]
    {
        let rc = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                3 as libc::c_uint,
                libc::c_uint::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            )
        };
        if rc == 0 {
            return;
        }
    }

    const FALLBACK_MAX_FD: libc::rlim_t = 65_536;
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let limit = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } == 0
        && rlim.rlim_cur != libc::RLIM_INFINITY
    {
        rlim.rlim_cur.min(FALLBACK_MAX_FD)
    } else {
        FALLBACK_MAX_FD
    } as libc::c_int;
    for fd in 3..limit {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
            unsafe {
                let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }
    }
}

#[cfg(unix)]
fn configure_detached(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;

    cmd.current_dir("/");
    // SAFETY: `setsid`, `umask`, `sigemptyset`, `sigprocmask`, `sigaction`, `close_range`,
    // `getrlimit`, and `fcntl` are async-signal-safe in the single-threaded post-fork child.
    // Note: `execve` preserves `SIG_IGN` and the signal mask, so reset them here so `SIGTERM`
    // from `terminate_fallback` is never silently ignored or blocked; graceful in-process
    // `SIGTERM`/`SIGINT` cleanup (and `CancelRequest`) belongs in the agent's `run_agent` loop.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            libc::umask(0o077);

            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());

            let mut dfl: libc::sigaction = std::mem::zeroed();
            dfl.sa_sigaction = libc::SIG_DFL;
            libc::sigemptyset(&mut dfl.sa_mask);
            libc::sigaction(libc::SIGTERM, &dfl, std::ptr::null_mut());
            libc::sigaction(libc::SIGINT, &dfl, std::ptr::null_mut());

            let mut ign: libc::sigaction = std::mem::zeroed();
            ign.sa_sigaction = libc::SIG_IGN;
            libc::sigemptyset(&mut ign.sa_mask);
            libc::sigaction(libc::SIGHUP, &ign, std::ptr::null_mut());

            mark_stray_fds_cloexec();
            Ok(())
        });
    }
}

#[cfg(windows)]
fn configure_detached(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;

    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
}

#[cfg(windows)]
fn acquire_start_lock(_socket_path: &Path, state_path: Option<&Path>) -> Result<std::fs::File> {
    use crate::ipc_security::windows_ipc;

    let state_path = match state_path {
        Some(path) => path.to_path_buf(),
        None => crate::config::default_state_path()?,
    };
    let parent = state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    windows_ipc::ensure_private_dir(parent)?;
    let mut name = state_path.into_os_string();
    name.push(".start.lock");
    let lock_path = Path::new(&name);
    let file = crate::ipc_security::open_private_lock_file(lock_path)
        .with_context(|| format!("opening startup lock {}", lock_path.display()))?;
    file.lock()
        .with_context(|| format!("locking {}", lock_path.display()))?;
    Ok(file)
}

#[cfg(unix)]
fn acquire_start_lock(socket_path: &Path, _state_path: Option<&Path>) -> Result<std::fs::File> {
    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    crate::ipc_security::ensure_private_dir(parent).with_context(|| {
        format!(
            "ensuring private socket parent directory {}",
            parent.display()
        )
    })?;

    let sock_name = socket_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("agent.sock");
    let lock_path = parent.join(format!(".{sock_name}.start.lock"));

    let file = crate::ipc_security::open_private_lock_file(&lock_path)
        .with_context(|| format!("opening startup lock {}", lock_path.display()))?;

    file.lock()
        .with_context(|| format!("locking {}", lock_path.display()))?;
    Ok(file)
}
