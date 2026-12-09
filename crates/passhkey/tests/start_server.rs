#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use passhkey::start_server::is_agent_listening;

struct TestEnv {
    dir: PathBuf,
    config_path: PathBuf,
    state_path: PathBuf,
    socket_path: PathBuf,
}

impl TestEnv {
    fn new(label: &str, extra_config: &str) -> Self {
        let short_id = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let dir = PathBuf::from("/tmp").join(format!("phk-{label}-{short_id}"));
        std::fs::create_dir_all(&dir).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let config_path = dir.join("config.toml");
        let state_path = dir.join("state.json");
        let socket_path = dir.join("agent.sock");
        let toml = format!(
            r#"[agent]
socket_path = "{}"
hostname = "test-host"

[bluetooth]
enabled = false

{extra_config}
"#,
            socket_path.display()
        );
        std::fs::write(&config_path, toml).unwrap();
        Self {
            dir,
            config_path,
            state_path,
            socket_path,
        }
    }

    fn run_start_server_quiet(&self) -> std::process::Output {
        self.run_cmd(&["start-agent", "-q"])
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_passhkey"));
        cmd.arg("--config")
            .arg(&self.config_path)
            .arg("--state")
            .arg(&self.state_path);
        cmd
    }

    fn run_cmd(&self, args: &[&str]) -> std::process::Output {
        self.command()
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("running passhkey {:?}: {e}", args))
    }

    fn kill_daemon_if_running(&self) {
        self.signal_daemon_if_running(libc::SIGTERM);
    }

    fn signal_daemon_if_running(&self, signal: libc::c_int) {
        if let Some(pid) = socket_server_pid(&self.socket_path) {
            // A sibling test's `fork()` (before `execve` closes `SOCK_CLOEXEC` fds) can
            // briefly keep a just-dropped in-process test listener alive with our own PID.
            if pid as u32 == std::process::id() {
                return;
            }
            unsafe {
                libc::kill(pid, signal);
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if !is_agent_listening(&self.socket_path) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
        }
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        self.kill_daemon_if_running();
        if is_agent_listening(&self.socket_path) {
            let _ = self.run_cmd(&["kill-agent"]);
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn socket_server_pid(socket_path: &Path) -> Option<i32> {
    passhkey::ipc_security::verified_unix_socket_peer_pid(socket_path)
        .ok()
        .flatten()
        .and_then(|pid| i32::try_from(pid).ok())
}

fn assert_ssh_add_empty(socket_path: &Path) {
    let ssh_add = Command::new("ssh-add")
        .arg("-L")
        .env("SSH_AUTH_SOCK", socket_path)
        .output()
        .expect("running ssh-add -L");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&ssh_add.stdout),
        String::from_utf8_lossy(&ssh_add.stderr)
    );
    assert!(
        combined.contains("The agent has no identities"),
        "expected live empty SSH agent response, got status={} output={combined:?}",
        ssh_add.status
    );
}

#[cfg(feature = "relay")]
async fn save_sync_pairing(env: &TestEnv, grant: Option<([u8; 32], u64)>) -> [u8; 16] {
    use passhkey::state::{AgentState, PairedPhone};
    use passhkey_crypto::identity::DeviceIdentityKeyPair;
    use passhkey_protocol::{
        pairing::PairingPsk,
        wake::{Credentials, DesktopBearer, Invite, Target},
    };

    let state = AgentState::load_or_create_exclusive(env.state_path.clone()).unwrap();
    let phone = DeviceIdentityKeyPair::generate().unwrap();
    let desktop = state.agent_identity().await.unwrap().public_key().unwrap();
    let pairing_id = passhkey_crypto::random_bytes().unwrap();
    let wake = grant.map(|(broker, now)| {
        let invite = Invite {
            broker,
            target: Target {
                channel: [1; 32],
                key: [2; 32],
            },
        };
        Credentials::issue(&phone, &desktop, &invite, 0, now)
            .unwrap()
            .for_desktop(DesktopBearer::from_bytes([3; 32]))
    });
    state
        .commit_pairing(PairedPhone {
            pairing_id,
            phone_name: "test-phone".into(),
            phone_id_pk: phone.public_key().unwrap(),
            psk: PairingPsk::from_bytes(passhkey_crypto::random_bytes().unwrap()),
            wake,
            cached_keys: Vec::new(),
            cached_keys_revision: 0,
        })
        .await
        .unwrap();
    pairing_id
}

#[cfg(feature = "relay")]
#[tokio::test]
async fn sync_auto_starts_only_for_a_current_pairing_on_the_configured_relay() {
    use passhkey::control_ipc::{
        ControlRequest, ControlResponse, call_control, control_socket_path,
    };
    use passhkey_protocol::{remote::Broker, unix_now};
    use std::process::Stdio;

    // No real relay: hold a loopback port open but never complete TLS. The
    // explicit sync will time out while the detached agent stays alive.
    let endpoint = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}/api", endpoint.local_addr().unwrap());
    let env = TestEnv::new("sync", "[timeout]\ndevice = \"200ms\"\n");
    let broker = Broker::new(&url).unwrap().id();
    let output = |args: &[&str]| {
        env.command()
            .env("PASSHKEY_WAKE_URL", &url)
            .args(args)
            .output()
            .unwrap()
    };
    for grant in [None, Some(([0; 32], unix_now())), Some((broker, 0))] {
        save_sync_pairing(&env, grant).await;
        assert!(!output(&["sync"]).status.success());
        assert!(!is_agent_listening(&env.socket_path));
        assert!(passhkey::state::is_state_lock_free(&env.state_path));
    }

    let pairing_id = save_sync_pairing(&env, Some((broker, unix_now()))).await;
    assert!(output(&["keys", "list"]).status.success());
    assert!(!is_agent_listening(&env.socket_path));

    let spawn_sync = || {
        env.command()
            .env("PASSHKEY_WAKE_URL", &url)
            .arg("sync")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let (first, second) = (spawn_sync(), spawn_sync());
    for child in [first, second] {
        let result = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(!result.status.success());
        assert!(stderr.contains("key sync failed:"), "{stderr}");
    }
    let pid = socket_server_pid(&env.socket_path);
    let control = control_socket_path(&env.socket_path);
    assert!(matches!(
        call_control(&control, &ControlRequest::GetStatus).await.unwrap(),
        ControlResponse::Status { paired_phone: Some(phone), .. } if phone.pairing_id == pairing_id
    ));
    assert!(!passhkey::state::is_state_lock_free(&env.state_path));
    assert!(!output(&["sync"]).status.success());
    assert!(is_agent_listening(&env.socket_path));
    assert_eq!(socket_server_pid(&env.socket_path), pid);
    assert!(output(&["kill-agent"]).status.success());
    assert!(passhkey::state::is_state_lock_free(&env.state_path));
}

#[test]
fn start_server_quiet_starts_is_idempotent_and_recovers_stale_socket() {
    let env = TestEnv::new("lifecycle", "");
    assert!(!is_agent_listening(&env.socket_path));

    // Cold start: Command::output() pipes stdout/stderr, so returning proves stdio detachment.
    let out1 = env.run_start_server_quiet();
    assert!(
        out1.status.success(),
        "start-agent -q cold start failed: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(
        out1.stdout.is_empty(),
        "expected empty stdout, got: {}",
        String::from_utf8_lossy(&out1.stdout)
    );
    assert!(
        out1.stderr.is_empty(),
        "expected empty stderr, got: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(is_agent_listening(&env.socket_path));

    let pid1 = socket_server_pid(&env.socket_path);
    assert_ssh_add_empty(&env.socket_path);

    // `passhkey device` must return immediately over control IPC without blocking on the agent's
    // exclusive state lock.
    let dev_start = Instant::now();
    let dev_out = env.run_cmd(&["device"]);
    assert!(
        dev_out.status.success(),
        "passhkey device failed while agent is running: stderr={}",
        String::from_utf8_lossy(&dev_out.stderr)
    );
    assert!(
        dev_start.elapsed() < Duration::from_secs(2),
        "passhkey device hung behind agent lock: elapsed={:?}",
        dev_start.elapsed()
    );
    let dev_stdout = String::from_utf8_lossy(&dev_out.stdout);
    assert!(dev_stdout.contains("Desktop hostname : test-host"));
    assert!(dev_stdout.contains("Desktop ID hash  :"));

    // Fast path: already running -> silent, fast, same agent PID.
    let start = Instant::now();
    let out2 = env.run_start_server_quiet();
    let elapsed = start.elapsed();
    assert!(out2.status.success());
    assert!(out2.stdout.is_empty());
    assert!(out2.stderr.is_empty());
    assert!(
        elapsed < Duration::from_secs(1),
        "fast-path start-agent -q took too long: {elapsed:?}"
    );
    let pid2 = socket_server_pid(&env.socket_path);
    assert_eq!(
        pid1, pid2,
        "second start-agent -q should reuse existing agent"
    );

    // Stale socket recovery: SIGKILL bypasses graceful SIGTERM cleanup, leaving agent.sock behind.
    env.signal_daemon_if_running(libc::SIGKILL);
    assert!(
        env.socket_path.exists(),
        "killed agent should leave stale socket file behind"
    );
    assert!(!is_agent_listening(&env.socket_path));

    let out3 = env.run_start_server_quiet();
    assert!(
        out3.status.success(),
        "start-agent -q recovery failed: stderr={}",
        String::from_utf8_lossy(&out3.stderr)
    );
    assert!(is_agent_listening(&env.socket_path));
    let pid3 = socket_server_pid(&env.socket_path);
    if let (Some(p1), Some(p3)) = (pid1, pid3) {
        assert_ne!(p1, p3, "restarted agent should have a new PID");
    }
}

#[test]
fn start_server_quiet_handles_concurrent_invocations() {
    let env = TestEnv::new("concurrent", "");
    let cfg = env.config_path.clone();
    let state = env.state_path.clone();

    let handles: Vec<_> = (0..4)
        .map(|_| {
            let cfg = cfg.clone();
            let state = state.clone();
            std::thread::spawn(move || {
                Command::new(env!("CARGO_BIN_EXE_passhkey"))
                    .arg("--config")
                    .arg(&cfg)
                    .arg("--state")
                    .arg(&state)
                    .args(["start-agent", "-q"])
                    .output()
                    .expect("running concurrent passhkey start-agent -q")
            })
        })
        .collect();

    for h in handles {
        let out = h.join().unwrap();
        assert!(
            out.status.success(),
            "concurrent start-agent -q failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
        assert!(out.stderr.is_empty());
    }

    assert!(is_agent_listening(&env.socket_path));
}

#[test]
fn agents_in_one_directory_have_independent_control_sockets() {
    let first = TestEnv::new("first", "");
    let mut second = TestEnv::new("second", "");
    let config = std::fs::read_to_string(&second.config_path).unwrap();
    let socket = first.dir.join("control.sock");
    let config = config.replace(
        second.socket_path.to_str().unwrap(),
        socket.to_str().unwrap(),
    );
    std::fs::write(&second.config_path, config).unwrap();
    second.socket_path = socket;

    assert!(first.run_start_server_quiet().status.success());
    assert!(second.run_start_server_quiet().status.success());
    assert_ssh_add_empty(&second.socket_path);
    assert!(first.run_cmd(&["kill-agent"]).status.success());
    assert!(!is_agent_listening(&first.socket_path));
    assert_ssh_add_empty(&second.socket_path);
    assert!(second.run_cmd(&["kill-agent"]).status.success());
}

#[test]
fn control_bind_failure_releases_state_without_starting_an_agent() {
    let env = TestEnv::new("no-control", "");
    let control = passhkey::control_ipc::control_socket_path(&env.socket_path);
    std::fs::write(&control, b"preserve").unwrap();

    let out = env.run_start_server_quiet();
    assert!(!out.status.success());
    assert!(!env.socket_path.exists());
    assert!(passhkey::state::is_state_lock_free(&env.state_path));
    assert_eq!(std::fs::read(control).unwrap(), b"preserve");
}

#[test]
fn start_server_fails_fast_when_server_crashes_on_startup() {
    let env = TestEnv::new("crash", "");
    std::fs::write(&env.state_path, b"invalid state").unwrap();

    let start = Instant::now();
    let out = env.run_start_server_quiet();
    let elapsed = start.elapsed();

    assert!(
        !out.status.success(),
        "expected failure when agent crashes on startup"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "expected fast failure instead of 5s timeout, took {elapsed:?}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("exited during startup"),
        "expected startup failure message in stderr, got: {stderr}"
    );
}

#[test]
fn start_server_starts_and_is_idempotent() {
    let env = TestEnv::new("start-cmd", "");
    assert!(!is_agent_listening(&env.socket_path));

    let out1 = env.run_cmd(&["start-agent"]);
    assert!(
        out1.status.success(),
        "start-agent failed: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    assert!(
        stdout1.contains("Started passhkey agent"),
        "unexpected start-agent stdout: {stdout1:?}"
    );
    assert!(is_agent_listening(&env.socket_path));
    let pid1 = socket_server_pid(&env.socket_path);

    let out2 = env.run_cmd(&["start-agent"]);
    assert!(
        out2.status.success(),
        "second start-agent failed: stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(
        stdout2.contains("already running"),
        "unexpected second start-agent stdout: {stdout2:?}"
    );
    let pid2 = socket_server_pid(&env.socket_path);
    assert_eq!(pid1, pid2, "second start-agent must keep existing agent");
}

#[test]
fn kill_server_stops_running_server_and_is_idempotent() {
    let env = TestEnv::new("kill-cmd", "");
    assert!(!is_agent_listening(&env.socket_path));

    let out0 = env.run_cmd(&["kill-agent"]);
    assert!(
        out0.status.success(),
        "kill-agent when stopped failed: stderr={}",
        String::from_utf8_lossy(&out0.stderr)
    );
    let stdout0 = String::from_utf8_lossy(&out0.stdout);
    assert!(
        stdout0.contains("not running"),
        "unexpected kill-agent stdout when stopped: {stdout0:?}"
    );

    let start_out = env.run_cmd(&["start-agent"]);
    assert!(start_out.status.success());
    assert!(is_agent_listening(&env.socket_path));

    let out1 = env.run_cmd(&["kill-agent"]);
    assert!(
        out1.status.success(),
        "kill-agent failed: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    assert!(
        stdout1.contains("Stopped passhkey agent"),
        "unexpected kill-agent stdout: {stdout1:?}"
    );
    assert!(!is_agent_listening(&env.socket_path));
    assert!(passhkey::state::is_state_lock_free(&env.state_path));

    let out2 = env.run_cmd(&["kill-agent"]);
    assert!(out2.status.success());
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(
        stdout2.contains("not running"),
        "unexpected second kill-agent stdout: {stdout2:?}"
    );
}

#[test]
fn restart_server_starts_when_stopped_replaces_running_and_reloads_config() {
    let env = TestEnv::new("restart-cmd", "");
    assert!(!is_agent_listening(&env.socket_path));

    let out1 = env.run_cmd(&["restart-agent"]);
    assert!(
        out1.status.success(),
        "restart-agent cold start failed: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    assert!(
        stdout1.contains("Started passhkey agent"),
        "unexpected cold restart-agent stdout: {stdout1:?}"
    );
    assert!(is_agent_listening(&env.socket_path));
    let pid1 = socket_server_pid(&env.socket_path);

    let dev1 = env.run_cmd(&["device"]);
    assert!(dev1.status.success());
    let dev1_out = String::from_utf8_lossy(&dev1.stdout);
    assert!(dev1_out.contains("Desktop hostname : test-host"));

    let updated_toml = format!(
        r#"[agent]
socket_path = "{}"
hostname = "restarted-host"

[bluetooth]
enabled = false
"#,
        env.socket_path.display()
    );
    std::fs::write(&env.config_path, updated_toml).unwrap();

    let out2 = env.run_cmd(&["restart-agent"]);
    assert!(
        out2.status.success(),
        "restart-agent failed: stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(
        stdout2.contains("Restarted passhkey agent"),
        "unexpected restart-agent stdout: {stdout2:?}"
    );
    assert!(is_agent_listening(&env.socket_path));

    let pid2 = socket_server_pid(&env.socket_path);
    if let (Some(p1), Some(p2)) = (pid1, pid2) {
        assert_ne!(p1, p2, "restart-agent must launch a new agent process");
    }

    let dev2 = env.run_cmd(&["device"]);
    assert!(
        dev2.status.success(),
        "device query after restart failed: stderr={}",
        String::from_utf8_lossy(&dev2.stderr)
    );
    let dev2_out = String::from_utf8_lossy(&dev2.stdout);
    assert!(
        dev2_out.contains("Desktop hostname : restarted-host"),
        "expected reloaded hostname in device output, got: {dev2_out:?}"
    );

    assert_ssh_add_empty(&env.socket_path);
}

#[test]
fn restart_server_handles_concurrent_invocations() {
    let env = TestEnv::new("restart-conc", "");
    let start_out = env.run_cmd(&["start-agent"]);
    assert!(start_out.status.success());

    let cfg = env.config_path.clone();
    let state = env.state_path.clone();
    let handles: Vec<_> = (0..3)
        .map(|_| {
            let cfg = cfg.clone();
            let state = state.clone();
            std::thread::spawn(move || {
                Command::new(env!("CARGO_BIN_EXE_passhkey"))
                    .arg("--config")
                    .arg(&cfg)
                    .arg("--state")
                    .arg(&state)
                    .arg("restart-agent")
                    .output()
                    .expect("running concurrent passhkey restart-agent")
            })
        })
        .collect();

    for h in handles {
        let out = h.join().unwrap();
        assert!(
            out.status.success(),
            "concurrent restart-agent failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    assert!(is_agent_listening(&env.socket_path));
}

#[test]
fn ssh_config_prints_valid_match_exec_and_identity_agent() {
    let env = TestEnv::new("ssh-cfg", "");
    let out = env.run_cmd(&["ssh-config"]);
    assert!(
        out.status.success(),
        "ssh-config failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "expected empty stderr, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let expected = format!(
        "Match exec \"{} --config {} --state {} start-agent -q\"\n    IdentityAgent {}\n",
        env!("CARGO_BIN_EXE_passhkey"),
        env.config_path.display(),
        env.state_path.display(),
        env.socket_path.display()
    );
    assert_eq!(stdout, expected);
}

#[cfg(target_os = "linux")]
#[test]
fn detached_agent_sets_cwd_umask_and_closes_stray_fds_with_relative_args() {
    use std::io::Read;
    use std::os::fd::FromRawFd;
    use std::os::unix::process::CommandExt;

    let env = TestEnv::new("daemon", "");
    let mut fds = [0 as libc::c_int; 2];
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    let mut read_end = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    let write_end = unsafe { std::fs::File::from_raw_fd(fds[1]) };
    let write_fd = fds[1];

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_passhkey"));
    cmd.current_dir(&env.dir).args([
        "--config",
        "config.toml",
        "--state",
        "state.json",
        "start-agent",
        "-q",
    ]);
    // Clear FD_CLOEXEC only inside the forked `start-agent` child so sibling tests cannot inherit it.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(write_fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "start-agent with relative paths failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    drop(write_end);

    // If the detached daemon inherited `write_fd`, polling/reading would block instead of EOF.
    let mut pfd = libc::pollfd {
        fd: fds[0],
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, 1000) };
    assert_eq!(rc, 1, "detached daemon leaked stray inherited FD");
    let mut buf = [0u8; 1];
    assert_eq!(read_end.read(&mut buf).unwrap(), 0);

    let pid = socket_server_pid(&env.socket_path).expect("daemon pid");
    assert_eq!(
        std::fs::read_link(format!("/proc/{pid}/cwd")).unwrap(),
        Path::new("/")
    );
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    assert!(status.contains("Umask:\t0077"), "{status}");
}

#[test]
fn kill_agent_refuses_to_signal_unrelated_listener_without_control_socket() {
    let env = TestEnv::new("foreign", "");
    let listener = std::os::unix::net::UnixListener::bind(&env.socket_path).unwrap();
    assert!(is_agent_listening(&env.socket_path));

    let out = env.run_cmd(&["kill-agent"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refusing to terminate"),
        "unexpected stderr: {stderr}"
    );
    assert!(is_agent_listening(&env.socket_path));
    // Drop and unlink the in-process listener before TestEnv::drop inspects socket_path.
    drop(listener);
    let _ = std::fs::remove_file(&env.socket_path);
}

#[cfg(target_os = "linux")]
#[test]
fn kill_agent_escalates_when_shutdown_rpc_times_out() {
    let env = TestEnv::new("hung", "");
    assert!(env.run_start_server_quiet().status.success());
    let pid = socket_server_pid(&env.socket_path).expect("daemon pid");

    // Freeze the daemon so Shutdown RPC times out and kill-agent sends SIGTERM via pidfd.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
    let resume = std::thread::spawn(move || {
        let sigterm_bit = 1u64 << (libc::SIGTERM - 1);
        let deadline = Instant::now() + Duration::from_secs(4);
        let mut saw_sigterm = false;
        while Instant::now() < deadline {
            if let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status"))
                && status.lines().any(|line| {
                    line.strip_prefix("ShdPnd:\t")
                        .or_else(|| line.strip_prefix("SigPnd:\t"))
                        .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
                        .is_some_and(|mask| mask & sigterm_bit != 0)
                })
            {
                saw_sigterm = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        unsafe {
            libc::kill(pid, libc::SIGCONT);
        }
        saw_sigterm
    });

    let start = Instant::now();
    let out = env.run_cmd(&["kill-agent"]);
    let elapsed = start.elapsed();
    let saw_sigterm = resume.join().unwrap();

    assert!(
        saw_sigterm,
        "expected kill-agent to queue SIGTERM after Shutdown timeout"
    );
    assert!(
        out.status.success(),
        "kill-agent should escalate on hung daemon: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(elapsed < Duration::from_secs(6), "elapsed={elapsed:?}");
    assert!(!is_agent_listening(&env.socket_path));
}

#[cfg(target_os = "linux")]
#[test]
fn socket_probes_time_out_instead_of_hanging_on_full_backlog() {
    use socket2::{Domain, SockAddr, Socket, Type};

    let env = TestEnv::new("backlog", "");
    let listener = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
    listener
        .bind(&SockAddr::unix(&env.socket_path).unwrap())
        .unwrap();
    listener.listen(1).unwrap();

    let mut held = Vec::new();
    for _ in 0..8 {
        match passhkey::ipc_security::connect_unix_socket_timeout(
            &env.socket_path,
            Duration::from_millis(50),
        ) {
            Ok(s) => held.push(s),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => break,
            Err(e) => panic!("unexpected connect error: {e}"),
        }
    }

    let start = Instant::now();
    assert!(!is_agent_listening(&env.socket_path));
    assert!(start.elapsed() < Duration::from_secs(2));

    let start = Instant::now();
    let err = passhkey::ipc_security::verified_unix_socket_peer_pid(&env.socket_path).unwrap_err();
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(
        err.chain()
            .filter_map(|c| c.downcast_ref::<std::io::Error>())
            .any(|e| e.kind() == std::io::ErrorKind::TimedOut),
        "{err:#}"
    );
    drop(held);
    drop(listener);
    let _ = std::fs::remove_file(&env.socket_path);
}

#[test]
fn sigterm_cleanly_removes_agent_and_control_sockets() {
    let env = TestEnv::new("sigterm", "");
    assert!(env.run_start_server_quiet().status.success());
    let ctrl = passhkey::control_ipc::control_socket_path(&env.socket_path);
    assert!(env.socket_path.exists() && ctrl.exists());

    env.signal_daemon_if_running(libc::SIGTERM);
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && (env.socket_path.exists() || ctrl.exists()) {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        !env.socket_path.exists(),
        "SIGTERM should unlink agent.sock"
    );
    assert!(!ctrl.exists(), "SIGTERM should unlink control socket");
    assert!(passhkey::state::is_state_lock_free(&env.state_path));
}

#[test]
fn device_is_readonly_authorized_keys_keeps_stdout_clean_and_state_mismatch_fails() {
    let env = TestEnv::new("cli-hygiene", "");
    assert!(!env.state_path.exists());

    let dev = env.run_cmd(&["device"]);
    assert!(
        dev.status.success(),
        "{}",
        String::from_utf8_lossy(&dev.stderr)
    );
    assert!(
        !env.state_path.exists(),
        "passhkey device must not create state.json"
    );
    assert!(String::from_utf8_lossy(&dev.stdout).contains("(not initialized)"));

    let list = env.run_cmd(&["keys", "list", "--authorized-keys"]);
    assert!(list.status.success());
    assert!(
        list.stdout.is_empty(),
        "expected empty stdout, got: {}",
        String::from_utf8_lossy(&list.stdout)
    );
    assert!(String::from_utf8_lossy(&list.stderr).contains("No SSH keys available"));
    assert!(!env.state_path.exists());

    // Passing a different --state while the daemon is running must fail loudly.
    assert!(env.run_start_server_quiet().status.success());
    let other_state = env.dir.join("other-state.json");
    let mismatch = Command::new(env!("CARGO_BIN_EXE_passhkey"))
        .arg("--config")
        .arg(&env.config_path)
        .arg("--state")
        .arg(&other_state)
        .arg("device")
        .output()
        .unwrap();
    assert!(!mismatch.status.success());
    let stderr = String::from_utf8_lossy(&mismatch.stderr);
    assert!(stderr.contains("uses state file"), "{stderr}");
}

#[cfg(feature = "relay")]
#[tokio::test]
async fn pair_fails_before_dialing_relay_or_spawning_agent_on_preflight_errors() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let env = TestEnv::new("pair-pre", "");

    let run_pair = |args: &[&str]| {
        env.command()
            .env("PASSHKEY_WAKE_URL", &url)
            .args(args)
            .output()
            .unwrap()
    };

    // 1. A custom package cannot inherit the official release pins.
    let unpinned = run_pair(&["pair", "--app-package", "dev.example.passhkey"]);
    assert!(!unpinned.status.success());
    assert!(
        String::from_utf8_lossy(&unpinned.stderr).contains("app_signing_cert_sha256"),
        "{}",
        String::from_utf8_lossy(&unpinned.stderr)
    );

    // 2. Non-TTY fails closed even with --no-verify-hardware.
    let non_tty = run_pair(&["pair", "--no-verify-hardware"]);
    assert!(!non_tty.status.success());
    assert!(
        String::from_utf8_lossy(&non_tty.stderr).contains("interactive terminal"),
        "{}",
        String::from_utf8_lossy(&non_tty.stderr)
    );

    // 3. Already paired without --replace fails before dialing relay or spawning agent.
    save_sync_pairing(&env, None).await;
    let paired = run_pair(&["pair", "--no-verify-hardware"]);
    assert!(!paired.status.success());
    assert!(
        String::from_utf8_lossy(&paired.stderr).contains("already paired"),
        "{}",
        String::from_utf8_lossy(&paired.stderr)
    );

    assert!(!is_agent_listening(&env.socket_path));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "relay must never be dialed when preflight fails"
    );
}
