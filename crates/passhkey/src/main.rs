mod import_key;
mod key_sync;
mod pair_transport;

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand};
use passhkey_crypto::keys::SshPublicKey;
use passhkey_protocol::envelope::PasshkeyEnvelope;
use passhkey_protocol::types::PublicKeySummary;
use passhkey_protocol::unix_now;
use tracing::{info, warn};
use zeroize::Zeroizing;

use passhkey::config::{AttestationConfig, Config, default_config_path, default_state_path};
#[cfg(feature = "relay")]
use passhkey::control_ipc::DaemonStatus;
use passhkey::control_ipc::{
    ControlRequest, ControlResponse, ControlServerState, call_control, call_control_timeout,
    control_socket_path, probe_daemon_status,
};
use passhkey::hardware_attestation::{self, AttestationPolicy, VerifiedAttestation};
use passhkey::pairing_flow::{
    PAIRING_TTL_SECS, PairingSession, RejectedPairFlight, ReplacedPairing, VerifiedPairAck,
    render_terminal_qr,
};
#[cfg(feature = "relay")]
use passhkey::start_server::LaunchOptions;
use passhkey::start_server::{self, RestartOutcome, StartOutcome, StopOutcome};
use passhkey::state::AgentState;
#[cfg(feature = "bluetooth")]
use passhkey::transport::PhoneTransport;
use passhkey::transport::SignCoordinator;
use passhkey::util::{sanitize_terminal_str, sanitize_terminal_str_limited};

use import_key::{interrupt, until_interrupt};
use pair_transport::CompleteOutcome;

const MAX_PHONE_NAME_CHARS: usize = 64;
const ABORT_PAIR_TIMEOUT: Duration = Duration::from_secs(2);
const AGENT_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// Sentinel error returned on Ctrl-C so `run_cli` unwinds and drops/zeroizes all
/// secret buffers before `main` exits with code 130.
#[derive(Debug)]
pub(crate) struct CliInterrupted;

impl std::fmt::Display for CliInterrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("interrupted")
    }
}

impl std::error::Error for CliInterrupted {}

#[derive(Debug, Clone, Default, Args)]
struct AttestationArgs {
    /// Skip Android Keystore hardware attestation, verified boot, revocation, and app pinning
    #[arg(long)]
    no_verify_hardware: bool,
    /// Override expected Android package name in attestationApplicationId (tag 709)
    #[arg(long, value_name = "PACKAGE")]
    app_package: Option<String>,
    /// Override allowed 64-hex SHA-256 APK signing certificate digest(s) (repeatable)
    #[arg(long, value_name = "HEX", conflicts_with = "disable_app_pinning")]
    app_signing_cert_sha256: Vec<String>,
    /// Disable Android package and APK signing certificate pinning (e.g. for self-built APKs)
    #[arg(long, conflicts_with = "app_signing_cert_sha256")]
    disable_app_pinning: bool,
    /// Allow an additional 64-hex non-zero SHA-256 AVB verifiedBootKey for locked SelfSigned boot (repeatable)
    #[arg(long, value_name = "HEX")]
    allow_verified_boot_key: Vec<String>,
    /// Do not trust GrapheneOS's signed attestation.json for locked SelfSigned boot
    #[arg(long)]
    no_trust_grapheneos: bool,
}

impl AttestationArgs {
    fn resolve(&self, base: &AttestationConfig) -> Result<Option<AttestationPolicy>> {
        let mut merged = base.clone();
        if let Some(ref pkg) = self.app_package {
            merged.app_package = pkg.clone();
        }
        if !self.app_signing_cert_sha256.is_empty() {
            merged.app_signing_cert_sha256 = self.app_signing_cert_sha256.clone();
            merged.disable_app_pinning = false;
        }
        if self.disable_app_pinning {
            merged.disable_app_pinning = true;
        }
        if !self.allow_verified_boot_key.is_empty() {
            merged
                .allowed_verified_boot_keys
                .extend(self.allow_verified_boot_key.iter().cloned());
        }
        if self.no_trust_grapheneos {
            merged.trust_grapheneos = false;
        }
        if self.no_verify_hardware {
            merged.validate()?;
            return Ok(None);
        }
        merged.to_policy().map(Some)
    }
}

#[derive(Parser)]
#[command(
    name = "passhkey",
    version,
    about = "Passkey-style hardware-backed SSH agent companion",
    with_agent_help()
)]
struct Cli {
    /// Path to config.toml
    #[arg(long, global = true, hide = true)]
    config: Option<PathBuf>,

    /// Path to state.json
    #[arg(long, global = true, hide = true)]
    state: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

trait AgentHelp {
    fn with_agent_help(self) -> Self;
}

impl AgentHelp for clap::Command {
    fn with_agent_help(self) -> Self {
        // Clap supports one subcommand heading. Render the sections separately on help-only
        // commands so the parser still sees all subcommands as ordinary, visible commands.
        let mut help = self.clone();
        let mut agent_help = clap::Command::new("agent-management")
            .disable_help_flag(true)
            .disable_help_subcommand(true)
            .subcommand_help_heading("Agent management")
            .help_template("{all-args}");
        for name in ["agent", "start-agent", "restart-agent", "kill-agent"] {
            let subcommand = self.find_subcommand(name).expect("agent subcommand exists");
            agent_help = agent_help.subcommand(subcommand.clone());
            help = help.mut_subcommand(name, |cmd| cmd.hide(true));
        }
        let agent_help = agent_help.render_help().ansi().to_string();
        let help = help
            .before_help(agent_help.trim_end().to_owned())
            .help_template(concat!(
                "{about-with-newline}\n{usage-heading} {usage}\n\n",
                "{before-help}{all-args}{after-help}"
            ))
            .render_long_help();
        self.override_help(help)
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Run the SSH agent in the foreground (sole writer of state.json + control IPC)
    Agent {
        // The launching sync command will refresh the keys itself.
        #[arg(long, hide = true)]
        skip_startup_sync: bool,
    },
    /// Start the SSH agent in the background if not already running (use `-q` for SSH Match exec)
    StartAgent {
        /// Suppress status output on success (for non-interactive use like OpenSSH Match exec)
        #[arg(short, long)]
        quiet: bool,
    },
    /// Stop the running SSH agent (if any) and start a fresh background agent
    RestartAgent,
    /// Stop the running SSH agent
    KillAgent,
    /// Pair this desktop with a Passhkey phone via QR code
    #[cfg_attr(
        feature = "relay",
        doc = "Relay pairing starts the agent to keep the connection open."
    )]
    Pair {
        /// Replace an existing paired phone without needing access to the old phone
        #[arg(long)]
        replace: bool,
        #[cfg(feature = "bluetooth")]
        /// Pair over Bluetooth LE without connecting to the relay
        #[arg(long)]
        ble_only: bool,
        #[command(flatten)]
        attestation: AttestationArgs,
    },
    /// List and manage SSH keys from the paired phone
    Keys {
        #[command(subcommand)]
        command: Option<KeyCommands>,
    },
    /// Refresh SSH keys from the paired phone and show what changed
    ///
    /// Starts the agent if needed for an active relay pairing.
    Sync,
    /// Show active paired phone & transport status
    Device,
    /// Print an OpenSSH config snippet (`Match exec` + `IdentityAgent`) for this binary
    SshConfig,
}

#[derive(Subcommand)]
enum KeyCommands {
    /// List cached SSH public keys from the paired phone
    List {
        /// Output in OpenSSH authorized_keys format
        #[arg(long)]
        authorized_keys: bool,
    },
    /// Attach an OpenSSH user certificate, replacing previous ones from the same CA
    AttachCert { file: PathBuf },
    /// Sign and attach OpenSSH user certificates, replacing previous ones from the same CA
    Sign {
        /// OpenSSH CA private key file (used locally, never sent to the phone)
        #[arg(long, value_name = "FILE")]
        ca: PathBuf,
        /// SSH login principal (default: current local username; repeat to authorize several)
        #[arg(short = 'n', long = "principal", value_name = "NAME")]
        principals: Vec<String>,
        /// Days until the certificates expire (default: 90, max: 36500)
        #[arg(
            long,
            value_name = "DAYS",
            value_parser = clap::value_parser!(u32).range(1..=i64::from(import_key::MAX_CERT_VALID_DAYS)),
            conflicts_with = "no_expiry"
        )]
        valid_days: Option<u32>,
        /// Issue perpetual certificates with no expiration timestamp
        #[arg(long, conflicts_with = "valid_days")]
        no_expiry: bool,
        /// Pre-approve signing only the specified subject key SHA-256 fingerprint(s) (`SHA256:...`)
        #[arg(long = "key-fingerprint", value_name = "SHA256:...")]
        key_fingerprints: Vec<String>,
    },
    /// Import via Android secure hardware after biometric approval (hybrids use sealed software signing)
    Import {
        file: PathBuf,
        #[command(flatten)]
        attestation: AttestationArgs,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Error: failed to initialize async runtime: {err:#}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run_cli(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) if err.is::<CliInterrupted>() => {
            // `run_cli` has already unwound and dropped/zeroized all locals; do not
            // wait on a detached `spawn_blocking` stdin read after Ctrl-C.
            rt.shutdown_background();
            ExitCode::from(130)
        }
        Err(err) => {
            eprintln!("Error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run_cli(cli: Cli) -> Result<()> {
    let cfg_path = match cli.config.clone() {
        Some(path) => path,
        None => default_config_path()?,
    };
    let state_path = match cli.state.clone() {
        Some(path) => path,
        None => default_state_path()?,
    };

    if !matches!(
        cli.command,
        Commands::StartAgent { quiet: true } | Commands::SshConfig
    ) {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "passhkey=info".into()),
            )
            .init();
    }

    match cli.command {
        Commands::StartAgent { quiet } => {
            let cfg = Config::load_or_default(&cfg_path)?;
            let outcome = start_server::start_server(
                &cfg.agent.socket_path,
                cli.config.as_deref(),
                cli.state.as_deref(),
            )?;
            if !quiet {
                match outcome {
                    StartOutcome::Started => {
                        println!(
                            "Started passhkey agent ({})",
                            cfg.agent.socket_path.display()
                        );
                    }
                    StartOutcome::AlreadyRunning => {
                        println!(
                            "Passhkey agent is already running ({})",
                            cfg.agent.socket_path.display()
                        );
                    }
                }
            }
        }
        Commands::RestartAgent => {
            let cfg = Config::load_or_default(&cfg_path)?;
            match start_server::restart_server(
                &cfg.agent.socket_path,
                &state_path,
                cli.config.as_deref(),
                cli.state.as_deref(),
            )
            .await?
            {
                RestartOutcome::Restarted => {
                    println!(
                        "Restarted passhkey agent ({})",
                        cfg.agent.socket_path.display()
                    );
                }
                RestartOutcome::Started => {
                    println!(
                        "Started passhkey agent ({})",
                        cfg.agent.socket_path.display()
                    );
                }
            }
        }
        Commands::KillAgent => {
            let cfg = Config::load_or_default(&cfg_path)?;
            match start_server::kill_server(&cfg.agent.socket_path, &state_path).await? {
                StopOutcome::Stopped => {
                    println!(
                        "Stopped passhkey agent ({})",
                        cfg.agent.socket_path.display()
                    );
                }
                StopOutcome::NotRunning => {
                    println!(
                        "Passhkey agent is not running ({})",
                        cfg.agent.socket_path.display()
                    );
                }
            }
        }
        Commands::SshConfig => {
            let cfg = Config::load_or_default(&cfg_path)?;
            let exe = std::env::current_exe().context("locating passhkey executable")?;
            let config_abs = cli.config.as_deref().map(resolve_abs_path).transpose()?;
            let state_abs = cli.state.as_deref().map(resolve_abs_path).transpose()?;
            print!(
                "{}",
                format_ssh_config(
                    &exe,
                    &cfg.agent.socket_path,
                    config_abs.as_deref(),
                    state_abs.as_deref(),
                    ExecShell::detect(),
                )?
            );
        }
        Commands::Keys { command } => run_keys(command, &cfg_path, &state_path).await?,
        Commands::Sync => {
            let cfg = Config::load_or_default(&cfg_path)?;
            let before = fetch_cached_keys(&cfg, &state_path).await?;
            let after = sync_keys(&cfg, &state_path, Some(&cfg_path)).await?;
            print!("{}", key_sync::format_changes(&before, &after));
        }
        Commands::Device => run_device(&cfg_path, state_path).await?,
        Commands::Pair {
            replace,
            #[cfg(feature = "bluetooth")]
            ble_only,
            attestation,
        } => {
            #[cfg(not(feature = "bluetooth"))]
            let ble_only = false;
            run_pair(&cfg_path, state_path, replace, ble_only, &attestation).await?;
        }
        Commands::Agent { skip_startup_sync } => {
            run_agent(&cfg_path, state_path, skip_startup_sync).await?;
        }
    }

    Ok(())
}

async fn run_keys(command: Option<KeyCommands>, cfg_path: &Path, state_path: &Path) -> Result<()> {
    let Some(command) = command else {
        use clap::CommandFactory;

        let mut cli = Cli::command();
        cli.build();
        cli.find_subcommand_mut("keys")
            .expect("keys subcommand exists")
            .print_help()?;
        return Ok(());
    };

    let cfg = Config::load_or_default(cfg_path)?;
    match command {
        KeyCommands::List { authorized_keys } => {
            let keys = fetch_cached_keys(&cfg, state_path).await?;
            if keys.is_empty() {
                const EMPTY_MSG: &str = "No SSH keys available (generate a key in the Passhkey app, then run `passhkey sync`).";
                if authorized_keys {
                    eprintln!("{EMPTY_MSG}");
                } else {
                    println!("{EMPTY_MSG}");
                }
                return Ok(());
            }
            for k in keys {
                let pk = SshPublicKey::from_ssh_blob(&k.ssh_public_key_blob)?;
                let alg = pk.signing_algorithm()?.ssh_name();
                let safe_label = sanitize_terminal_str(&k.label);
                if authorized_keys {
                    println!("{}", pk.to_authorized_key(Some(&safe_label))?);
                } else {
                    println!(
                        "{}  {alg}  {safe_label}  [{:?} / {:?} / {:?}]",
                        pk.fingerprint_sha256(),
                        k.protection_tier,
                        k.security_level,
                        k.auth_policy
                    );
                    for cert in &k.certificates {
                        println!(
                            "  {} (CA {})",
                            sanitize_terminal_str(cert.algorithm()),
                            sanitize_terminal_str(cert.issuer())
                        );
                    }
                }
            }
            Ok(())
        }
        KeyCommands::Import { file, attestation } => {
            let policy = attestation.resolve(&cfg.attestation)?;
            import_key::run(&cfg, state_path, &file, policy).await
        }
        KeyCommands::AttachCert { file } => {
            import_key::attach_certificate(&cfg, state_path, &file).await
        }
        KeyCommands::Sign {
            ca,
            principals,
            valid_days,
            no_expiry,
            key_fingerprints,
        } => {
            let validity = import_key::CertificateValidity::from_cli(valid_days, no_expiry)?;
            import_key::sign_certificates(
                &cfg,
                state_path,
                &ca,
                import_key::SignCertificatesOptions {
                    principals,
                    validity,
                    key_fingerprints,
                },
            )
            .await
        }
    }
}

async fn run_device(cfg_path: &Path, state_path: PathBuf) -> Result<()> {
    let cfg = Config::load_or_default(cfg_path)?;
    let ctrl_sock = control_socket_path(&cfg.agent.socket_path);
    let (id_fp, paired) =
        if let Some(status) = probe_daemon_status(&ctrl_sock, Some(&state_path)).await? {
            (status.agent_id_fingerprint, status.paired_phone)
        } else if let Some(state) = AgentState::load_readonly_if_exists(state_path)? {
            let (fp, phone, _) = state.status_snapshot().await;
            (fp, phone)
        } else {
            ("(not initialized)".to_owned(), None)
        };

    println!(
        "Desktop hostname : {}",
        sanitize_terminal_str(&cfg.agent.hostname)
    );
    println!("Desktop ID hash  : {id_fp}");
    println!(
        "Bluetooth LE     : {}",
        if !cfg!(feature = "bluetooth") {
            "not compiled in"
        } else if cfg.bluetooth.enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    println!(
        "WebSocket relay  : {}",
        if !cfg!(feature = "relay") {
            "not compiled in"
        } else {
            cfg.wake_url()
        }
    );
    match paired {
        Some(phone) => {
            println!(
                "Paired phone     : {}",
                sanitize_terminal_str_limited(&phone.phone_name, MAX_PHONE_NAME_CHARS)
            );
            println!(
                "Phone fingerprint: {}",
                passhkey::pairing_flow::phone_identity_short_fp(&phone.phone_id_pk)
            );
            println!("Pairing ID       : {}", hex::encode(phone.pairing_id));
            println!("Cached SSH keys  : {}", phone.cached_keys.len());
        }
        None => println!("Paired phone     : (none)"),
    }
    Ok(())
}

fn merge_min_grapheneos_timestamp(policy: &mut Option<AttestationPolicy>, floor: Option<u64>) {
    if let Some(policy) = policy {
        policy.min_grapheneos_timestamp = match (policy.min_grapheneos_timestamp, floor) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
    }
}

#[cfg(feature = "relay")]
fn ensure_daemon_broker_matches(status: &DaemonStatus, expected_broker: [u8; 32]) -> Result<()> {
    let Some(daemon_broker) = status.wake_broker_id else {
        bail!(
            "running agent is not configured with a relay wake service; restart it with relay enabled or pass --ble-only"
        );
    };
    ensure!(
        daemon_broker == expected_broker,
        "pairing relay wake_url does not match the running agent's configured wake_url; restart the agent or use a matching --config"
    );
    Ok(())
}

fn ensure_interactive_pairing_tty(is_tty: bool) -> Result<()> {
    ensure!(
        is_tty,
        "refusing to pair without an interactive terminal (both stdin and stdout must be a TTY)"
    );
    Ok(())
}

async fn run_pair(
    cfg_path: &Path,
    state_path: PathBuf,
    replace: bool,
    ble_only: bool,
    attestation: &AttestationArgs,
) -> Result<()> {
    let cfg = Config::load_or_default(cfg_path)?;
    // Validate attestation policy, existing pairing state, daemon compatibility,
    // and interactive TTY BEFORE dialing the relay or spawning the agent.
    let mut attestation_policy = attestation.resolve(&cfg.attestation)?;

    #[cfg(feature = "relay")]
    let expected_broker = (!ble_only)
        .then(|| passhkey_protocol::remote::Broker::new(cfg.wake_url()).map(|b| b.id()))
        .transpose()?;

    let ctrl_sock = control_socket_path(&cfg.agent.socket_path);
    let daemon_status = probe_daemon_status(&ctrl_sock, Some(&state_path)).await?;
    let (already_paired, min_gos_ts) = if let Some(ref status) = daemon_status {
        #[cfg(feature = "relay")]
        if let Some(broker) = expected_broker {
            ensure_daemon_broker_matches(status, broker)?;
        }
        (
            status.paired_phone.is_some(),
            status.min_grapheneos_timestamp,
        )
    } else if let Some(snapshot) = AgentState::load_readonly_if_exists(state_path.clone())? {
        let (_, phone, ts) = snapshot.status_snapshot().await;
        (phone.is_some(), ts)
    } else {
        (false, None)
    };
    ensure!(
        replace || !already_paired,
        "this desktop is already paired; pass `passhkey pair --replace` to replace the paired phone"
    );
    ensure_interactive_pairing_tty(
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
    )?;
    merge_min_grapheneos_timestamp(&mut attestation_policy, min_gos_ts);

    if attestation_policy.is_none() {
        eprintln!(
            "Warning: hardware verification is disabled for pairing (Android Keystore attestation, verified boot, revocation, and app signing identity are NOT checked)."
        );
    }

    let (transport, remote) = pair_transport::PairingTransport::start(&cfg, ble_only).await?;

    // If the agent is running, drive pairing through its sole-writer control IPC so
    // `pair --replace` immediately revokes the live agent's pairing and in-flight requests.
    // The QR room is temporary: for relay pairing, have the daemon own the pairing from
    // the outset so its paired socket survives the CLI exiting.
    let daemon_live = daemon_status.is_some();
    #[cfg(feature = "relay")]
    let daemon_live = if !daemon_live && remote.is_some() {
        let status = start_relay_agent(&cfg, cfg_path, &state_path).await?;
        if let Some(broker) = expected_broker {
            ensure_daemon_broker_matches(&status, broker)?;
        }
        ensure!(
            replace || status.paired_phone.is_none(),
            "this desktop is already paired; pass `passhkey pair --replace` to replace the paired phone"
        );
        merge_min_grapheneos_timestamp(&mut attestation_policy, status.min_grapheneos_timestamp);
        true
    } else {
        daemon_live
    };

    if daemon_live {
        run_pair_via_daemon(
            &cfg,
            &ctrl_sock,
            transport,
            remote,
            replace,
            attestation_policy.as_ref(),
        )
        .await
    } else {
        run_pair_standalone(
            &cfg,
            state_path,
            transport,
            remote,
            replace,
            attestation_policy,
        )
        .await
    }
}

async fn abort_daemon_pair(ctrl_sock: &Path, channel_id_hex: &str) {
    let _ = call_control_timeout(
        ctrl_sock,
        &ControlRequest::AbortPair {
            channel_id_hex: channel_id_hex.to_owned(),
        },
        ABORT_PAIR_TIMEOUT,
    )
    .await;
}

async fn commit_pair_with_retry(ctrl_sock: &Path, channel_id_hex: &str) -> Result<ControlResponse> {
    // A lost reply is ambiguous: the daemon may already have committed. The
    // completed session returns the cached result when the request is retried.
    let request = ControlRequest::CommitPair {
        channel_id_hex: channel_id_hex.to_owned(),
    };
    match call_control(ctrl_sock, &request).await {
        Ok(response) => Ok(response),
        Err(first_err) => call_control(ctrl_sock, &request)
            .await
            .map_err(|retry_err| {
                retry_err.context(format!("initial commit IPC failed: {first_err:#}"))
            }),
    }
}

async fn verify_and_confirm_pairing<F: Future<Output = ()> + Unpin>(
    verified: &VerifiedPairAck,
    attestation_policy: Option<&AttestationPolicy>,
    interrupted: &mut F,
    mut record_timestamp: impl AsyncFnMut(u64) -> Result<()>,
) -> Result<()> {
    let attested = match attestation_policy {
        Some(policy) => {
            let att = until_interrupt(
                &mut *interrupted,
                hardware_attestation::verify_pairing_attestation(
                    &verified.attestation_chain,
                    &verified.attestation_challenge,
                    policy,
                ),
            )
            .await?
            .context("pairing hardware attestation verification failed")?;
            if let Some(ts) = att.grapheneos_timestamp {
                until_interrupt(&mut *interrupted, record_timestamp(ts)).await??;
            }
            Some(att)
        }
        None => None,
    };
    let app_pinned = attestation_policy.is_some_and(|p| p.expected_app.is_some());
    let name = verified.phone_name.clone();
    let fp = verified.phone_fingerprint.clone();
    let key_count = verified.key_count;
    let prompt = tokio::task::spawn_blocking(move || {
        confirm_paired_phone(&name, &fp, key_count, attested.as_ref(), app_pinned)
    });
    let confirmed = until_interrupt(interrupted, prompt)
        .await?
        .context("pairing confirmation prompt failed")??;
    ensure!(confirmed, "pairing aborted by user");
    Ok(())
}

fn report_replace_and_complete(replaced: ReplacedPairing, outcome: CompleteOutcome) {
    match replaced {
        ReplacedPairing::None => {}
        ReplacedPairing::SamePhone => {
            eprintln!(
                "Warning: rotated this desktop's identity key while replacing the pairing. Unpair the previous entry for this desktop in Passhkey on the phone to revoke its old PSK and wake grant."
            );
        }
        ReplacedPairing::DifferentPhone => {
            eprintln!(
                "Warning: replaced a pairing with a different phone. Unpair this desktop in Passhkey on the old phone to revoke its old PSK and wake grant."
            );
        }
    }
    match outcome {
        CompleteOutcome::Delivered => {}
        #[cfg(feature = "bluetooth")]
        CompleteOutcome::BleDeferred(msg) => {
            eprintln!(
                "Warning: pairing is saved on this desktop, but sending PairComplete over Bluetooth LE failed ({}). The phone will promote the pairing on the first authenticated request.",
                sanitize_terminal_str(&msg)
            );
        }
    }
}

async fn run_pair_via_daemon(
    cfg: &Config,
    ctrl_sock: &Path,
    transport: pair_transport::PairingTransport,
    remote: Option<passhkey_protocol::pairing::RelayOffer>,
    replace: bool,
    attestation_policy: Option<&AttestationPolicy>,
) -> Result<()> {
    let mut interrupted = std::pin::pin!(interrupt());
    let skip_attestation = attestation_policy.is_none();

    let start_resp = {
        let start_req = ControlRequest::StartPair {
            replace,
            remote,
            skip_attestation,
        };
        let start_fut = call_control(ctrl_sock, &start_req);
        tokio::pin!(start_fut);
        tokio::select! {
            biased;
            () = &mut interrupted => {
                // If Ctrl-C raced `StartPair`, wait briefly so we can abort any created session.
                if let Ok(Ok(ControlResponse::PairStarted { channel_id_hex, .. })) =
                    tokio::time::timeout(ABORT_PAIR_TIMEOUT, start_fut).await
                {
                    abort_daemon_pair(ctrl_sock, &channel_id_hex).await;
                }
                return Err(CliInterrupted.into());
            }
            resp = &mut start_fut => resp?,
        }
    };

    let (channel_id_hex, qr_uri, short_fingerprint, hello) = match start_resp {
        ControlResponse::PairStarted {
            channel_id_hex,
            qr_uri,
            short_fingerprint,
            hello,
            ..
        } => (channel_id_hex, qr_uri, short_fingerprint, hello),
        ControlResponse::Error { message } => bail!("{}", sanitize_terminal_str(&message)),
        _ => bail!("unexpected agent response"),
    };
    let banner_res = print_qr_banner(&qr_uri, &cfg.agent.hostname, &short_fingerprint);
    drop(qr_uri);
    if let Err(err) = banner_res {
        abort_daemon_pair(ctrl_sock, &channel_id_hex).await;
        return Err(err);
    }

    let ack_res = until_interrupt(
        &mut interrupted,
        transport.await_verified_ack(
            &hello,
            |server| {
                let channel_id_hex = channel_id_hex.clone();
                async move {
                    match call_control(
                        ctrl_sock,
                        &ControlRequest::ContinuePairing {
                            channel_id_hex,
                            server,
                        },
                    )
                    .await?
                    {
                        ControlResponse::PairingContinued { finished } => Ok(finished),
                        ControlResponse::Error { message } => {
                            bail!("{}", sanitize_terminal_str(&message))
                        }
                        _ => bail!("unexpected pairing continuation response"),
                    }
                }
            },
            |ack| {
                let channel_id_hex = channel_id_hex.clone();
                async move {
                    match call_control(
                        ctrl_sock,
                        &ControlRequest::VerifyPairAck {
                            channel_id_hex,
                            ack,
                        },
                    )
                    .await?
                    {
                        ControlResponse::PairAckVerified {
                            phone_name,
                            phone_fingerprint,
                            key_count,
                            attestation_chain,
                            attestation_challenge,
                            ..
                        } => Ok(VerifiedPairAck {
                            phone_name,
                            phone_fingerprint,
                            key_count,
                            attestation_chain,
                            attestation_challenge,
                        }),
                        ControlResponse::PairFlightRejected { message } => {
                            Err(RejectedPairFlight(sanitize_terminal_str(&message)).into())
                        }
                        ControlResponse::Error { message } => {
                            bail!("{}", sanitize_terminal_str(&message))
                        }
                        _ => bail!("unexpected verification response"),
                    }
                }
            },
            || {
                let channel_id_hex = channel_id_hex.clone();
                async move {
                    match call_control(
                        ctrl_sock,
                        &ControlRequest::ResetPairAttempt { channel_id_hex },
                    )
                    .await?
                    {
                        ControlResponse::PairAttemptReset { hello } => Ok(hello),
                        ControlResponse::Error { message } => {
                            bail!("{}", sanitize_terminal_str(&message))
                        }
                        _ => bail!("unexpected pairing reset response"),
                    }
                }
            },
        ),
    )
    .await
    .and_then(|r| r);

    let (verified, link) = match ack_res {
        Ok(v) => v,
        Err(err) => {
            abort_daemon_pair(ctrl_sock, &channel_id_hex).await;
            return Err(err);
        }
    };

    if let Err(err) = verify_and_confirm_pairing(
        &verified,
        attestation_policy,
        &mut interrupted,
        async |timestamp| match call_control(
            ctrl_sock,
            &ControlRequest::RecordGrapheneOsTimestamp { timestamp },
        )
        .await?
        {
            ControlResponse::GrapheneOsTimestampRecorded { .. } => Ok(()),
            ControlResponse::Error { message } => {
                bail!("{}", sanitize_terminal_str(&message))
            }
            _ => bail!("unexpected agent response recording attestation timestamp"),
        },
    )
    .await
    {
        abort_daemon_pair(ctrl_sock, &channel_id_hex).await;
        link.abort().await;
        return Err(err);
    }

    let commit_res = commit_pair_with_retry(ctrl_sock, &channel_id_hex).await;
    match commit_res {
        Ok(ControlResponse::PairCommitted {
            pairing_id_hex,
            pair_complete_bytes,
            phone_name,
            cached_keys,
            replaced,
        }) => {
            report_replace_and_complete(replaced, CompleteOutcome::Delivered);
            let complete_env = PasshkeyEnvelope::from_bytes(&pair_complete_bytes)?;
            let outcome = link.complete(&complete_env).await?;
            report_replace_and_complete(ReplacedPairing::None, outcome);
            report_pairing(
                &phone_name,
                &pairing_id_hex,
                &cached_keys,
                verified.key_count,
                sync_daemon_keys(ctrl_sock, Some(complete_env.header.route_handle)),
            )
            .await
        }
        Ok(ControlResponse::Error { message }) => {
            abort_daemon_pair(ctrl_sock, &channel_id_hex).await;
            link.abort().await;
            bail!("pairing commit failed: {}", sanitize_terminal_str(&message));
        }
        Ok(_) => {
            abort_daemon_pair(ctrl_sock, &channel_id_hex).await;
            link.abort().await;
            bail!("unexpected commit response");
        }
        Err(err) => {
            abort_daemon_pair(ctrl_sock, &channel_id_hex).await;
            link.abort().await;
            Err(err)
        }
    }
}

async fn run_pair_standalone(
    cfg: &Config,
    state_path: PathBuf,
    transport: pair_transport::PairingTransport,
    remote: Option<passhkey_protocol::pairing::RelayOffer>,
    replace: bool,
    mut attestation_policy: Option<AttestationPolicy>,
) -> Result<()> {
    // Hold the exclusive state file lock so an agent starting concurrently cannot race with commit.
    let state = AgentState::load_or_create_exclusive(state_path)?;
    if state.paired_phone().await.is_some() && !replace {
        bail!(
            "this desktop is already paired; pass `passhkey pair --replace` to replace the paired phone"
        );
    }
    merge_min_grapheneos_timestamp(
        &mut attestation_policy,
        state.min_grapheneos_timestamp().await,
    );
    let skip_attestation = attestation_policy.is_none();
    let session = PairingSession::start_with_policy(
        &state,
        cfg.agent.hostname.clone(),
        remote,
        replace,
        skip_attestation,
    )
    .await?;
    let qr_uri = Zeroizing::new(session.qr.to_uri()?);
    let banner_res = print_qr_banner(
        &qr_uri,
        &cfg.agent.hostname,
        &session.qr.short_fingerprint(),
    );
    drop(qr_uri);
    banner_res?;

    let mut interrupted = std::pin::pin!(interrupt());
    let hello_clone = session.hello.clone();
    let session = tokio::sync::Mutex::new(session);
    let (verified, link) = until_interrupt(
        &mut interrupted,
        transport.await_verified_ack(
            &hello_clone,
            |server| {
                let session = &session;
                async move { session.lock().await.continue_handshake(&server, unix_now()) }
            },
            |ack| {
                let session = &session;
                async move { session.lock().await.verify_ack(&ack, unix_now()) }
            },
            || {
                let session = &session;
                async move { session.lock().await.reset_attempt() }
            },
        ),
    )
    .await??;
    let mut session = session.into_inner();

    if let Err(err) = verify_and_confirm_pairing(
        &verified,
        attestation_policy.as_ref(),
        &mut interrupted,
        async |timestamp| {
            state.record_grapheneos_timestamp(timestamp).await?;
            Ok(())
        },
    )
    .await
    {
        link.abort().await;
        return Err(err);
    }

    let committed = match session.commit_verified_ack(&state, unix_now()).await {
        Ok(c) => c,
        Err(e) => {
            link.abort().await;
            return Err(e);
        }
    };
    report_replace_and_complete(committed.replaced, CompleteOutcome::Delivered);
    let phone = state.paired_phone().await.context("pairing committed")?;
    let outcome = link.complete(&committed.complete_envelope).await?;
    report_replace_and_complete(ReplacedPairing::None, outcome);
    report_pairing(
        &phone.phone_name,
        &hex::encode(phone.pairing_id),
        &phone.cached_keys,
        verified.key_count,
        sync_standalone(cfg, state),
    )
    .await
}

fn spawn_agent_signal_handler(
    shutdown_tx: tokio::sync::watch::Sender<bool>,
) -> Result<tokio::task::JoinHandle<()>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).context("registering SIGTERM handler")?;
        let mut sigint = signal(SignalKind::interrupt()).context("registering SIGINT handler")?;
        Ok(tokio::spawn(async move {
            let name = tokio::select! {
                _ = sigterm.recv() => "SIGTERM",
                _ = sigint.recv() => "SIGINT",
            };
            info!(signal = name, "received shutdown signal");
            let _ = shutdown_tx.send(true);
        }))
    }
    #[cfg(not(unix))]
    {
        Ok(tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                info!("received Ctrl-C shutdown signal");
                let _ = shutdown_tx.send(true);
            }
        }))
    }
}

async fn run_agent(cfg_path: &Path, state_path: PathBuf, skip_startup_sync: bool) -> Result<()> {
    let cfg = Config::load_or_default(cfg_path)?;
    let state = AgentState::load_or_create_exclusive(state_path)?;

    // Keep the same coordinator (and its relay connection) for the life of the agent.
    let coordinator = Arc::new(phone_coordinator(&cfg, Arc::clone(&state))?);
    if !coordinator.has_transports() {
        warn!("no phone transport is enabled in this build and configuration");
    }

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let signal_task = spawn_agent_signal_handler(shutdown_tx.clone())?;
    let ctrl_state = ControlServerState::new(Arc::clone(&state), cfg.agent.hostname.clone())
        .with_coordinator(Arc::clone(&coordinator))
        .with_shutdown(shutdown_tx);
    #[cfg(feature = "relay")]
    let ctrl_state = ctrl_state
        .with_wake_broker_id(passhkey_protocol::remote::Broker::new(cfg.wake_url())?.id());
    let ctrl_state = Arc::new(ctrl_state);
    let ctrl_path = control_socket_path(&cfg.agent.socket_path);

    coordinator.watch_key_changes();
    let startup_sync = if !skip_startup_sync {
        let coordinator = Arc::clone(&coordinator);
        Some(tokio::spawn(async move {
            coordinator.sync_keys_on_startup().await
        }))
    } else {
        None
    };

    info!("export SSH_AUTH_SOCK={}", cfg.agent.socket_path.display());

    #[cfg(unix)]
    use passhkey::ssh_agent::serve_unix_socket_with_shutdown as serve_agent;
    #[cfg(windows)]
    use passhkey::ssh_agent::serve_windows_pipe_with_shutdown as serve_agent;

    // Poll control first so a bind failure never exposes an unmanageable SSH agent.
    let result = tokio::try_join!(
        biased;
        passhkey::control_ipc::serve_control(&ctrl_path, ctrl_state),
        serve_agent(
            &cfg.agent.socket_path,
            cfg.agent.hostname,
            Arc::clone(&coordinator),
            shutdown_rx,
        ),
    );
    signal_task.abort();
    if let Some(startup_sync) = startup_sync {
        startup_sync.abort();
    }
    coordinator.shutdown(AGENT_SHUTDOWN_GRACE).await;
    result?;
    info!("passhkey agent stopped");
    Ok(())
}

fn print_qr_banner(uri: &str, hostname: &str, short_fp: &str) -> Result<()> {
    let is_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    print_qr_banner_with_io(uri, hostname, short_fp, is_tty, &mut std::io::stdout())
}

fn print_qr_banner_with_io(
    uri: &str,
    hostname: &str,
    short_fp: &str,
    is_tty: bool,
    out: &mut impl Write,
) -> Result<()> {
    ensure_interactive_pairing_tty(is_tty)?;
    writeln!(out, "Scan this QR code in Passhkey on your phone:\n")?;
    writeln!(out, "{}", render_terminal_qr(uri)?)?;
    writeln!(out, "\nPairing URI        : {uri}")?;
    writeln!(
        out,
        "Desktop hostname   : {}",
        sanitize_terminal_str(hostname)
    )?;
    writeln!(out, "Verification code  : {short_fp}")?;
    writeln!(out, "Expires in         : {} seconds\n", PAIRING_TTL_SECS)?;
    Ok(())
}

fn confirm_paired_phone(
    phone_name: &str,
    phone_fingerprint: &str,
    key_count: usize,
    attestation: Option<&VerifiedAttestation>,
    app_pinned: bool,
) -> Result<bool> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let is_tty = stdin.is_terminal() && stdout.is_terminal();
    confirm_paired_phone_with_io(
        phone_name,
        phone_fingerprint,
        key_count,
        attestation,
        app_pinned,
        is_tty,
        &mut stdin.lock(),
        &mut stdout,
    )
}

#[allow(clippy::too_many_arguments)]
fn confirm_paired_phone_with_io(
    phone_name: &str,
    phone_fingerprint: &str,
    key_count: usize,
    attestation: Option<&VerifiedAttestation>,
    app_pinned: bool,
    is_tty: bool,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<bool> {
    ensure_interactive_pairing_tty(is_tty)?;
    writeln!(out, "\nPhone responded to pairing request:")?;
    writeln!(
        out,
        "  Phone name        : {}",
        sanitize_terminal_str_limited(phone_name, MAX_PHONE_NAME_CHARS)
    )?;
    writeln!(out, "  Phone fingerprint : {phone_fingerprint}")?;
    writeln!(out, "  SSH keys          : {key_count}")?;
    match attestation {
        Some(att) => write!(out, "{}", att.format_lines(app_pinned))?,
        None => writeln!(out, "  Attestation       : SKIPPED (--no-verify-hardware)")?,
    }
    writeln!(
        out,
        "Verify that the phone fingerprint shown in the Passhkey app matches {phone_fingerprint}."
    )?;
    write!(out, "Confirm pairing with this phone? [y/N]: ")?;
    out.flush()?;
    let mut line = String::new();
    input.read_line(&mut line)?;
    let ans = line.trim().to_ascii_lowercase();
    Ok(ans == "y" || ans == "yes")
}

async fn report_pairing(
    name: &str,
    pairing_id: &str,
    keys: &[PublicKeySummary],
    key_count: usize,
    sync: impl std::future::Future<Output = Result<Vec<PublicKeySummary>>>,
) -> Result<()> {
    let name = sanitize_terminal_str_limited(name, MAX_PHONE_NAME_CHARS);
    println!("Paired with {name} (pairing ID: {pairing_id})!");
    if key_count > keys.len() {
        // Poll the sync future only when the pairing acknowledgement deferred the cache.
        let fetched = sync.await.context(
            "Pairing saved, but the initial key sync failed. Run `passhkey sync` to retry",
        )?;
        return print_paired_authorized_keys(&fetched);
    }
    print_paired_authorized_keys(keys)
}

fn print_paired_authorized_keys(keys: &[PublicKeySummary]) -> Result<()> {
    if keys.is_empty() {
        println!(
            "\nNo SSH keys on phone yet. Generate a key in Passhkey, run `passhkey sync`, then use `passhkey keys list --authorized-keys` to list them."
        );
        return Ok(());
    }
    println!("\nAdd to ~/.ssh/authorized_keys:");
    for k in keys {
        let pk = SshPublicKey::from_ssh_blob(&k.ssh_public_key_blob)?;
        let alg = pk.signing_algorithm()?.ssh_name();
        let safe_label = sanitize_terminal_str(&k.label);
        println!("  {}", pk.to_authorized_key(Some(&safe_label))?);
        println!("  # {} ({alg})", pk.fingerprint_sha256());
    }
    Ok(())
}

fn phone_coordinator(cfg: &Config, state: Arc<AgentState>) -> Result<SignCoordinator> {
    #[cfg(feature = "bluetooth")]
    let local: Vec<Arc<dyn PhoneTransport>> = if cfg.bluetooth.enabled {
        vec![Arc::new(passhkey::bluetooth::Transport::new(
            Duration::from_secs(5),
        ))]
    } else {
        Vec::new()
    };
    #[cfg(not(feature = "bluetooth"))]
    let local = Vec::new();
    let coordinator = SignCoordinator::with_reachability_timeout(
        #[cfg(feature = "relay")]
        Arc::clone(&state),
        #[cfg(not(feature = "relay"))]
        state,
        local,
        cfg.timeout.device,
        cfg.timeout.signing,
    );
    #[cfg(feature = "relay")]
    let coordinator = coordinator.with_remote_transport(Arc::new(passhkey::relay::Transport::new(
        state,
        cfg.wake_url(),
    )?));
    Ok(coordinator)
}

async fn sync_daemon_keys(
    socket: &Path,
    expected: Option<[u8; 16]>,
) -> Result<Vec<PublicKeySummary>> {
    let keys = match call_control(socket, &ControlRequest::SyncKeys).await? {
        ControlResponse::KeysSynced { keys } => keys,
        ControlResponse::Error { message } => {
            bail!("key sync failed: {}", sanitize_terminal_str(&message))
        }
        _ => bail!("unexpected agent response to SyncKeys"),
    };
    if let Some(pairing_id) = expected {
        let status = call_control(socket, &ControlRequest::GetStatus).await?;
        if !matches!(status, ControlResponse::Status { paired_phone: Some(p), .. } if p.pairing_id == pairing_id)
        {
            bail!("phone pairing changed during key sync");
        }
    }
    Ok(keys)
}

#[cfg(feature = "relay")]
async fn start_relay_agent(
    cfg: &Config,
    config_path: &Path,
    state_path: &Path,
) -> Result<DaemonStatus> {
    start_server::start_server_with_options(
        &cfg.agent.socket_path,
        Some(config_path),
        Some(state_path),
        LaunchOptions {
            skip_startup_sync: true,
        },
    )
    .context("starting the passhkey agent for relay access")?;
    // A concurrent start-agent may have seen the SSH socket before the
    // control endpoint was ready. Never fall back to a second writer.
    let ctrl_sock = control_socket_path(&cfg.agent.socket_path);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(status) = probe_daemon_status(&ctrl_sock, Some(state_path)).await? {
                return Ok::<_, anyhow::Error>(status);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .context("waiting for the agent control endpoint")?
}

async fn sync_keys(
    cfg: &Config,
    state_path: &Path,
    #[cfg_attr(not(feature = "relay"), allow(unused_variables))] auto_start_config: Option<&Path>,
) -> Result<Vec<PublicKeySummary>> {
    let ctrl_sock = control_socket_path(&cfg.agent.socket_path);
    if probe_daemon_status(&ctrl_sock, Some(state_path))
        .await?
        .is_some()
    {
        return sync_daemon_keys(&ctrl_sock, None).await;
    }
    #[cfg(feature = "relay")]
    if let Some(config_path) = auto_start_config
        && let Some(snapshot) = AgentState::load_readonly_if_exists(state_path.to_path_buf())?
        && let Some(phone) = snapshot.paired_phone().await
        && passhkey::relay::pairing_enabled(
            &passhkey_protocol::remote::Broker::new(cfg.wake_url())?,
            &phone,
        )
    {
        // Make the decision from a snapshot; only the new agent takes the writer lock.
        start_relay_agent(cfg, config_path, state_path).await?;
        return sync_daemon_keys(&ctrl_sock, None).await;
    }
    // Keep the exclusive writer lock across the entire network sync and commit.
    let state = AgentState::load_or_create_exclusive(state_path.to_path_buf())?;
    sync_standalone(cfg, state).await
}

async fn sync_standalone(cfg: &Config, state: Arc<AgentState>) -> Result<Vec<PublicKeySummary>> {
    let coordinator = phone_coordinator(cfg, state)?;
    coordinator.sync_keys().await
}

async fn fetch_cached_keys(cfg: &Config, state_path: &Path) -> Result<Vec<PublicKeySummary>> {
    let ctrl_sock = control_socket_path(&cfg.agent.socket_path);
    if let Some(status) = probe_daemon_status(&ctrl_sock, Some(state_path)).await? {
        return Ok(status
            .paired_phone
            .map(|p| p.cached_keys)
            .unwrap_or_default());
    }
    let Some(state) = AgentState::load_readonly_if_exists(state_path.to_path_buf())? else {
        return Ok(Vec::new());
    };
    Ok(state.cached_keys().await)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecShell {
    Posix,
    Fish,
    Windows,
}

impl ExecShell {
    fn detect() -> Self {
        if cfg!(windows) {
            return Self::Windows;
        }
        Self::from_shell_env(std::env::var_os("SHELL").as_deref())
    }

    fn from_shell_env(shell: Option<&std::ffi::OsStr>) -> Self {
        if shell
            .and_then(|s| Path::new(s).file_name())
            .is_some_and(|name| name == "fish")
        {
            Self::Fish
        } else {
            Self::Posix
        }
    }
}

fn resolve_abs_path(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("resolving current working directory")?
            .join(path))
    }
}

fn normalize_ssh_path(path: &Path, use_forward_slashes: bool) -> String {
    let raw = path.to_string_lossy();
    if !use_forward_slashes {
        return raw.into_owned();
    }
    let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!("//{unc}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    };
    stripped.replace('\\', "/")
}

fn quote_exec_arg(arg: &str, shell: ExecShell) -> Result<String> {
    if shell == ExecShell::Windows && arg.contains(['%', '!']) {
        bail!("refusing to emit ssh-config: command path may expand Windows environment variables");
    }
    if !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/:._-%".contains(c))
    {
        return Ok(arg.to_string());
    }
    match shell {
        ExecShell::Windows => Ok(format!("\"{arg}\"")),
        ExecShell::Posix => Ok(format!("'{}'", arg.replace('\'', r"'\''"))),
        // Inside fish single quotes, `\` escapes `'` and `\` itself.
        ExecShell::Fish => Ok(format!(
            "'{}'",
            arg.replace('\\', r"\\").replace('\'', r"\'")
        )),
    }
}

fn quote_ssh_config_value(val: &str) -> String {
    if val.is_empty()
        || val.contains(['\'', '"', '#', '\\', '='])
        || val.contains(char::is_whitespace)
    {
        let escaped = val.replace('\\', r"\\").replace('"', r#"\""#);
        format!("\"{escaped}\"")
    } else {
        val.to_string()
    }
}

fn validate_and_escape_ssh_config_path(
    path: &Path,
    label: &str,
    use_forward_slashes: bool,
) -> Result<String> {
    let normalized = normalize_ssh_path(path, use_forward_slashes);
    if normalized.chars().any(|c| c.is_control() || c == '"') {
        bail!(
            "refusing to emit ssh-config: {label} path contains control characters or double quotes"
        );
    }
    // OpenSSH expands `%`-tokens in both `Match exec` and `IdentityAgent`.
    Ok(normalized.replace('%', "%%"))
}

fn format_ssh_config(
    exe: &Path,
    socket_path: &Path,
    config_arg: Option<&Path>,
    state_arg: Option<&Path>,
    shell: ExecShell,
) -> Result<String> {
    let windows = shell == ExecShell::Windows;
    let exec_arg = |path: &Path, label: &str| {
        let arg = validate_and_escape_ssh_config_path(path, label, windows)?;
        quote_exec_arg(&arg, shell)
    };
    let mut parts = vec![exec_arg(exe, "executable")?];
    if let Some(cfg) = config_arg {
        parts.push("--config".to_string());
        parts.push(exec_arg(cfg, "--config")?);
    }
    if let Some(state) = state_arg {
        parts.push("--state".to_string());
        parts.push(exec_arg(state, "--state")?);
    }
    parts.push("start-agent".to_string());
    parts.push("-q".to_string());

    let mut exec_cmd = parts.join(" ");
    // Win32-OpenSSH uses system(). Give cmd /c its own outer quotes to strip
    // when the executable is quoted, including when arguments are quoted too.
    if windows && exec_cmd.starts_with('"') {
        exec_cmd = format!("\"{exec_cmd}\"");
    }
    let exec_val = quote_ssh_config_value(&exec_cmd);
    let socket_abs = if windows || socket_path.is_absolute() || socket_path.has_root() {
        socket_path.to_path_buf()
    } else {
        resolve_abs_path(socket_path)?
    };
    let agent_path = validate_and_escape_ssh_config_path(&socket_abs, "socket", windows)?;
    // OpenSSH's `IdentityAgent` expands `${VAR}` with no escape mechanism (`$${VAR}`
    // and `\${VAR}` both still expand `${VAR}`).
    if agent_path.contains("${") {
        bail!("refusing to emit ssh-config: socket path contains '${{' which OpenSSH expands");
    }
    let agent_val = quote_ssh_config_value(&agent_path);

    Ok(format!(
        "Match exec {exec_val}\n    IdentityAgent {agent_val}\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pairing_syncs_only_when_the_ack_deferred_keys() {
        report_pairing("phone", "abc", &[], 0, async { panic!("unexpected sync") })
            .await
            .unwrap();
        let err = report_pairing("phone", "abc", &[], 5, async { bail!("offline") })
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("passhkey sync"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn commit_pair_retries_a_dropped_ipc_reply() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "passhkey_commit_retry_{}",
            hex::encode(passhkey_crypto::random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir(&dir).unwrap();
        let socket = dir.join("control.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            let mut len = [0u8; 4];
            first.read_exact(&mut len).await.unwrap();
            let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
            first.read_exact(&mut body).await.unwrap();
            drop(first);

            let (mut second, _) = listener.accept().await.unwrap();
            second.read_exact(&mut len).await.unwrap();
            let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
            second.read_exact(&mut body).await.unwrap();
            let response = br#"{"version":1,"message":{"status":"pair_aborted"}}"#;
            second
                .write_all(&(response.len() as u32).to_le_bytes())
                .await
                .unwrap();
            second.write_all(response).await.unwrap();
        });

        let response = commit_pair_with_retry(&socket, "channel").await.unwrap();
        assert!(matches!(response, ControlResponse::PairAborted));
        server.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cli_help_groups_agent_commands() {
        use clap::CommandFactory;

        let help = Cli::command().render_long_help().to_string();
        let (_, sections) = help.split_once("Agent management:\n").unwrap();
        let (agent, other) = sections.split_once("\n\nCommands:\n").unwrap();
        let commands: Vec<_> = agent
            .lines()
            .map(|line| line.split_whitespace().next().unwrap())
            .collect();
        assert_eq!(
            commands,
            ["agent", "start-agent", "restart-agent", "kill-agent"]
        );
        assert!(
            other
                .lines()
                .any(|line| line.trim_start().starts_with("keys "))
        );
        assert!(other.contains("Options:\n"));
    }

    #[test]
    fn cli_hides_path_overrides_but_still_accepts_them() {
        for args in [
            &["passhkey", "--help"][..],
            &["passhkey", "start-agent", "--help"][..],
        ] {
            let help = Cli::try_parse_from(args).err().unwrap();
            assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
            let help = help.to_string();
            assert!(!help.contains("--config"));
            assert!(!help.contains("--state"));
        }

        let cli = Cli::try_parse_from([
            "passhkey",
            "--config",
            "custom.toml",
            "start-agent",
            "--state",
            "custom.json",
        ])
        .unwrap();
        assert_eq!(cli.config.as_deref(), Some(Path::new("custom.toml")));
        assert_eq!(cli.state.as_deref(), Some(Path::new("custom.json")));
    }

    #[test]
    fn cli_exposes_sync_at_top_level_and_rejects_legacy_flags() {
        assert!(matches!(
            Cli::try_parse_from(["passhkey", "sync"]).unwrap().command,
            Commands::Sync
        ));
        let help = Cli::try_parse_from(["passhkey", "sync", "--help"])
            .err()
            .unwrap();
        assert!(
            help.to_string()
                .contains("Starts the agent if needed for an active relay pairing")
        );
        for flag in ["--sync", "--authorized-keys"] {
            let err = Cli::try_parse_from(["passhkey", "keys", flag])
                .err()
                .unwrap();
            assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
        }
    }

    #[test]
    fn cli_hides_agent_startup_sync_override() {
        let help = Cli::try_parse_from(["passhkey", "agent", "--help"])
            .err()
            .unwrap();
        assert!(!help.to_string().contains("--skip-startup-sync"));
        assert!(matches!(
            Cli::try_parse_from(["passhkey", "agent", "--skip-startup-sync"])
                .unwrap()
                .command,
            Commands::Agent {
                skip_startup_sync: true
            }
        ));
    }

    #[test]
    fn cli_keys_list_accepts_authorized_keys_format() {
        let cli = Cli::try_parse_from(["passhkey", "keys", "list", "--authorized-keys"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Keys {
                command: Some(KeyCommands::List {
                    authorized_keys: true
                }),
                ..
            }
        ));
    }

    #[test]
    fn cli_exposes_only_compiled_transports() {
        use clap::CommandFactory;
        let cli = Cli::command();
        let pair = cli
            .find_subcommand("pair")
            .expect("pair is always available");
        assert_eq!(
            pair.get_arguments()
                .any(|arg| arg.get_long() == Some("ble-only")),
            cfg!(feature = "bluetooth")
        );
    }

    #[test]
    fn cli_sign_accepts_defaults_and_principal_overrides() {
        let args = ["passhkey", "keys", "sign", "--ca", "work-ca"];
        let cli = Cli::try_parse_from(args).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Keys {
                command: Some(KeyCommands::Sign {
                    principals,
                    valid_days: None,
                    no_expiry: false,
                    key_fingerprints,
                    ..
                }),
                ..
            } if principals.is_empty() && key_fingerprints.is_empty()
        ));

        let overrides = [
            "--principal",
            "alice",
            "-n",
            "deploy",
            "--valid-days",
            "30",
            "--key-fingerprint",
            "SHA256:abc123",
        ];
        let cli = Cli::try_parse_from([args.as_slice(), &overrides].concat()).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Keys {
                command: Some(KeyCommands::Sign {
                    principals,
                    valid_days: Some(30),
                    no_expiry: false,
                    key_fingerprints,
                    ..
                }),
                ..
            } if principals == ["alice", "deploy"] && key_fingerprints == ["SHA256:abc123"]
        ));

        let no_expiry = Cli::try_parse_from([args.as_slice(), &["--no-expiry"]].concat()).unwrap();
        assert!(matches!(
            no_expiry.command,
            Commands::Keys {
                command: Some(KeyCommands::Sign {
                    valid_days: None,
                    no_expiry: true,
                    ..
                }),
                ..
            }
        ));

        assert!(Cli::try_parse_from([args.as_slice(), &["--valid-days", "0"]].concat()).is_err());
        assert!(
            Cli::try_parse_from([args.as_slice(), &["--valid-days", "36500"]].concat()).is_ok()
        );
        assert!(
            Cli::try_parse_from([args.as_slice(), &["--valid-days", "36501"]].concat()).is_err()
        );
        assert!(
            Cli::try_parse_from([args.as_slice(), &["--valid-days", "30", "--no-expiry"]].concat())
                .is_err()
        );
    }

    #[test]
    fn cli_attestation_args_override_config_and_fail_closed() {
        let digest = "aa".repeat(32);
        let boot_key = "bb".repeat(32);
        let base_boot = "cc".repeat(32);
        let base = AttestationConfig {
            disable_app_pinning: true,
            allowed_verified_boot_keys: vec![base_boot],
            ..Default::default()
        };

        let unpinned = AttestationArgs {
            app_package: Some("dev.example.passhkey".into()),
            ..Default::default()
        };
        assert!(unpinned.resolve(&AttestationConfig::default()).is_err());

        let cli = Cli::try_parse_from([
            "passhkey",
            "pair",
            "--app-package",
            "dev.example.passhkey",
            "--app-signing-cert-sha256",
            &digest,
            "--allow-verified-boot-key",
            &boot_key,
            "--no-trust-grapheneos",
        ])
        .unwrap();
        let Commands::Pair { attestation, .. } = cli.command else {
            unreachable!();
        };
        let policy = attestation.resolve(&base).unwrap().unwrap();
        assert!(!policy.trust_grapheneos);
        assert_eq!(
            policy.allowed_verified_boot_keys,
            vec![[0xcc; 32], [0xbb; 32]]
        );
        let expected = policy.expected_app.unwrap();
        assert_eq!(expected.package_name, "dev.example.passhkey");
        assert_eq!(expected.signing_cert_sha256_digests, vec![[0xaa; 32]]);

        // --app-signing-cert-sha256 conflicts with --disable-app-pinning.
        assert!(
            Cli::try_parse_from([
                "passhkey",
                "keys",
                "import",
                "id_ed25519",
                "--app-signing-cert-sha256",
                &digest,
                "--disable-app-pinning",
            ])
            .is_err()
        );

        let skip = Cli::try_parse_from(["passhkey", "pair", "--no-verify-hardware"]).unwrap();
        let Commands::Pair { attestation, .. } = skip.command else {
            unreachable!();
        };
        assert!(
            attestation
                .resolve(&AttestationConfig::default())
                .unwrap()
                .is_none()
        );

        let bad_hex =
            Cli::try_parse_from(["passhkey", "pair", "--app-signing-cert-sha256", "deadbeef"])
                .unwrap();
        let Commands::Pair { attestation, .. } = bad_hex.command else {
            unreachable!();
        };
        assert!(attestation.resolve(&AttestationConfig::default()).is_err());
    }

    #[test]
    fn qr_banner_and_confirm_require_tty_and_sanitize_and_truncate_phone_name() {
        use passhkey::hardware_attestation::{
            AttestationApplicationId, AttestedPackageInfo, SelfSignedSource, VerifiedBootState,
        };
        use passhkey_crypto::keys::HardwareSecurityLevel;

        let mut out = Vec::new();
        assert!(
            print_qr_banner_with_io(
                "passhkey://pair?secret",
                "host",
                "AAAA-BBBB",
                false,
                &mut out
            )
            .is_err()
        );
        assert!(
            out.is_empty(),
            "secret QR URI must never be printed without a TTY"
        );

        let mut input = std::io::Cursor::new(b"y\n");
        assert!(
            confirm_paired_phone_with_io(
                "pixel",
                "0000-1111-2222-3333-4444-5555-6666-7777",
                1,
                None,
                false,
                false,
                &mut input,
                &mut out,
            )
            .is_err()
        );
        assert!(out.is_empty());

        let long_name = format!("Pix\x1b[31mel{}", "x".repeat(100));
        let att = VerifiedAttestation {
            app_id: Some(AttestationApplicationId {
                packages: vec![AttestedPackageInfo {
                    package_name: "dev.jmgao.passhkey\x1b[0m".into(),
                    version: 3,
                }],
                signature_digests: vec![[0x12; 32]],
            }),
            security_level: HardwareSecurityLevel::StrongBox,
            boot_state: VerifiedBootState::SelfSigned {
                source: SelfSignedSource::Allowlist,
                verified_boot_key: [0x34; 32],
            },
            grapheneos_timestamp: None,
        };
        let mut input = std::io::Cursor::new(b"yes\n");
        let confirmed = confirm_paired_phone_with_io(
            &long_name,
            "0000-1111-2222-3333-4444-5555-6666-7777",
            2,
            Some(&att),
            true,
            true,
            &mut input,
            &mut out,
        )
        .unwrap();
        assert!(confirmed);
        let rendered = String::from_utf8(out).unwrap();
        assert!(!rendered.contains('\x1b'));
        let name_line = rendered
            .lines()
            .find_map(|l| l.strip_prefix("  Phone name        : "))
            .unwrap();
        assert!(name_line.chars().count() <= MAX_PHONE_NAME_CHARS + 1);
        assert!(rendered.contains("StrongBox"));
        assert!(rendered.contains("SelfSigned (allowlist, locked, verified_boot_key="));
        assert!(rendered.contains(&hex::encode([0x12; 32])));
        assert!(rendered.contains("matched configured pin"));
    }

    #[test]
    fn cli_rejects_yes_bypass_on_pair_and_keys_sign() {
        for flag in ["--yes", "-y"] {
            let pair_err = Cli::try_parse_from(["passhkey", "pair", flag])
                .err()
                .unwrap();
            assert_eq!(pair_err.kind(), clap::error::ErrorKind::UnknownArgument);

            let sign_err =
                Cli::try_parse_from(["passhkey", "keys", "sign", "--ca", "work-ca", flag])
                    .err()
                    .unwrap();
            assert_eq!(sign_err.kind(), clap::error::ErrorKind::UnknownArgument);
        }
    }

    #[test]
    fn format_ssh_config_windows_uses_forward_slashes() {
        let out = format_ssh_config(
            Path::new(r"D:\Projects\passhkey\target\release\passhkey.exe"),
            Path::new(r"\\.\pipe\passhkey-ssh-agent-S-1-5-21-4009781315-930632331-353800091-1000"),
            None,
            None,
            ExecShell::Windows,
        )
        .unwrap();
        assert_eq!(
            out,
            concat!(
                "Match exec \"D:/Projects/passhkey/target/release/passhkey.exe start-agent -q\"\n",
                "    IdentityAgent //./pipe/passhkey-ssh-agent-S-1-5-21-4009781315-930632331-353800091-1000\n",
            )
        );
    }

    #[test]
    fn format_ssh_config_strips_windows_verbatim_prefix() {
        let out = format_ssh_config(
            Path::new(r"\\?\D:\Projects\passhkey\passhkey.exe"),
            Path::new(r"\\.\pipe\passhkey-ssh-agent-test"),
            None,
            None,
            ExecShell::Windows,
        )
        .unwrap();
        assert_eq!(
            out,
            concat!(
                "Match exec \"D:/Projects/passhkey/passhkey.exe start-agent -q\"\n",
                "    IdentityAgent //./pipe/passhkey-ssh-agent-test\n",
            )
        );
    }

    #[test]
    fn format_ssh_config_unix_spaces_quoting_and_fish() {
        let out = format_ssh_config(
            Path::new("/usr/local/bin/passhkey"),
            Path::new("/Users/alice/Library/Application Support/dev.passhkey.passhkey/agent.sock"),
            None,
            None,
            ExecShell::Posix,
        )
        .unwrap();
        assert_eq!(
            out,
            concat!(
                "Match exec \"/usr/local/bin/passhkey start-agent -q\"\n",
                "    IdentityAgent \"/Users/alice/Library/Application Support/dev.passhkey.passhkey/agent.sock\"\n",
            )
        );

        let quoted = format_ssh_config(
            Path::new("/opt/o'brien/passhkey"),
            Path::new("/tmp/o'brien/#agent.sock"),
            None,
            None,
            ExecShell::Posix,
        )
        .unwrap();
        assert_eq!(
            quoted,
            concat!(
                r#"Match exec "'/opt/o'\\''brien/passhkey' start-agent -q""#,
                "\n    IdentityAgent \"/tmp/o'brien/#agent.sock\"\n",
            )
        );

        let fish = format_ssh_config(
            Path::new(r"/opt/o'brien/a\b"),
            Path::new("/tmp/a=b/agent.sock"),
            None,
            None,
            ExecShell::Fish,
        )
        .unwrap();
        assert_eq!(
            fish,
            concat!(
                r#"Match exec "'/opt/o\\'brien/a\\\\b' start-agent -q""#,
                "\n    IdentityAgent \"/tmp/a=b/agent.sock\"\n",
            )
        );
        assert_eq!(
            ExecShell::from_shell_env(Some(std::ffi::OsStr::new("/usr/bin/fish"))),
            ExecShell::Fish
        );
        assert_eq!(
            ExecShell::from_shell_env(Some(std::ffi::OsStr::new("/bin/zsh"))),
            ExecShell::Posix
        );
        assert_eq!(quote_ssh_config_value("#agent"), "\"#agent\"");
        assert_eq!(quote_ssh_config_value("=foo"), "\"=foo\"");

        // Relative socket path is absolutized on Unix.
        #[cfg(unix)]
        {
            let rel = format_ssh_config(
                Path::new("/usr/local/bin/passhkey"),
                Path::new("rel/agent.sock"),
                None,
                None,
                ExecShell::Posix,
            )
            .unwrap();
            let expected_sock = std::env::current_dir().unwrap().join("rel/agent.sock");
            assert!(rel.contains(&expected_sock.to_string_lossy().replace('%', "%%")));
        }

        // `${VAR}` cannot be escaped in OpenSSH IdentityAgent and must be rejected.
        assert!(
            format_ssh_config(
                Path::new("/usr/local/bin/passhkey"),
                Path::new("/tmp/${FOO}/agent.sock"),
                None,
                None,
                ExecShell::Posix,
            )
            .is_err()
        );
    }

    #[test]
    fn format_ssh_config_windows_quotes_for_cmd_and_openssh() {
        let with_spaces_exe = format_ssh_config(
            Path::new(r"C:\Program Files\Passhkey\passhkey.exe"),
            Path::new(r"\\.\pipe\passhkey-ssh-agent-test"),
            Some(Path::new(r"C:\Users\Alice\passhkey config.toml")),
            Some(Path::new(r"C:\Users\Alice & Bob (1)\state.json")),
            ExecShell::Windows,
        )
        .unwrap();
        assert_eq!(
            with_spaces_exe,
            concat!(
                r#"Match exec "\"\"C:/Program Files/Passhkey/passhkey.exe\" --config \"C:/Users/Alice/passhkey config.toml\" --state \"C:/Users/Alice & Bob (1)/state.json\" start-agent -q\"""#,
                "\n",
                "    IdentityAgent //./pipe/passhkey-ssh-agent-test\n",
            )
        );
    }

    #[test]
    fn format_ssh_config_windows_rejects_cmd_expansion() {
        let exe = Path::new(r"C:\passhkey.exe");
        let pipe = Path::new(r"\\.\pipe\test");
        for arg in [r"C:\%USERNAME%\state", r"C:\!USER!\state"] {
            assert!(
                format_ssh_config(exe, pipe, None, Some(Path::new(arg)), ExecShell::Windows)
                    .is_err()
            );
        }
    }

    #[test]
    fn format_ssh_config_escapes_percent_and_rejects_control_chars_and_quotes() {
        let escaped = format_ssh_config(
            Path::new("/opt/100%safe/passhkey"),
            Path::new("/tmp/%h/agent.sock"),
            Some(Path::new("/home/alice/%r/config.toml")),
            Some(Path::new("/home/alice/%p/state.json")),
            ExecShell::Posix,
        )
        .unwrap();
        assert_eq!(
            escaped,
            concat!(
                "Match exec \"/opt/100%%safe/passhkey --config /home/alice/%%r/config.toml --state /home/alice/%%p/state.json start-agent -q\"\n",
                "    IdentityAgent /tmp/%%h/agent.sock\n",
            )
        );

        for bad in [
            "/tmp/bad\nline",
            "/tmp/bad\rline",
            "/tmp/bad\0nul",
            "/tmp/bad\"quote",
        ] {
            let p = Path::new(bad);
            let ok = Path::new("/tmp/ok");
            assert!(
                format_ssh_config(p, ok, None, None, ExecShell::Posix).is_err(),
                "{bad:?}"
            );
            assert!(
                format_ssh_config(ok, p, None, None, ExecShell::Posix).is_err(),
                "{bad:?}"
            );
            assert!(
                format_ssh_config(ok, ok, Some(p), None, ExecShell::Posix).is_err(),
                "{bad:?}"
            );
            assert!(
                format_ssh_config(ok, ok, None, Some(p), ExecShell::Posix).is_err(),
                "{bad:?}"
            );
        }
    }
}
