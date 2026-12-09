//! Private key files and passphrases stay in this CLI process. The daemon only
//! sees a public-key offer and (after verified hardware attestation) a SecureKeyWrapper.

mod certificate;
pub(crate) use passhkey::hardware_attestation;
mod wrapper;

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use passhkey::config::Config;
use passhkey::control_ipc::{
    ControlRequest, ControlResponse, call_control, call_control_timeout, control_socket_path,
    probe_daemon_status,
};
use passhkey::state::{AgentState, PairedPhoneStatus};
use passhkey::transport::SignCoordinator;
use passhkey::util::{read_bounded_zeroizing, sanitize_terminal_str_limited};
#[cfg(test)]
use passhkey_crypto::keys::ProtectionTier;
use passhkey_crypto::keys::{HardwareSecurityLevel, SshKeyAlgorithm, SshPublicKey};
use passhkey_crypto::openssh::{MAX_PRIVATE_BYTES, imported_public};
use passhkey_protocol::key_import::{
    HardwareApproval, expected_import_protection, verify_hardware_approved,
};
use passhkey_protocol::types::{KeyImportReply, KeyImportRequest, PublicKeySummary};
use zeroize::Zeroizing;

use super::{CliInterrupted, phone_coordinator, sanitize_terminal_str, sync_daemon_keys};
pub use certificate::{
    CertificateValidity, MAX_CERT_VALID_DAYS, SignCertificatesOptions, attach_certificate,
    sign_certificates,
};

const MAX_PHONE_NAME_CHARS: usize = 64;
const DAEMON_IMPORT_TIMEOUT_GRACE: Duration = Duration::from_secs(15);

enum Endpoint {
    Daemon {
        socket: PathBuf,
        signing_timeout: Duration,
    },
    Standalone(SignCoordinator),
}

pub(crate) async fn interrupt() {
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Race `work` against `signal`, returning [`CliInterrupted`] instead of calling
/// `std::process::exit` so `Zeroizing` buffers and IPC sockets unwind cleanly.
pub(crate) async fn until_interrupt<T>(
    signal: impl Future<Output = ()>,
    work: impl Future<Output = T>,
) -> Result<T> {
    tokio::select! {
        biased;
        () = signal => Err(CliInterrupted.into()),
        result = work => Ok(result),
    }
}

impl Endpoint {
    async fn open(
        cfg: &Config,
        state_path: &Path,
    ) -> Result<(Self, PairedPhoneStatus, Option<u64>)> {
        let socket = control_socket_path(&cfg.agent.socket_path);
        let (endpoint, phone, min_gos_ts) =
            if let Some(status) = probe_daemon_status(&socket, Some(state_path)).await? {
                (
                    Self::Daemon {
                        socket,
                        signing_timeout: cfg.timeout.signing,
                    },
                    status.paired_phone,
                    status.min_grapheneos_timestamp,
                )
            } else {
                let state = AgentState::load_or_create_exclusive(state_path.to_owned())?;
                let (_, phone, min_gos_ts) = state.status_snapshot().await;
                let coordinator = phone_coordinator(cfg, state)?;
                ensure!(coordinator.has_transports(), "no transports configured");
                (Self::Standalone(coordinator), phone, min_gos_ts)
            };
        Ok((endpoint, phone.context("no paired phone")?, min_gos_ts))
    }

    async fn record_grapheneos_timestamp(&self, timestamp: u64) -> Result<()> {
        match self {
            Self::Standalone(c) => {
                c.state().record_grapheneos_timestamp(timestamp).await?;
                Ok(())
            }
            Self::Daemon { socket, .. } => {
                match call_control(
                    socket,
                    &ControlRequest::RecordGrapheneOsTimestamp { timestamp },
                )
                .await?
                {
                    ControlResponse::GrapheneOsTimestampRecorded { .. } => Ok(()),
                    ControlResponse::Error { message } => {
                        bail!("{}", sanitize_terminal_str(&message))
                    }
                    _ => bail!("unexpected agent response recording attestation timestamp"),
                }
            }
        }
    }

    async fn sync_keys(&self, pairing_id: [u8; 16]) -> Result<Vec<PublicKeySummary>> {
        match self {
            // Endpoint::open holds the exclusive state writer lock in standalone mode.
            Self::Standalone(c) => c.sync_keys().await,
            Self::Daemon { socket, .. } => sync_daemon_keys(socket, Some(pairing_id)).await,
        }
    }

    async fn exchange(
        &self,
        pairing_id: [u8; 16],
        operation: KeyImportRequest,
        interrupt: impl Future<Output = ()>,
    ) -> Result<KeyImportReply> {
        match self {
            Self::Standalone(c) => {
                if matches!(
                    operation,
                    KeyImportRequest::InstallWrapped { .. }
                        | KeyImportRequest::InstallSplitHybrid { .. }
                ) {
                    // An install may already have taken effect. Stop waiting locally;
                    // unlike an approval prompt, there is nothing to dismiss.
                    return until_interrupt(
                        interrupt,
                        c.import_exchange(pairing_id, operation, std::future::pending()),
                    )
                    .await?;
                }
                let mut interrupted = false;
                let result = c
                    .import_exchange(pairing_id, operation, async {
                        interrupt.await;
                        interrupted = true;
                    })
                    .await;
                if interrupted {
                    return Err(CliInterrupted.into());
                }
                result
            }
            Self::Daemon {
                socket,
                signing_timeout,
            } => {
                // Dropping `call_control_timeout` on Ctrl-C closes the IPC socket
                // so the daemon cancels a pending prompt while this CLI unwinds.
                let resp = until_interrupt(
                    interrupt,
                    call_control_timeout(
                        socket,
                        &ControlRequest::ImportKey {
                            pairing_id,
                            operation,
                        },
                        *signing_timeout + DAEMON_IMPORT_TIMEOUT_GRACE,
                    ),
                )
                .await??;
                match resp {
                    ControlResponse::KeyImport { reply } => Ok(reply),
                    ControlResponse::Error { message } => {
                        bail!("{}", sanitize_terminal_str(&message))
                    }
                    _ => bail!("unexpected agent response"),
                }
            }
        }
    }
}

fn read_private_key_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    const MAX: u64 = 64 * 1024;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Avoid blocking indefinitely if `path` is a FIFO with no writer.
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let mut file = opts
        .open(path)
        .context("opening OpenSSH private key file")?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file(),
        "expected a regular OpenSSH private key file"
    );
    ensure!(meta.len() <= MAX, "key file too large");
    read_bounded_zeroizing(&mut file, meta.len() as usize, MAX as usize)
        .context("reading OpenSSH private key file")
}

fn decode_private_key(
    bytes: &[u8],
    passphrase: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<ssh_key::PrivateKey> {
    let key = ssh_key::PrivateKey::from_openssh(bytes).context("invalid OpenSSH private key")?;
    if key.is_encrypted() {
        let password = passphrase()?;
        key.decrypt(password.as_bytes())
            .context("could not decrypt private key")
    } else {
        Ok(key)
    }
}

fn decode_key(
    bytes: &[u8],
    passphrase: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<(SshPublicKey, Zeroizing<Vec<u8>>)> {
    let mut key = decode_private_key(bytes, passphrase)?;
    let pk = imported_public(&key)?;
    key.set_comment("");
    let bytes = wrapper::material(&key)?;
    ensure!(
        bytes.len() <= MAX_PRIVATE_BYTES,
        "key exceeds import size limit"
    );
    Ok((pk, bytes))
}

#[allow(clippy::too_many_arguments)]
async fn transfer_with_verifier<F: Future<Output = ()> + Unpin>(
    phone: &PairedPhoneStatus,
    public_blob: Vec<u8>,
    private: Zeroizing<Vec<u8>>,
    attestation_policy: Option<&hardware_attestation::AttestationPolicy>,
    interrupt: &mut F,
    mut verify_wrapping: impl AsyncFnMut(
        &[String],
        &[u8; 32],
        &hardware_attestation::AttestationPolicy,
        SshKeyAlgorithm,
    ) -> Result<hardware_attestation::VerifiedWrappingKey>,
    mut on_attested: impl AsyncFnMut(
        &hardware_attestation::VerifiedAttestation,
        bool,
        &mut F,
    ) -> Result<()>,
    mut exchange: impl AsyncFnMut(KeyImportRequest, &mut F) -> Result<KeyImportReply>,
) -> Result<()> {
    let no_verify_hardware = attestation_policy.is_none();
    let pk = SshPublicKey::from_ssh_blob(&public_blob)?;
    let expected_alg = pk.signing_algorithm()?;
    let expected_fp = pk.fingerprint_sha256();
    let desktop_nonce = passhkey_crypto::random_bytes::<32>()?;
    let hybrid = pk.hybrid_classical().is_some();
    let reply = exchange(
        KeyImportRequest::PrepareImport {
            public_blob: public_blob.clone(),
            skip_attestation: no_verify_hardware,
            challenge: desktop_nonce,
        },
        interrupt,
    )
    .await?;
    let KeyImportReply::HardwareApproved {
        grant,
        chain,
        signature,
        invalidate_on_biometric_enrollment,
    } = reply
    else {
        bail!("hardware import unavailable or not approved; no private key was sent")
    };
    // Always verify the paired phone's long-term identity signature, even when
    // `--no-verify-hardware` disables Android Keystore attestation.
    let attestation_challenge = verify_hardware_approved(
        &phone.phone_id_pk,
        &HardwareApproval {
            pairing_id: &phone.pairing_id,
            grant: &grant,
            desktop_nonce: &desktop_nonce,
            public_blob: &public_blob,
            chain: &chain,
            invalidate_on_biometric_enrollment,
        },
        &signature,
    )
    .context("invalid phone signature on HardwareApproved reply; no private key was sent")?;

    let (recipient, expected_security_level) = match attestation_policy {
        None => {
            let key = hardware_attestation::unverified_wrapping_key(&chain, expected_alg)?;
            let level = (key.bits() == 1024).then_some(HardwareSecurityLevel::Tee);
            (key, level)
        }
        Some(policy) => {
            let verified = until_interrupt(
                &mut *interrupt,
                verify_wrapping(&chain, &attestation_challenge, policy, expected_alg),
            )
            .await??;
            let attestation = verified.attestation();
            let level = verified.security_level;
            // Report attestation details and persist any GrapheneOS timestamp floor
            // BEFORE wrapping or transmitting any private key material.
            on_attested(&attestation, policy.expected_app.is_some(), interrupt).await?;
            (verified.key, Some(level))
        }
    };
    if recipient.bits() == 1024 {
        eprintln!(
            "Warning: to fit the phone's wrapped import size limit, this transfer uses a weaker, temporary RSA-1024 wrapping key. The SSH signing key remains RSA-4096."
        );
    }
    eprintln!(
        "Phone-approved policy: strong biometric per signature; invalidate on biometric enrollment: {}",
        if invalidate_on_biometric_enrollment {
            "yes"
        } else {
            "no"
        }
    );
    let install = wrapper::wrap(
        &pk,
        &private,
        &recipient,
        &grant,
        invalidate_on_biometric_enrollment,
    )?;
    drop(private);
    let reply = exchange(install, interrupt).await?;
    let KeyImportReply::Stored { key } = reply else {
        bail!(
            "phone did not confirm hardware-wrapped import; check Keystore support and enrolled strong biometrics. No software fallback was attempted."
        )
    };
    let (expected_tier, expected_auth) = expected_import_protection(hybrid);
    let level_ok = match expected_security_level {
        Some(level) => key.security_level == level,
        None => matches!(
            key.security_level,
            HardwareSecurityLevel::Tee | HardwareSecurityLevel::StrongBox
        ),
    };
    ensure!(
        key.ssh_public_key_blob == public_blob
            && key.algorithm == expected_alg
            && key.fingerprint_sha256 == expected_fp
            && key.protection_tier == expected_tier
            && key.auth_policy == expected_auth
            && key.invalidate_on_biometric_enrollment == invalidate_on_biometric_enrollment
            && level_ok,
        "phone did not confirm the expected key and hardware protection"
    );
    Ok(())
}

pub async fn run(
    cfg: &Config,
    state_path: &Path,
    path: &Path,
    mut attestation_policy: Option<hardware_attestation::AttestationPolicy>,
) -> Result<()> {
    let no_verify_hardware = attestation_policy.is_none();
    let (endpoint, phone, min_gos_ts) = Endpoint::open(cfg, state_path).await?;
    if let Some(ref mut policy) = attestation_policy {
        policy.min_grapheneos_timestamp = match (policy.min_grapheneos_timestamp, min_gos_ts) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
    }
    let (pk, private) = decode_key(&read_private_key_file(path)?, || {
        Ok(Zeroizing::new(rpassword::prompt_password(
            "Key passphrase: ",
        )?))
    })?;
    println!(
        "Import {} {} on {}. Open Passhkey on the phone to approve.",
        pk.signing_algorithm()?.ssh_name(),
        pk.fingerprint_sha256(),
        sanitize_terminal_str_limited(&phone.phone_name, MAX_PHONE_NAME_CHARS)
    );
    if no_verify_hardware {
        eprintln!(
            "Warning: hardware verification is disabled for this import (Android Keystore attestation, verified boot, revocation, and app signing identity are NOT checked). A compromised paired phone could supply its own wrapping key and read the imported private key."
        );
    }
    if pk.hybrid_classical().is_some() {
        eprintln!(
            "Split import requires hardware wrapped-import support for the classical signing key. Only the ML-DSA seed is decrypted in phone app memory."
        );
    }
    // Keep the same signal listener alive across approval, attestation, wrapping and sync.
    let mut interrupted = std::pin::pin!(interrupt());
    transfer_with_verifier(
        &phone,
        pk.to_ssh_blob(),
        private,
        attestation_policy.as_ref(),
        &mut interrupted,
        hardware_attestation::wrapping_key,
        async |att, app_pinned, signal| {
            eprintln!(
                "Verified hardware attestation:\n{}",
                att.format_lines(app_pinned).trim_end()
            );
            if let Some(ts) = att.grapheneos_timestamp {
                until_interrupt(signal, endpoint.record_grapheneos_timestamp(ts)).await??;
            }
            Ok(())
        },
        async |op, signal| endpoint.exchange(phone.pairing_id, op, signal).await,
    )
    .await?;
    println!("Imported {}", pk.fingerprint_sha256());
    // Sync through the live endpoint before dropping it so standalone mode reuses
    // its exclusive state lock instead of racing itself.
    if until_interrupt(interrupted, endpoint.sync_keys(phone.pairing_id))
        .await?
        .is_err()
    {
        eprintln!("Key imported; run `passhkey sync` to refresh the desktop cache.");
    }
    drop(endpoint);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use passhkey_crypto::identity::DeviceIdentityKeyPair;
    use passhkey_crypto::keys::{BiometricAuthPolicy, SoftwareKeyPair};
    use passhkey_protocol::key_import::{
        import_attestation_challenge, sign_hardware_approved, validate_hybrid_aes_wrapper,
        validate_signing_wrapper,
    };

    fn public(seed: [u8; 32]) -> [u8; 32] {
        let SshPublicKey::Ed25519(pk) = (SoftwareKeyPair::Ed25519 { ed25519_seed: seed })
            .public_key()
            .unwrap()
        else {
            unreachable!()
        };
        pk
    }

    fn test_phone() -> (DeviceIdentityKeyPair, PairedPhoneStatus) {
        let id = DeviceIdentityKeyPair::generate().unwrap();
        let status = PairedPhoneStatus {
            pairing_id: [0x5a; 16],
            phone_name: "pixel".into(),
            phone_id_pk: id.public_key().unwrap(),
            cached_keys: vec![],
        };
        (id, status)
    }

    fn signed_approval(
        phone_id: &DeviceIdentityKeyPair,
        pairing_id: &[u8; 16],
        grant: [u8; 16],
        nonce: &[u8; 32],
        public_blob: &[u8],
        chain: Vec<String>,
        invalidate_on_biometric_enrollment: bool,
    ) -> KeyImportReply {
        let signature = sign_hardware_approved(
            phone_id,
            &HardwareApproval {
                pairing_id,
                grant: &grant,
                desktop_nonce: nonce,
                public_blob,
                chain: &chain,
                invalidate_on_biometric_enrollment,
            },
        )
        .unwrap();
        KeyImportReply::HardwareApproved {
            grant,
            chain,
            signature,
            invalidate_on_biometric_enrollment,
        }
    }

    async fn transfer<F: Future<Output = ()> + Unpin>(
        phone: &PairedPhoneStatus,
        public_blob: Vec<u8>,
        private: Zeroizing<Vec<u8>>,
        attestation_policy: Option<&hardware_attestation::AttestationPolicy>,
        interrupt: &mut F,
        exchange: impl AsyncFnMut(KeyImportRequest, &mut F) -> Result<KeyImportReply>,
    ) -> Result<()> {
        transfer_with_verifier(
            phone,
            public_blob,
            private,
            attestation_policy,
            interrupt,
            hardware_attestation::wrapping_key,
            async |_, _, _| Ok(()),
            exchange,
        )
        .await
    }

    #[test]
    fn openssh_plain_and_passphrase_protected() {
        use ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey, KeypairData};
        let seed = [31; 32];
        let pair = Ed25519Keypair::new(
            ssh_key::public::Ed25519PublicKey(public(seed)),
            Ed25519PrivateKey::from_bytes(&seed),
        )
        .unwrap();
        let key = ssh_key::PrivateKey::new(KeypairData::Ed25519(pair), "test key").unwrap();
        let plain = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let encrypted = key
            .encrypt_with(
                ssh_key::Cipher::Aes256Ctr,
                ssh_key::Kdf::Bcrypt {
                    salt: vec![42; 16],
                    rounds: 1,
                },
                23,
                b"local password",
            )
            .unwrap()
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap();
        assert_eq!(
            decode_key(plain.as_bytes(), || panic!("unnecessary passphrase prompt"))
                .unwrap()
                .0,
            SshPublicKey::Ed25519(public(seed))
        );
        assert!(decode_key(encrypted.as_bytes(), || Ok(Zeroizing::new("wrong".into()))).is_err());
        let (pk, decoded) = decode_key(encrypted.as_bytes(), || {
            Ok(Zeroizing::new("local password".into()))
        })
        .unwrap();
        assert_eq!(pk, SshPublicKey::Ed25519(public(seed)));
        assert_eq!(&decoded[16..], &seed); // RFC 8410 PKCS#8
    }

    #[cfg(unix)]
    #[test]
    fn read_private_key_file_rejects_fifo_and_oversized_without_blocking() -> Result<()> {
        use std::ffi::CString;
        let dir = std::env::temp_dir().join(format!(
            "passhkey_keyfile_{}",
            hex::encode(passhkey_crypto::random_bytes::<6>()?)
        ));
        std::fs::create_dir_all(&dir)?;

        let fifo = dir.join("key.fifo");
        let c_fifo = CString::new(fifo.to_str().unwrap())?;
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert!(read_private_key_file(&fifo).is_err());

        let big = dir.join("big.key");
        std::fs::File::create(&big)?.set_len(64 * 1024 + 1)?;
        assert!(read_private_key_file(&big).is_err());

        let ok = dir.join("ok.key");
        std::fs::write(&ok, b"secret-bytes")?;
        let data = read_private_key_file(&ok)?;
        assert_eq!(data.as_slice(), b"secret-bytes");
        assert_eq!(data.capacity(), b"secret-bytes".len() + 1);

        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn interrupt_after_approval_preempts_attestation_and_install_and_runs_drop() -> Result<()>
    {
        struct DropFlag<'a>(&'a std::cell::Cell<bool>);
        impl Drop for DropFlag<'_> {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }

        let (phone_id, phone) = test_phone();
        let leaf = include_bytes!("import_key/roots/google-rsa.der");
        let policy = hardware_attestation::AttestationPolicy {
            expected_app: None,
            ..Default::default()
        };
        for phase in ["attest", "install"] {
            let endpoint = Endpoint::Standalone(SignCoordinator::new(
                AgentState::in_memory()?,
                vec![],
                Duration::from_secs(1),
            ));
            let cancel = tokio::sync::Notify::new();
            let mut signal = std::pin::pin!(cancel.notified());
            let dropped = std::cell::Cell::new(false);
            let res = {
                let _guard = DropFlag(&dropped);
                transfer(
                    &phone,
                    SshPublicKey::Ed25519(public([7; 32])).to_ssh_blob(),
                    Zeroizing::new(vec![7; 32]),
                    (phase != "install").then_some(&policy),
                    &mut signal,
                    async |op, signal| {
                        if let KeyImportRequest::PrepareImport {
                            challenge,
                            public_blob,
                            ..
                        } = op
                        {
                            cancel.notify_one();
                            return Ok(signed_approval(
                                &phone_id,
                                &phone.pairing_id,
                                [1; 16],
                                &challenge,
                                &public_blob,
                                vec![STANDARD.encode(leaf)],
                                true,
                            ));
                        }
                        endpoint.exchange(phone.pairing_id, op, signal).await
                    },
                )
                .await
            };
            assert!(dropped.get(), "{phase}: Drop must run on interrupt");
            assert!(
                res.unwrap_err().is::<CliInterrupted>(),
                "{phase}: expected CliInterrupted"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn invalid_hardware_approved_signature_is_rejected_even_without_hardware_verify() {
        let (phone_id, phone) = test_phone();
        let (other_phone, _) = test_phone();
        let leaf = include_bytes!("import_key/roots/google-rsa.der");
        let policy = hardware_attestation::AttestationPolicy {
            expected_app: None,
            ..Default::default()
        };
        for skip in [true, false] {
            for mode in [
                "wrong_phone",
                "tampered_sig",
                "tampered_chain",
                "tampered_policy",
            ] {
                let mut installed = false;
                let res = transfer(
                    &phone,
                    SshPublicKey::Ed25519(public([7; 32])).to_ssh_blob(),
                    Zeroizing::new(vec![0; 32]),
                    (!skip).then_some(&policy),
                    &mut std::future::pending(),
                    async |op, _| match op {
                        KeyImportRequest::PrepareImport {
                            challenge,
                            public_blob,
                            ..
                        } => {
                            let chain = vec![STANDARD.encode(leaf)];
                            let signer = if mode == "wrong_phone" {
                                &other_phone
                            } else {
                                &phone_id
                            };
                            let mut reply = signed_approval(
                                signer,
                                &phone.pairing_id,
                                [1; 16],
                                &challenge,
                                &public_blob,
                                chain,
                                true,
                            );
                            if let KeyImportReply::HardwareApproved {
                                signature,
                                chain,
                                invalidate_on_biometric_enrollment: invalidate,
                                ..
                            } = &mut reply
                            {
                                match mode {
                                    "tampered_sig" => signature[0] ^= 0xff,
                                    "tampered_chain" => chain.push(STANDARD.encode(b"extra")),
                                    "tampered_policy" => *invalidate = false,
                                    _ => {}
                                }
                            }
                            Ok(reply)
                        }
                        _ => {
                            installed = true;
                            panic!("must never send wrapped key on bad signature");
                        }
                    },
                )
                .await;
                assert!(
                    res.unwrap_err()
                        .to_string()
                        .contains("invalid phone signature"),
                    "skip={skip} mode={mode}"
                );
                assert!(!installed);
            }
        }
    }

    #[tokio::test]
    async fn attestation_uses_derived_challenge_reports_before_install_and_checks_stored_fields()
    -> Result<()> {
        let (phone_id, phone) = test_phone();
        let pk = SshPublicKey::Ed25519(public([9; 32]));
        let blob = pk.to_ssh_blob();
        let leaf = include_bytes!("import_key/roots/google-rsa.der");
        let digest = [0xab; 32];
        let policy = hardware_attestation::AttestationPolicy {
            expected_app: Some(hardware_attestation::ExpectedAppPolicy {
                package_name: "dev.jmgao.passhkey".into(),
                signing_cert_sha256_digests: vec![digest],
            }),
            ..Default::default()
        };
        let (tier, auth) = expected_import_protection(false);
        let base_stored = PublicKeySummary {
            key_id: "k1".into(),
            label: "imported".into(),
            algorithm: SshKeyAlgorithm::Ed25519,
            ssh_public_key_blob: blob.clone(),
            certificates: vec![],
            fingerprint_sha256: pk.fingerprint_sha256(),
            protection_tier: tier,
            security_level: HardwareSecurityLevel::StrongBox,
            auth_policy: auth,
            invalidate_on_biometric_enrollment: false,
        };

        // Valid case: verify challenge binding and pre-install reporting order.
        let events = std::cell::RefCell::new(Vec::<String>::new());
        let seen_nonce = std::cell::Cell::new([0u8; 32]);
        transfer_with_verifier(
            &phone,
            blob.clone(),
            Zeroizing::new(vec![0; 48]),
            Some(&policy),
            &mut std::future::pending(),
            async |chain, challenge, _, target| {
                assert_eq!(target, SshKeyAlgorithm::Ed25519);
                let expected = import_attestation_challenge(
                    &phone.phone_id_pk,
                    &phone.pairing_id,
                    &blob,
                    &seen_nonce.get(),
                    false,
                );
                assert_eq!(*challenge, expected);
                Ok(hardware_attestation::VerifiedWrappingKey {
                    key: hardware_attestation::unverified_wrapping_key(chain, target)?,
                    app_id: Some(hardware_attestation::AttestationApplicationId {
                        packages: vec![hardware_attestation::AttestedPackageInfo {
                            package_name: "dev.jmgao.passhkey".into(),
                            version: 7,
                        }],
                        signature_digests: vec![digest],
                    }),
                    security_level: HardwareSecurityLevel::StrongBox,
                    boot_state: hardware_attestation::VerifiedBootState::SelfSigned {
                        source: hardware_attestation::SelfSignedSource::GrapheneOs,
                        verified_boot_key: [0xcd; 32],
                    },
                    grapheneos_timestamp: Some(1_796_854_324),
                })
            },
            async |att, app_pinned, _| {
                assert!(app_pinned);
                let formatted = att.format_lines(app_pinned);
                assert!(formatted.contains("StrongBox"));
                assert!(formatted.contains("GrapheneOS"));
                assert!(formatted.contains(&hex::encode([0xcd; 32])));
                assert!(formatted.contains("dev.jmgao.passhkey (v7)"));
                assert!(formatted.contains(&hex::encode(digest)));
                assert!(formatted.contains("matched configured pin"));
                assert!(!formatted.contains("not pinned"));
                events.borrow_mut().push("attested".into());
                Ok(())
            },
            async |op, _| match op {
                KeyImportRequest::PrepareImport {
                    challenge,
                    public_blob,
                    ..
                } => {
                    seen_nonce.set(challenge);
                    events.borrow_mut().push("prepare".into());
                    Ok(signed_approval(
                        &phone_id,
                        &phone.pairing_id,
                        [3; 16],
                        &challenge,
                        &public_blob,
                        vec![STANDARD.encode(leaf)],
                        false,
                    ))
                }
                KeyImportRequest::InstallWrapped { wrapper, .. } => {
                    validate_signing_wrapper(&wrapper, &pk, false)?;
                    events.borrow_mut().push("install".into());
                    Ok(KeyImportReply::Stored {
                        key: base_stored.clone(),
                    })
                }
                _ => unreachable!(),
            },
        )
        .await?;
        assert_eq!(*events.borrow(), ["prepare", "attested", "install"]);

        // Each tampered Stored field must be rejected.
        let mut bad_cases = Vec::new();
        let mut m = base_stored.clone();
        m.security_level = HardwareSecurityLevel::Tee; // attested was StrongBox
        bad_cases.push(("security_level", m));
        let mut m = base_stored.clone();
        m.algorithm = SshKeyAlgorithm::EcdsaP384;
        bad_cases.push(("algorithm", m));
        let mut m = base_stored.clone();
        m.fingerprint_sha256 = "SHA256:wrong".into();
        bad_cases.push(("fingerprint", m));
        let mut m = base_stored.clone();
        m.ssh_public_key_blob = SshPublicKey::Ed25519(public([10; 32])).to_ssh_blob();
        bad_cases.push(("blob", m));
        let mut m = base_stored;
        m.invalidate_on_biometric_enrollment = true;
        bad_cases.push(("invalidate_on_biometric_enrollment", m));

        for (label, bad_key) in bad_cases {
            let res = transfer_with_verifier(
                &phone,
                blob.clone(),
                Zeroizing::new(vec![0; 48]),
                Some(&policy),
                &mut std::future::pending(),
                async |chain, _, _, target| {
                    Ok(hardware_attestation::VerifiedWrappingKey {
                        key: hardware_attestation::unverified_wrapping_key(chain, target)?,
                        app_id: None,
                        security_level: HardwareSecurityLevel::StrongBox,
                        boot_state: hardware_attestation::VerifiedBootState::Verified,
                        grapheneos_timestamp: None,
                    })
                },
                async |_, _, _| Ok(()),
                async |op, _| match op {
                    KeyImportRequest::PrepareImport {
                        challenge,
                        public_blob,
                        ..
                    } => Ok(signed_approval(
                        &phone_id,
                        &phone.pairing_id,
                        [3; 16],
                        &challenge,
                        &public_blob,
                        vec![STANDARD.encode(leaf)],
                        false,
                    )),
                    KeyImportRequest::InstallWrapped { .. } => Ok(KeyImportReply::Stored {
                        key: bad_key.clone(),
                    }),
                    _ => unreachable!(),
                },
            )
            .await;
            assert!(res.is_err(), "expected rejection for tampered {label}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn denial_or_timeout_never_sends_a_second_message() {
        let (_, phone) = test_phone();
        let policy = hardware_attestation::AttestationPolicy {
            expected_app: None,
            ..Default::default()
        };
        for timeout in [true, false] {
            let mut messages = Vec::new();
            let result = transfer(
                &phone,
                SshPublicKey::Ed25519(public([7; 32])).to_ssh_blob(),
                Zeroizing::new(vec![7; 32]),
                Some(&policy),
                &mut std::future::pending(),
                async |op, _| {
                    messages.push(op);
                    if timeout {
                        bail!("expired")
                    }
                    Ok(KeyImportReply::Rejected)
                },
            )
            .await;
            assert!(result.is_err());
            assert!(matches!(
                messages.as_slice(),
                [KeyImportRequest::PrepareImport { .. }]
            ));
        }
    }

    #[tokio::test]
    async fn unattested_recipient_requires_explicit_opt_out_and_a_usable_rsa_key() {
        let (phone_id, phone) = test_phone();
        for (skip, leaf, expect_install) in [
            (
                false,
                include_bytes!("import_key/roots/google-rsa.der").as_slice(),
                false,
            ),
            (
                true,
                include_bytes!("import_key/roots/google-rsa.der").as_slice(),
                true,
            ),
            (
                true,
                include_bytes!("import_key/roots/google-ec.der").as_slice(),
                false,
            ),
            (true, &b"not a certificate"[..], false),
        ] {
            // Use public fixture certificates as key containers, not attested wrapping keys.
            let mut installed = false;
            let mut prepared = false;
            let policy = hardware_attestation::AttestationPolicy {
                expected_app: None,
                ..Default::default()
            };
            let result = transfer(
                &phone,
                SshPublicKey::Ed25519(public([7; 32])).to_ssh_blob(),
                Zeroizing::new(vec![0; 32]),
                (!skip).then_some(&policy),
                &mut std::future::pending(),
                async |op, _| match op {
                    KeyImportRequest::PrepareImport {
                        skip_attestation,
                        challenge,
                        public_blob,
                    } => {
                        prepared = true;
                        assert_eq!(skip_attestation, skip);
                        Ok(signed_approval(
                            &phone_id,
                            &phone.pairing_id,
                            [1; 16],
                            &challenge,
                            &public_blob,
                            vec![STANDARD.encode(leaf)],
                            true,
                        ))
                    }
                    KeyImportRequest::InstallWrapped { wrapper, .. } => {
                        assert!(!wrapper.is_empty());
                        installed = true;
                        Ok(KeyImportReply::Rejected)
                    }
                    _ => panic!("unexpected operation"),
                },
            )
            .await;
            assert!(prepared);
            assert_eq!(installed, expect_install);
            assert!(result.is_err()); // a Stored receipt is required even with the flag
        }
    }

    #[tokio::test]
    async fn split_import_requires_approved_policy_on_both_wrappers_and_receipt() {
        let (phone_id, phone) = test_phone();
        let alg = SshKeyAlgorithm::MlDsa44Ed25519;
        let pk = SoftwareKeyPair::generate(alg)
            .unwrap()
            .public_key()
            .unwrap();
        let fixture = include_bytes!("import_key/roots/google-rsa.der");
        for (approved, stored, wrong_tier, seconds) in [
            (true, true, false, 5),
            (false, false, false, 5),
            (true, false, false, 5),
            (false, false, true, 5),
            (false, false, false, 2),
        ] {
            let mut steps = 0;
            let result = transfer(
                &phone,
                pk.to_ssh_blob(),
                Zeroizing::new(vec![0; 80]),
                None,
                &mut std::future::pending(),
                async |op, _| {
                    steps += 1;
                    match op {
                        KeyImportRequest::PrepareImport {
                            public_blob,
                            challenge,
                            ..
                        } => {
                            assert_eq!(steps, 1);
                            assert_eq!(public_blob, pk.to_ssh_blob());
                            Ok(signed_approval(
                                &phone_id,
                                &phone.pairing_id,
                                [7; 16],
                                &challenge,
                                &public_blob,
                                vec![STANDARD.encode(fixture)],
                                approved,
                            ))
                        }
                        KeyImportRequest::InstallSplitHybrid {
                            grant,
                            signing_wrapper,
                            aes_wrapper,
                            sealed_seed,
                        } => {
                            assert_eq!(steps, 2);
                            assert_eq!(grant, [7; 16]);
                            let classical = pk.hybrid_classical().unwrap();
                            validate_signing_wrapper(&signing_wrapper, &classical, approved)
                                .unwrap();
                            validate_hybrid_aes_wrapper(&aes_wrapper, approved).unwrap();
                            assert_eq!(sealed_seed.len(), 60);
                            Ok(KeyImportReply::Stored {
                                key: PublicKeySummary {
                                    key_id: "test".into(),
                                    label: "test".into(),
                                    algorithm: alg,
                                    certificates: vec![],
                                    ssh_public_key_blob: pk.to_ssh_blob(),
                                    fingerprint_sha256: pk.fingerprint_sha256(),
                                    protection_tier: if wrong_tier {
                                        ProtectionTier::HardwareSealedSoftwareKey
                                    } else {
                                        ProtectionTier::HybridHardwarePlusSealedPqc
                                    },
                                    security_level: HardwareSecurityLevel::Tee,
                                    auth_policy: BiometricAuthPolicy::AuthWindow { seconds },
                                    invalidate_on_biometric_enrollment: stored,
                                },
                            })
                        }
                        _ => panic!("unexpected import downgrade"),
                    }
                },
            )
            .await;
            assert_eq!(steps, 2);
            assert_eq!(
                result.is_ok(),
                approved == stored && !wrong_tier && seconds == 5
            );
        }
    }

    #[tokio::test]
    async fn untrusted_approval_never_sends_ciphertext() {
        let (phone_id, phone) = test_phone();
        let policy = hardware_attestation::AttestationPolicy {
            expected_app: None,
            ..Default::default()
        };
        let mut messages = Vec::new();
        let result = transfer(
            &phone,
            SshPublicKey::Ed25519(public([7; 32])).to_ssh_blob(),
            Zeroizing::new(vec![0; 32]),
            Some(&policy),
            &mut std::future::pending(),
            async |op, _| {
                let KeyImportRequest::PrepareImport {
                    challenge,
                    ref public_blob,
                    ..
                } = op
                else {
                    panic!("unexpected operation");
                };
                let reply = signed_approval(
                    &phone_id,
                    &phone.pairing_id,
                    [1; 16],
                    &challenge,
                    public_blob,
                    vec![],
                    true,
                );
                messages.push(op);
                Ok(reply)
            },
        )
        .await;
        assert!(result.is_err());
        assert!(matches!(
            messages.as_slice(),
            [KeyImportRequest::PrepareImport { .. }]
        ));
    }
}
