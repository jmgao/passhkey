//! Issue user certificates locally and attach only the signed public certificates to the phone.

use std::collections::HashSet;
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use passhkey::config::Config;
use passhkey::util::{is_dangerous_terminal_char, sanitize_terminal_str_limited};
#[cfg(test)]
use passhkey_crypto::keys::BiometricAuthPolicy;
use passhkey_crypto::keys::{HardwareSecurityLevel, ProtectionTier, SshPublicKey};
use passhkey_crypto::openssh::{MAX_CERT_LINE, UserCertificate};
use passhkey_crypto::random_bytes;
use passhkey_protocol::types::{KeyImportReply, KeyImportRequest, PublicKeySummary};
use passhkey_protocol::unix_now;
use ssh_key::{
    Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey,
    certificate::{Builder, OptionData},
    private::KeypairData,
    public::{KeyData, RsaPublicKey},
};
use zeroize::Zeroizing;

use super::{Endpoint, decode_private_key, read_private_key_file};

pub const DEFAULT_CERT_VALID_DAYS: u32 = 90;
pub const MAX_CERT_VALID_DAYS: u32 = 36_500;

const MAX_DISPLAY_CHARS: usize = 128;
const MAX_PRINCIPAL_BYTES: usize = 256;
const MIN_RSA_CA_BITS: usize = 2048;

fn open_regular_cert_file(path: &Path) -> Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Avoid blocking indefinitely if `path` is a FIFO with no writer.
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("opening certificate file {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "expected a regular certificate file"
    );
    Ok(file)
}

pub async fn attach_certificate(cfg: &Config, state_path: &Path, path: &Path) -> Result<()> {
    let mut line = String::new();
    open_regular_cert_file(path)?
        .take(MAX_CERT_LINE as u64 + 1)
        .read_to_string(&mut line)?;
    let certificate = UserCertificate::parse(&line)?;
    validate_certificate_ca(&certificate)?;
    ensure!(!certificate.expired(unix_now()), "certificate has expired");
    let (endpoint, phone, _) = Endpoint::open(cfg, state_path).await?;
    println!(
        "Attach certificate from CA {} on {}. Approve the certificate on your phone.",
        sanitize_terminal_str_limited(certificate.issuer(), MAX_DISPLAY_CHARS),
        sanitize_terminal_str_limited(&phone.phone_name, MAX_DISPLAY_CHARS)
    );
    let mut interrupted = std::pin::pin!(super::interrupt());
    attach(&endpoint, phone.pairing_id, certificate, &mut interrupted).await?;
    refresh_after_attach(&endpoint, phone.pairing_id, &mut interrupted).await?;
    Ok(())
}

const DEFAULT_CERT_EXTENSIONS: [&str; 5] = [
    "permit-X11-forwarding",
    "permit-agent-forwarding",
    "permit-port-forwarding",
    "permit-pty",
    "permit-user-rc",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateValidity {
    Days(u32),
    NoExpiry,
}

impl CertificateValidity {
    pub fn from_cli(valid_days: Option<u32>, no_expiry: bool) -> Result<Self> {
        ensure!(
            !(valid_days.is_some() && no_expiry),
            "--valid-days and --no-expiry cannot be used together"
        );
        if no_expiry {
            Ok(Self::NoExpiry)
        } else {
            let days = valid_days.unwrap_or(DEFAULT_CERT_VALID_DAYS);
            ensure!(
                (1..=MAX_CERT_VALID_DAYS).contains(&days),
                "--valid-days must be between 1 and {MAX_CERT_VALID_DAYS} (use --no-expiry for perpetual certificates)"
            );
            Ok(Self::Days(days))
        }
    }

    fn valid_before(self, now: u64) -> Result<u64> {
        match self {
            Self::NoExpiry => Ok(u64::MAX),
            Self::Days(days) => {
                ensure!(
                    (1..=MAX_CERT_VALID_DAYS).contains(&days),
                    "--valid-days must be between 1 and {MAX_CERT_VALID_DAYS}"
                );
                let secs = u64::from(days)
                    .checked_mul(86_400)
                    .context("certificate validity overflow")?;
                let end = now
                    .checked_add(secs)
                    .context("certificate validity overflow")?;
                // Reserve u64::MAX for OpenSSH's no-expiry sentinel.
                ensure!(end < u64::MAX, "certificate validity overflow");
                Ok(end)
            }
        }
    }

    fn describe(self) -> String {
        match self {
            Self::NoExpiry => "forever (no expiry)".into(),
            Self::Days(days) => format!("{days} day(s)"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SignCertificatesOptions {
    pub principals: Vec<String>,
    pub validity: CertificateValidity,
    pub key_fingerprints: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PlannedSubject {
    label: String,
    algorithm: String,
    recomputed_fingerprint: String,
    protection_tier: ProtectionTier,
    security_level: HardwareSecurityLevel,
    ssh_public_key_blob: Vec<u8>,
    existing_certificates: Vec<UserCertificate>,
}

/// Immutable snapshot reviewed and approved by the local user before the CA key is loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SigningPlan {
    subjects: Vec<PlannedSubject>,
    principals: Vec<String>,
    extensions: &'static [&'static str],
    validity: CertificateValidity,
    valid_after: u64,
    valid_before: u64,
    pre_approved: bool,
}

pub async fn sign_certificates(
    cfg: &Config,
    state_path: &Path,
    ca_file: &Path,
    options: SignCertificatesOptions,
) -> Result<()> {
    let principals = resolve_principals(options.principals, whoami::username)?;
    if options.key_fingerprints.is_empty() {
        ensure_interactive_signing_tty(
            std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        )?;
    }
    let (endpoint, phone, _) = Endpoint::open(cfg, state_path).await?;
    let keys = endpoint.sync_keys(phone.pairing_id).await?;
    ensure!(!keys.is_empty(), "no SSH keys on the paired phone");

    let now = unix_now();
    let plan = prepare_signing_plan(
        &keys,
        principals,
        options.validity,
        &options.key_fingerprints,
        now,
    )?;
    print!("{}", format_signing_plan(&plan, &phone.phone_name));

    let certificates = execute_signing_plan(&plan, now, prompt_confirm_signing, || {
        let bytes = read_private_key_file(ca_file).context("reading CA private key")?;
        decode_private_key(&bytes, || {
            Ok(Zeroizing::new(rpassword::prompt_password(
                "CA passphrase: ",
            )?))
        })
        .context("loading CA private key")
    })?; // The CA key is dropped before sending any certificates.
    if certificates.is_empty() {
        println!("All approved keys already have matching non-expiring certificates from this CA.");
        return Ok(());
    }

    let count = certificates.len();
    let quoted_principals = plan
        .principals
        .iter()
        .map(|p| format_quoted_field(p, MAX_DISPLAY_CHARS))
        .collect::<Vec<_>>()
        .join(", ");
    println!(
        "Attaching {count} certificate(s) for [{quoted_principals}] from CA {} on {}. Approve each certificate on your phone.",
        sanitize_terminal_str_limited(certificates[0].issuer(), MAX_DISPLAY_CHARS),
        sanitize_terminal_str_limited(&phone.phone_name, MAX_DISPLAY_CHARS)
    );
    // Keep one signal listener alive across every attachment and the trailing sync.
    let mut interrupted = std::pin::pin!(super::interrupt());
    for (confirmed, certificate) in certificates.into_iter().enumerate() {
        if let Err(err) = attach(&endpoint, phone.pairing_id, certificate, &mut interrupted).await {
            if err.is::<crate::CliInterrupted>() {
                return Err(err);
            }
            refresh_after_attach(&endpoint, phone.pairing_id, &mut interrupted).await?;
            return Err(err.context(format!("confirmed {confirmed} of {count} attachments")));
        }
    }
    refresh_after_attach(&endpoint, phone.pairing_id, &mut interrupted).await?;
    Ok(())
}

fn ensure_interactive_signing_tty(is_tty: bool) -> Result<()> {
    ensure!(
        is_tty,
        "refusing to confirm certificate signing without an interactive terminal; pass --key-fingerprint SHA256:... for non-interactive signing"
    );
    Ok(())
}

fn prompt_confirm_signing(subject_count: usize) -> Result<bool> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let is_tty = stdin.is_terminal() && stdout.is_terminal();
    prompt_confirm_signing_with_io(subject_count, is_tty, &mut stdin.lock(), &mut stdout)
}

fn prompt_confirm_signing_with_io(
    subject_count: usize,
    is_tty: bool,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<bool> {
    ensure_interactive_signing_tty(is_tty)?;
    write!(
        output,
        "Sign {subject_count} certificate(s) with the local CA? [y/N]: "
    )?;
    output.flush()?;
    let mut line = String::new();
    input.read_line(&mut line)?;
    let ans = line.trim().to_ascii_lowercase();
    Ok(ans == "y" || ans == "yes")
}

fn prepare_signing_plan(
    keys: &[PublicKeySummary],
    principals: Vec<String>,
    validity: CertificateValidity,
    approved_fingerprints: &[String],
    now: u64,
) -> Result<SigningPlan> {
    ensure!(!principals.is_empty(), "at least one principal is required");
    for fp in approved_fingerprints {
        ensure!(
            fp.starts_with("SHA256:")
                && fp.len() > "SHA256:".len()
                && !fp.chars().any(is_dangerous_terminal_char),
            "invalid --key-fingerprint {} (expected SHA256:...)",
            format_quoted_field(fp, MAX_DISPLAY_CHARS)
        );
    }
    let filter: HashSet<&str> = approved_fingerprints.iter().map(String::as_str).collect();
    let valid_after = now.saturating_sub(5 * 60); // Allow for clock skew.
    let valid_before = validity.valid_before(now)?;

    let mut subjects = Vec::new();
    let mut seen_blobs = HashSet::new();
    let mut matched_fps = HashSet::new();
    for key in keys {
        ensure!(
            seen_blobs.insert(key.ssh_public_key_blob.as_slice()),
            "duplicate SSH public key blob returned by phone"
        );
        // Validate the blob as a supported Passhkey signing key before prompting or loading the CA.
        let parsed_key = SshPublicKey::from_ssh_blob(&key.ssh_public_key_blob)
            .context("invalid SSH public key blob returned by phone")?;
        let signing_alg = parsed_key
            .signing_algorithm()
            .context("unsupported SSH signing key returned by phone")?;
        ensure!(
            signing_alg == key.algorithm,
            "phone-reported key algorithm ({}) does not match public key blob ({})",
            key.algorithm.ssh_name(),
            signing_alg.ssh_name()
        );
        let parsed_subject = PublicKey::from_bytes(&key.ssh_public_key_blob)
            .context("invalid SSH public key blob returned by phone")?;
        let recomputed_fp = parsed_subject.fingerprint(HashAlg::Sha256).to_string();
        ensure!(
            recomputed_fp == parsed_key.fingerprint_sha256(),
            "non-canonical SSH public key blob returned by phone"
        );
        ensure!(
            key.fingerprint_sha256 == recomputed_fp,
            "phone-reported key fingerprint does not match public key blob ({recomputed_fp})"
        );
        ensure!(
            key.certificates
                .iter()
                .all(|cert| cert.subject() == key.ssh_public_key_blob),
            "phone returned a certificate whose subject does not match {recomputed_fp}"
        );
        if !filter.is_empty() && !filter.contains(recomputed_fp.as_str()) {
            continue;
        }
        matched_fps.insert(recomputed_fp.clone());
        subjects.push(PlannedSubject {
            label: key.label.clone(),
            algorithm: signing_alg.ssh_name().to_string(),
            recomputed_fingerprint: recomputed_fp,
            protection_tier: key.protection_tier,
            security_level: key.security_level,
            ssh_public_key_blob: key.ssh_public_key_blob.clone(),
            existing_certificates: key.certificates.clone(),
        });
    }

    if !filter.is_empty() {
        let missing: Vec<&str> = approved_fingerprints
            .iter()
            .map(String::as_str)
            .filter(|fp| !matched_fps.contains(*fp))
            .collect();
        ensure!(
            missing.is_empty(),
            "requested --key-fingerprint not found on paired phone: {}",
            missing.join(", ")
        );
    }
    ensure!(
        !subjects.is_empty(),
        "no eligible SSH keys matched for certificate signing"
    );

    Ok(SigningPlan {
        subjects,
        principals,
        extensions: &DEFAULT_CERT_EXTENSIONS,
        validity,
        valid_after,
        valid_before,
        pre_approved: !filter.is_empty(),
    })
}

fn format_quoted_field(s: &str, max_chars: usize) -> String {
    use std::fmt::Write;
    let mut out = String::from("\"");
    let mut used = 0usize;
    let mut escaped = String::new();
    for c in s.chars() {
        escaped.clear();
        if c == '\\' {
            escaped.push_str("\\\\");
        } else if c == '"' {
            escaped.push_str("\\\"");
        } else if is_dangerous_terminal_char(c) {
            let _ = write!(escaped, "\\u{{{:04X}}}", c as u32);
        } else {
            escaped.push(c);
        }
        let len = escaped.chars().count();
        if used + len > max_chars {
            out.push('…');
            break;
        }
        out.push_str(&escaped);
        used += len;
    }
    out.push('"');
    out
}

fn format_signing_plan(plan: &SigningPlan, phone_name: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    writeln!(
        out,
        "\nReview local CA certificate signing request for {}:",
        sanitize_terminal_str_limited(phone_name, MAX_DISPLAY_CHARS)
    )
    .unwrap();
    writeln!(out, "  Principals ({}):", plan.principals.len()).unwrap();
    for principal in &plan.principals {
        writeln!(
            out,
            "    - {}",
            format_quoted_field(principal, MAX_DISPLAY_CHARS)
        )
        .unwrap();
    }
    writeln!(out, "  Extensions  : {}", plan.extensions.join(", ")).unwrap();
    writeln!(
        out,
        "  Validity    : {} (unix {}..{})",
        plan.validity.describe(),
        plan.valid_after,
        if plan.valid_before == u64::MAX {
            "forever".to_string()
        } else {
            plan.valid_before.to_string()
        }
    )
    .unwrap();
    writeln!(out, "  Subjects ({}):", plan.subjects.len()).unwrap();
    for subject in &plan.subjects {
        writeln!(
            out,
            "    - {}  {}  [{:?} / {:?}]  {}",
            sanitize_terminal_str_limited(&subject.recomputed_fingerprint, MAX_DISPLAY_CHARS),
            sanitize_terminal_str_limited(&subject.algorithm, MAX_DISPLAY_CHARS),
            subject.protection_tier,
            subject.security_level,
            sanitize_terminal_str_limited(&subject.label, MAX_DISPLAY_CHARS)
        )
        .unwrap();
    }
    out
}

fn execute_signing_plan(
    plan: &SigningPlan,
    now: u64,
    confirm: impl FnOnce(usize) -> Result<bool>,
    load_ca: impl FnOnce() -> Result<PrivateKey>,
) -> Result<Vec<UserCertificate>> {
    if !plan.pre_approved {
        ensure!(
            confirm(plan.subjects.len())?,
            "certificate signing aborted by user"
        );
    }
    let ca = load_ca()?;
    issue_certificates_from_plan(&ca, plan, now)
}

fn resolve_principals(
    mut principals: Vec<String>,
    username: impl FnOnce() -> whoami::Result<String>,
) -> Result<Vec<String>> {
    if principals.is_empty() {
        principals.push(
            username()
                .context("could not determine the current local username; specify --principal")?,
        );
    }
    ensure!(
        !principals.iter().any(|p| {
            p.trim().is_empty()
                || p.len() > MAX_PRINCIPAL_BYTES
                || p.chars().any(is_dangerous_terminal_char)
        }),
        "provide a nonempty --principal (at most {MAX_PRINCIPAL_BYTES} bytes) without control or invisible characters"
    );
    principals.sort_unstable();
    principals.dedup();
    Ok(principals)
}

fn rsa_modulus_bits(rsa: &RsaPublicKey) -> usize {
    let raw = rsa.n().as_bytes();
    let Some(first_nz) = raw.iter().position(|&b| b != 0) else {
        return 0;
    };
    let trimmed = &raw[first_nz..];
    trimmed.len() * 8 - trimmed[0].leading_zeros() as usize
}

fn validate_ca_public_key(key: &KeyData) -> Result<()> {
    match key {
        KeyData::Ed25519(_) | KeyData::MlDsa44Ed25519(_) | KeyData::MlDsa87P384(_) => Ok(()),
        KeyData::Ecdsa(ec)
            if matches!(
                ec.curve(),
                EcdsaCurve::NistP256 | EcdsaCurve::NistP384 | EcdsaCurve::NistP521
            ) =>
        {
            Ok(())
        }
        KeyData::Rsa(rsa) => {
            let bits = rsa_modulus_bits(rsa);
            ensure!(
                bits >= MIN_RSA_CA_BITS,
                "RSA CA key is too small ({bits} bits; minimum {MIN_RSA_CA_BITS} bits)"
            );
            Ok(())
        }
        KeyData::Dsa(_) => bail!("DSA/SHA-1 CA keys are not supported"),
        _ => bail!(
            "unsupported CA key algorithm: {}",
            sanitize_terminal_str_limited(key.algorithm().as_str(), MAX_DISPLAY_CHARS)
        ),
    }
}

fn validate_ca_key(ca: &PrivateKey) -> Result<()> {
    match ca.key_data() {
        KeypairData::Ed25519(_) | KeypairData::MlDsa44Ed25519(_) | KeypairData::MlDsa87P384(_) => {}
        KeypairData::Ecdsa(ec)
            if matches!(
                ec.curve(),
                EcdsaCurve::NistP256 | EcdsaCurve::NistP384 | EcdsaCurve::NistP521
            ) => {}
        KeypairData::Rsa(rsa) => {
            let bits = rsa_modulus_bits(rsa.public());
            ensure!(
                bits >= MIN_RSA_CA_BITS,
                "RSA CA key is too small ({bits} bits; minimum {MIN_RSA_CA_BITS} bits)"
            );
        }
        KeypairData::Dsa(_) => bail!("DSA/SHA-1 CA keys are not supported"),
        KeypairData::Encrypted(_) => bail!("CA private key is still encrypted"),
        _ => bail!("unsupported CA key algorithm"),
    }
    validate_ca_public_key(ca.public_key().key_data())
}

fn validate_ca_signature_algorithm(alg: &Algorithm) -> Result<()> {
    match alg {
        Algorithm::Ed25519
        | Algorithm::MlDsa44Ed25519
        | Algorithm::MlDsa87P384
        | Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256 | EcdsaCurve::NistP384 | EcdsaCurve::NistP521,
        }
        | Algorithm::Rsa {
            hash: Some(HashAlg::Sha256 | HashAlg::Sha512),
        } => Ok(()),
        Algorithm::Rsa { hash: None } | Algorithm::Dsa => {
            bail!("SHA-1 certificate signatures are not supported")
        }
        other => bail!(
            "unsupported CA signature algorithm: {}",
            sanitize_terminal_str_limited(other.as_str(), MAX_DISPLAY_CHARS)
        ),
    }
}

fn validate_certificate_ca(certificate: &UserCertificate) -> Result<()> {
    let parsed = ssh_key::Certificate::from_bytes(certificate.blob())?;
    validate_ca_public_key(parsed.signature_key())?;
    validate_ca_signature_algorithm(&parsed.signature().algorithm())
}

fn issue_certificates_from_plan(
    ca: &PrivateKey,
    plan: &SigningPlan,
    now: u64,
) -> Result<Vec<UserCertificate>> {
    validate_ca_key(ca)?;
    let issuer = ca.public_key().fingerprint(HashAlg::Sha256).to_string();
    let mut certificates = Vec::new();
    for subject_plan in &plan.subjects {
        let subject = PublicKey::from_bytes(&subject_plan.ssh_public_key_blob)?;
        let key_id = format!("passhkey:{}", subject_plan.recomputed_fingerprint);
        if plan.validity == CertificateValidity::NoExpiry {
            let mut from_issuer = subject_plan
                .existing_certificates
                .iter()
                .filter(|cert| cert.issuer() == issuer);
            if let Some(existing) = from_issuer.next()
                && from_issuer.next().is_none()
                && existing.subject() == subject_plan.ssh_public_key_blob
                && existing.valid_at(now)
                && existing.details().key_id == key_id
                && existing.details().principals == plan.principals
                && existing.details().valid_before == u64::MAX
            {
                let cert = ssh_key::Certificate::from_bytes(existing.blob())?;
                if cert.critical_options().is_empty()
                    && cert.extensions().iter().count() == plan.extensions.len()
                    && plan
                        .extensions
                        .iter()
                        .all(|name| cert.extensions().get(name).is_some_and(OptionData::is_flag))
                {
                    continue;
                }
            }
        }

        let mut builder = Builder::new(
            random_bytes::<32>()?.to_vec(),
            subject.key_data().clone(),
            plan.valid_after,
            plan.valid_before,
        )?;
        builder
            .key_id(key_id.clone())?
            .serial(u64::from_be_bytes(random_bytes()?).max(1))?;
        for principal in &plan.principals {
            builder.valid_principal(principal)?;
        }
        // Match ssh-keygen's default user-certificate permissions.
        for extension in plan.extensions {
            builder.extension_data(*extension, [])?;
        }
        let signed = builder.sign(ca).with_context(|| {
            format!(
                "signing {}",
                sanitize_terminal_str_limited(&key_id, MAX_DISPLAY_CHARS)
            )
        })?;
        validate_ca_signature_algorithm(&signed.signature().algorithm())?;
        certificates.push(UserCertificate::parse(&signed.to_openssh()?)?);
    }
    Ok(certificates)
}

async fn attach<F: Future<Output = ()> + Unpin>(
    endpoint: &Endpoint,
    pairing_id: [u8; 16],
    certificate: UserCertificate,
    interrupt: &mut F,
) -> Result<()> {
    let reply = endpoint
        .exchange(
            pairing_id,
            KeyImportRequest::ReplaceCertificate {
                certificate: certificate.clone(),
            },
            interrupt,
        )
        .await?;
    let KeyImportReply::Stored { key } = reply else {
        bail!(
            "certificate not attached; check that the phone holds its subject key and approve the prompt"
        );
    };
    ensure!(
        key.ssh_public_key_blob == certificate.subject() && key.certificates.contains(&certificate),
        "phone did not acknowledge the matching certificate"
    );
    ensure!(
        key.certificates
            .iter()
            .filter(|stored| stored.issuer() == certificate.issuer())
            .count()
            == 1,
        "phone did not confirm replacement of the other certificates from this CA"
    );
    println!(
        "Certificate attached to {}",
        sanitize_terminal_str_limited(&key.label, MAX_DISPLAY_CHARS)
    );
    Ok(())
}

async fn refresh_after_attach<F: Future<Output = ()> + Unpin>(
    endpoint: &Endpoint,
    pairing_id: [u8; 16],
    interrupt: &mut F,
) -> Result<()> {
    if super::until_interrupt(interrupt, endpoint.sync_keys(pairing_id))
        .await?
        .is_err()
    {
        eprintln!("Run `passhkey sync` to refresh the agent.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use passhkey_crypto::keys::SshKeyAlgorithm;
    use ssh_key::{
        private::{Ed25519Keypair, RsaKeypair},
        rand_core::UnwrapErr,
    };

    fn phone_key(seed: u8) -> PublicKeySummary {
        let private = PrivateKey::new(Ed25519Keypair::from_seed(&[seed; 32]).into(), "").unwrap();
        PublicKeySummary {
            key_id: format!("key-{seed}"),
            label: format!("Key {seed}"),
            algorithm: SshKeyAlgorithm::Ed25519,
            ssh_public_key_blob: private.public_key().to_bytes().unwrap(),
            certificates: Vec::new(),
            fingerprint_sha256: private
                .public_key()
                .fingerprint(HashAlg::Sha256)
                .to_string(),
            protection_tier: ProtectionTier::HardwareSigningKey,
            security_level: HardwareSecurityLevel::Tee,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: false,
        }
    }

    #[test]
    fn principals_default_to_the_local_account_but_overrides_replace_it() {
        assert_eq!(
            resolve_principals(Vec::new(), || Ok("local-user".into())).unwrap(),
            ["local-user"]
        );
        assert_eq!(
            resolve_principals(
                vec!["deploy".into(), "alice".into(), "deploy".into()],
                || { panic!("explicit principals should not look up the local account") }
            )
            .unwrap(),
            ["alice", "deploy"]
        );
        assert!(resolve_principals(Vec::new(), || Ok(String::new())).is_err());
    }

    #[test]
    fn default_validity_is_finite_and_no_expiry_requires_opt_in() {
        assert_eq!(
            CertificateValidity::from_cli(None, false).unwrap(),
            CertificateValidity::Days(DEFAULT_CERT_VALID_DAYS)
        );
        assert_eq!(
            CertificateValidity::from_cli(Some(30), false).unwrap(),
            CertificateValidity::Days(30)
        );
        assert_eq!(
            CertificateValidity::from_cli(None, true).unwrap(),
            CertificateValidity::NoExpiry
        );
        assert!(CertificateValidity::from_cli(Some(30), true).is_err());
        assert!(CertificateValidity::from_cli(Some(0), false).is_err());
        assert_eq!(
            CertificateValidity::from_cli(Some(MAX_CERT_VALID_DAYS), false).unwrap(),
            CertificateValidity::Days(MAX_CERT_VALID_DAYS)
        );
        assert!(CertificateValidity::from_cli(Some(MAX_CERT_VALID_DAYS + 1), false).is_err());
        assert!(CertificateValidity::from_cli(Some(u32::MAX), false).is_err());
        assert!(
            CertificateValidity::Days(1)
                .valid_before(u64::MAX - 10)
                .is_err()
        );
        assert!(
            CertificateValidity::Days(1)
                .valid_before(u64::MAX - 86_400)
                .is_err()
        );
    }

    #[test]
    fn declined_prompt_never_loads_ca_and_produces_zero_signatures() {
        let keys = vec![phone_key(1), phone_key(2)];
        let now = 1_700_000_000;
        let plan = prepare_signing_plan(
            &keys,
            vec!["alice".into()],
            CertificateValidity::Days(DEFAULT_CERT_VALID_DAYS),
            &[],
            now,
        )
        .unwrap();
        assert!(!plan.pre_approved);
        let mut prompted = false;
        let mut ca_loaded = false;
        let result = execute_signing_plan(
            &plan,
            now,
            |count| {
                assert_eq!(count, 2);
                prompted = true;
                Ok(false)
            },
            || {
                ca_loaded = true;
                panic!("CA key must never be loaded when signing is declined");
            },
        );
        assert!(result.is_err());
        assert!(prompted);
        assert!(!ca_loaded);
    }

    #[test]
    fn without_fingerprint_filter_confirmation_runs_before_loading_ca() {
        let ca = PrivateKey::new(Ed25519Keypair::from_seed(&[7; 32]).into(), "").unwrap();
        let keys = vec![phone_key(1)];
        let now = 1_700_000_000;
        let plan = prepare_signing_plan(
            &keys,
            vec!["alice".into()],
            CertificateValidity::Days(DEFAULT_CERT_VALID_DAYS),
            &[],
            now,
        )
        .unwrap();
        assert!(!plan.pre_approved);
        let events = std::cell::RefCell::new(Vec::new());
        let issued = execute_signing_plan(
            &plan,
            now,
            |count| {
                assert_eq!(count, 1);
                events.borrow_mut().push("confirm");
                Ok(true)
            },
            || {
                events.borrow_mut().push("load_ca");
                Ok(ca.clone())
            },
        )
        .unwrap();
        assert_eq!(*events.borrow(), ["confirm", "load_ca"]);
        assert_eq!(issued.len(), 1);
    }

    #[test]
    fn fingerprint_filter_recomputes_from_blob_and_rejects_empty_or_spoofed_matches() {
        let ca = PrivateKey::new(Ed25519Keypair::from_seed(&[9; 32]).into(), "").unwrap();
        let key1 = phone_key(1);
        let key2 = phone_key(2);
        let real_fp1 = key1.fingerprint_sha256.clone();
        let now = 1_700_000_000;

        // Phone lies in the reported `fingerprint_sha256` field: must be rejected outright.
        let mut spoofed = key1.clone();
        spoofed.fingerprint_sha256 = "SHA256:spoofed-fingerprint-from-phone".into();
        let spoofed_keys = vec![spoofed, key2.clone()];
        for filter in [
            vec!["SHA256:spoofed-fingerprint-from-phone".to_string()],
            vec![real_fp1.clone()],
            Vec::new(),
        ] {
            assert!(
                prepare_signing_plan(
                    &spoofed_keys,
                    vec!["alice".into()],
                    CertificateValidity::Days(DEFAULT_CERT_VALID_DAYS),
                    &filter,
                    now,
                )
                .is_err()
            );
        }

        let keys = vec![key1.clone(), key2.clone()];
        assert!(
            prepare_signing_plan(
                &keys,
                vec!["alice".into()],
                CertificateValidity::Days(DEFAULT_CERT_VALID_DAYS),
                &["SHA256:missing-fingerprint".into()],
                now,
            )
            .is_err()
        );

        // Matching the recomputed SHA-256 signs ONLY key1 with finite default validity.
        let plan = prepare_signing_plan(
            &keys,
            vec!["alice".into()],
            CertificateValidity::Days(DEFAULT_CERT_VALID_DAYS),
            std::slice::from_ref(&real_fp1),
            now,
        )
        .unwrap();
        let rendered = format_signing_plan(&plan, "pixel");
        assert!(rendered.contains(&real_fp1));
        assert!(!rendered.contains(&key2.fingerprint_sha256));
        assert!(rendered.contains("90 day(s)"));
        assert!(rendered.contains("permit-pty"));
        assert!(rendered.contains("[HardwareSigningKey / Tee]"));
        assert!(rendered.contains("    - \"alice\"\n"));

        assert!(plan.pre_approved);
        let issued = execute_signing_plan(
            &plan,
            now,
            |_| panic!("explicit --key-fingerprint should not prompt interactively"),
            || Ok(ca.clone()),
        )
        .unwrap();
        assert_eq!(issued.len(), 1);
        assert_eq!(issued[0].subject(), key1.ssh_public_key_blob);
        assert_eq!(
            issued[0].details().valid_before,
            now + u64::from(DEFAULT_CERT_VALID_DAYS) * 86_400
        );
    }

    #[test]
    fn no_expiry_replaces_certificates_with_different_permissions() -> Result<()> {
        use ssh_key::encoding::Encode;
        let ca = PrivateKey::new(Ed25519Keypair::from_seed(&[3; 32]).into(), "")?;
        let now = 1_700_000_000;
        let mut plan = prepare_signing_plan(
            &[phone_key(1)],
            vec!["alice".into()],
            CertificateValidity::NoExpiry,
            &[],
            now,
        )?;
        let subject = PublicKey::from_bytes(&plan.subjects[0].ssh_public_key_blob)?;
        let key_id = format!("passhkey:{}", plan.subjects[0].recomputed_fingerprint);
        for difference in ["missing", "extra", "value", "critical"] {
            let mut builder = Builder::new(
                vec![1; 32],
                subject.key_data().clone(),
                plan.valid_after,
                plan.valid_before,
            )?;
            builder.key_id(&key_id)?.valid_principal("alice")?;
            let (&first, rest) = plan.extensions.split_first().unwrap();
            for &name in rest {
                builder.extension_data(name, [])?;
            }
            if difference != "missing" {
                builder.extension_data(
                    first,
                    if difference == "value" {
                        "x".encode_vec()?
                    } else {
                        Vec::new()
                    },
                )?;
            }
            if difference == "extra" {
                builder.extension_data("other", [])?;
            }
            if difference == "critical" {
                builder.critical_option_data("force-command", "true".encode_vec()?)?;
            }
            let cert = UserCertificate::parse(&builder.sign(&ca)?.to_openssh()?)?;
            plan.subjects[0].existing_certificates = vec![cert];
            let issued = issue_certificates_from_plan(&ca, &plan, now)?;
            assert_eq!(issued.len(), 1, "{difference}");
            plan.subjects[0].existing_certificates = issued;
            assert!(issue_certificates_from_plan(&ca, &plan, now)?.is_empty());
        }
        Ok(())
    }

    #[test]
    fn p521_ca_signs_every_subject_with_explicit_validity_and_can_resume_no_expiry() {
        let ca = PrivateKey::random(
            &mut UnwrapErr(getrandom::SysRng),
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521,
            },
        )
        .unwrap();
        let mut keys = vec![phone_key(1), phone_key(2)];
        let principals = vec!["alice".to_owned(), "deploy".to_owned()];
        let now = 1_700_000_000;

        let default_plan = prepare_signing_plan(
            &keys,
            principals.clone(),
            CertificateValidity::Days(DEFAULT_CERT_VALID_DAYS),
            &[],
            now,
        )
        .unwrap();
        let default_issued = issue_certificates_from_plan(&ca, &default_plan, now).unwrap();
        assert_eq!(default_issued.len(), 2);
        assert_eq!(
            default_issued[0].details().valid_before,
            now + u64::from(DEFAULT_CERT_VALID_DAYS) * 86_400
        );

        let no_expiry_plan = prepare_signing_plan(
            &keys,
            principals.clone(),
            CertificateValidity::NoExpiry,
            &[],
            now,
        )
        .unwrap();
        let issued = issue_certificates_from_plan(&ca, &no_expiry_plan, now).unwrap();
        let issuer = ca.public_key().fingerprint(HashAlg::Sha256).to_string();
        assert_eq!(issued.len(), 2);
        for (key, cert) in keys.iter().zip(&issued) {
            assert_eq!(cert.subject(), key.ssh_public_key_blob);
            assert_eq!(cert.issuer(), issuer);
            assert!(cert.valid_at(now));
            assert_eq!(cert.details().valid_before, u64::MAX);
            assert_eq!(cert.details().principals, principals);
            assert_ne!(cert.details().serial, 0);
        }
        keys[0].certificates.push(issued[0].clone());
        let other_ca = PrivateKey::new(Ed25519Keypair::from_seed(&[3; 32]).into(), "").unwrap();
        let other_plan = prepare_signing_plan(
            &keys[..1],
            principals.clone(),
            CertificateValidity::NoExpiry,
            &[],
            now,
        )
        .unwrap();
        let other = issue_certificates_from_plan(&other_ca, &other_plan, now).unwrap();
        keys[0].certificates.push(other[0].clone());
        let resume_plan = prepare_signing_plan(
            &keys,
            principals.clone(),
            CertificateValidity::NoExpiry,
            &[],
            now,
        )
        .unwrap();
        let remaining = issue_certificates_from_plan(&ca, &resume_plan, now).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].subject(), keys[1].ssh_public_key_blob);

        // Old versions appended certificates from the same issuer. Don't skip this key if
        // it has duplicates, even though one of those certificates has the requested settings.
        let older_plan = prepare_signing_plan(
            &keys[..1],
            principals.clone(),
            CertificateValidity::Days(1),
            &[],
            now,
        )
        .unwrap();
        let older = issue_certificates_from_plan(&ca, &older_plan, now).unwrap();
        keys[0].certificates.push(older[0].clone());
        let dup_plan = prepare_signing_plan(
            &keys,
            principals.clone(),
            CertificateValidity::NoExpiry,
            &[],
            now,
        )
        .unwrap();
        let remaining = issue_certificates_from_plan(&ca, &dup_plan, now).unwrap();
        assert_eq!(remaining.len(), 2);
        assert_eq!(remaining[0].subject(), keys[0].ssh_public_key_blob);

        let finite_plan =
            prepare_signing_plan(&keys, principals, CertificateValidity::Days(30), &[], now)
                .unwrap();
        let finite = issue_certificates_from_plan(&ca, &finite_plan, now).unwrap();
        assert_eq!(finite.len(), 2);
        assert_eq!(finite[0].details().valid_before, now + 30 * 86_400);
        assert!(
            prepare_signing_plan(&keys, Vec::new(), CertificateValidity::NoExpiry, &[], now)
                .is_err()
        );
    }

    #[test]
    fn prepare_signing_plan_rejects_weak_unsupported_mismatched_and_duplicate_keys() {
        use passhkey_crypto::ssh_wire::{SshWriter, ssh_fingerprint_sha256};

        let mut rng = UnwrapErr(getrandom::SysRng);
        let now = 1_700_000_000;
        let summary_for_blob = |blob: Vec<u8>, algorithm: SshKeyAlgorithm| PublicKeySummary {
            fingerprint_sha256: ssh_fingerprint_sha256(&blob),
            ssh_public_key_blob: blob,
            algorithm,
            ..phone_key(1)
        };

        // P-256 is host-key-only, not a supported signing key.
        let p256 = PrivateKey::random(
            &mut rng,
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
        )
        .unwrap();
        let p256_blob = p256.public_key().to_bytes().unwrap();

        // RSA-1024 and RSA-2048 are rejected as subject signing keys.
        let rsa1024 = PrivateKey::new(
            KeypairData::Rsa(RsaKeypair::random(&mut rng, 1024).unwrap()),
            "",
        )
        .unwrap();
        let rsa2048 = PrivateKey::new(
            KeypairData::Rsa(RsaKeypair::random(&mut rng, 2048).unwrap()),
            "",
        )
        .unwrap();

        // sk-ssh-ed25519@openssh.com and Algorithm::Other containing ANSI escape.
        let mut sk_w = SshWriter::new();
        sk_w.write_str("sk-ssh-ed25519@openssh.com");
        sk_w.write_bytes(&[1u8; 32]);
        sk_w.write_str("ssh:");
        let sk_blob = sk_w.into_bytes();

        let mut other_w = SshWriter::new();
        other_w.write_str("evil\x1b[2J@example.com");
        other_w.write_bytes(&[0u8; 8]);
        let other_blob = other_w.into_bytes();

        for bad in [
            summary_for_blob(p256_blob, SshKeyAlgorithm::EcdsaP384),
            summary_for_blob(
                rsa1024.public_key().to_bytes().unwrap(),
                SshKeyAlgorithm::Rsa3072,
            ),
            summary_for_blob(
                rsa2048.public_key().to_bytes().unwrap(),
                SshKeyAlgorithm::Rsa3072,
            ),
            summary_for_blob(sk_blob, SshKeyAlgorithm::Ed25519),
            summary_for_blob(other_blob, SshKeyAlgorithm::Ed25519),
            // Valid Ed25519 blob with mismatched phone-reported algorithm.
            summary_for_blob(phone_key(1).ssh_public_key_blob, SshKeyAlgorithm::EcdsaP384),
        ] {
            assert!(
                prepare_signing_plan(
                    &[bad],
                    vec!["alice".into()],
                    CertificateValidity::Days(30),
                    &[],
                    now,
                )
                .is_err()
            );
        }

        // Duplicate public key blobs are rejected.
        let dup = phone_key(1);
        assert!(
            prepare_signing_plan(
                &[dup.clone(), dup],
                vec!["alice".into()],
                CertificateValidity::Days(30),
                &[],
                now,
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_weak_rsa_ca_and_sha1_signatures() {
        let mut rng = UnwrapErr(getrandom::SysRng);
        let rsa1024_ca = PrivateKey::new(
            KeypairData::Rsa(RsaKeypair::random(&mut rng, 1024).unwrap()),
            "",
        )
        .unwrap();
        let rsa2048_ca = PrivateKey::new(
            KeypairData::Rsa(RsaKeypair::random(&mut rng, 2048).unwrap()),
            "",
        )
        .unwrap();
        let now = 1_700_000_000;
        let plan = prepare_signing_plan(
            &[phone_key(1)],
            vec!["alice".into()],
            CertificateValidity::Days(30),
            &[],
            now,
        )
        .unwrap();

        assert!(issue_certificates_from_plan(&rsa1024_ca, &plan, now).is_err());
        let issued = issue_certificates_from_plan(&rsa2048_ca, &plan, now).unwrap();
        assert_eq!(issued.len(), 1);
        validate_certificate_ca(&issued[0]).unwrap();

        assert!(validate_ca_signature_algorithm(&Algorithm::Rsa { hash: None }).is_err());
        assert!(validate_ca_signature_algorithm(&Algorithm::Dsa).is_err());
        assert!(
            validate_ca_signature_algorithm(&Algorithm::Rsa {
                hash: Some(HashAlg::Sha256)
            })
            .is_ok()
        );
        assert!(
            validate_ca_signature_algorithm(&Algorithm::Rsa {
                hash: Some(HashAlg::Sha512)
            })
            .is_ok()
        );
    }

    #[test]
    fn format_signing_plan_sanitizes_caps_and_disambiguates_principals() {
        let mut key = phone_key(1);
        key.label = format!(
            "ok\x1b[2J\n{}Subjects (1): fake {}",
            " ".repeat(5000),
            "Z".repeat(400)
        );
        key.protection_tier = ProtectionTier::SoftwareOnly;
        key.security_level = HardwareSecurityLevel::Software;
        let mut plan = prepare_signing_plan(
            &[key],
            vec!["alice, bob".into(), "carol\"x\\y".into()],
            CertificateValidity::Days(7),
            &[],
            1_700_000_000,
        )
        .unwrap();
        plan.subjects[0].algorithm = "evil\x1b[31m\n@example.com".into();

        let rendered = format_signing_plan(&plan, "pixel\x1b]52;c;AA==\x07\u{202E}");
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\x07'));
        assert!(!rendered.contains('\u{202E}'));
        assert!(
            rendered
                .contains("  Principals (2):\n    - \"alice, bob\"\n    - \"carol\\\"x\\\\y\"\n")
        );
        assert!(rendered.contains("[SoftwareOnly / Software]"));
        let subject_line = rendered
            .lines()
            .find(|l| l.contains(&plan.subjects[0].recomputed_fingerprint))
            .unwrap();
        assert!(subject_line.chars().count() < 300, "{subject_line}");
        assert!(subject_line.ends_with('…'));

        assert!(resolve_principals(vec!["alice\u{200B}".into()], || unreachable!()).is_err());
        assert!(
            resolve_principals(vec!["a".repeat(MAX_PRINCIPAL_BYTES + 1)], || unreachable!())
                .is_err()
        );
    }

    #[test]
    fn prompt_confirm_signing_requires_tty_and_repeats_subject_count() {
        let mut out = Vec::new();
        let err =
            prompt_confirm_signing_with_io(3, false, &mut b"y\n".as_slice(), &mut out).unwrap_err();
        assert!(err.to_string().contains("--key-fingerprint"), "{err}");
        assert!(out.is_empty());

        assert!(
            prompt_confirm_signing_with_io(3, true, &mut b"yes\n".as_slice(), &mut out).unwrap()
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Sign 3 certificate(s) with the local CA? [y/N]: "
        );

        let mut out = Vec::new();
        assert!(!prompt_confirm_signing_with_io(1, true, &mut b"\n".as_slice(), &mut out).unwrap());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Sign 1 certificate(s) with the local CA? [y/N]: "
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_cert_file_rejects_fifo_without_hanging() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let dir = std::env::temp_dir().join(format!("passhkey_cert_fifo_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("cert.fifo");
        let c_path = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);

        let err = open_regular_cert_file(&fifo).unwrap_err();
        assert!(err.to_string().contains("regular"), "{err}");
        assert!(open_regular_cert_file(&dir).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
