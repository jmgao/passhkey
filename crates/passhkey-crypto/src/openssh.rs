//! OpenSSH file formats used for phone-resident certificates and imported keys.
use crate::{
    CryptoError, Result,
    keys::SshPublicKey,
    sanitize_error_str,
    ssh_wire::{ssh_fingerprint_sha256, strip_leading_zeros},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use signature::Signer;
use ssh_key::{Algorithm, Certificate, HashAlg, PrivateKey, PublicKey, certificate::Options};

fn invalid(e: impl std::fmt::Display) -> CryptoError {
    CryptoError::InvalidKey(sanitize_error_str(&e.to_string(), 160))
}

pub const MAX_PRIVATE_BYTES: usize = 16 * 1024;
pub const MAX_CERT_LINE: usize = 16 * 1024;
pub const MAX_CERT_KEY_ID_BYTES: usize = 256;
pub const MAX_CERT_PRINCIPALS: usize = 64;
pub const MAX_CERT_PRINCIPAL_BYTES: usize = 256;
pub const MAX_CERT_OPTIONS: usize = 64;
pub const MAX_CERT_OPTION_NAME_BYTES: usize = 128;
pub const MAX_CERT_OPTION_VALUE_BYTES: usize = 1024;
pub const MIN_RSA_CA_BITS: usize = 2048;

/// Only the OpenSSH certificate line is serialized. All metadata is derived from its signed contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserCertificate {
    line: String,
    blob: Vec<u8>,
    subject: Vec<u8>,
    details: CertificateDetails,
}

/// Display metadata only; never used as the wire or storage representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateDetails {
    /// Digest of the complete signed blob (not the subject or CA fingerprint).
    pub fingerprint: String,
    pub issuer: String,
    pub algorithm: String,
    pub key_id: String,
    pub principals: Vec<String>,
    pub critical_options: Vec<(String, String)>,
    pub extensions: Vec<(String, String)>,
    #[serde(serialize_with = "decimal")]
    pub serial: u64,
    #[serde(serialize_with = "decimal")]
    pub valid_after: u64,
    #[serde(serialize_with = "decimal")]
    pub valid_before: u64,
}

// Preserve all 64 bits for JavaScript, including OpenSSH's forever sentinel.
fn decimal<S: Serializer>(n: &u64, s: S) -> std::result::Result<S::Ok, S::Error> {
    s.collect_str(n)
}

impl UserCertificate {
    pub fn parse(line: &str) -> Result<Self> {
        if line.len() > MAX_CERT_LINE {
            return Err(invalid("certificate too large"));
        }
        let mut cert = Certificate::from_openssh(line.trim()).map_err(invalid)?;
        if !cert.cert_type().is_user() {
            return Err(invalid(
                "expected a user certificate, not a host certificate",
            ));
        }
        // RSA SHA-2 names select a signature algorithm, not the agent's certificate key type.
        if cert.algorithm() != cert.public_key().algorithm() {
            return Err(invalid("certificate key type does not match its subject"));
        }
        // Reject SHA-1 and weak RSA CA keys explicitly rather than relying on
        // the `ssh-key` `sha1` feature staying disabled.
        match cert.signature().algorithm() {
            Algorithm::Rsa { hash } if !matches!(hash, Some(HashAlg::Sha256 | HashAlg::Sha512)) => {
                return Err(invalid(
                    "legacy SHA-1 RSA certificate signatures are not supported",
                ));
            }
            Algorithm::Dsa => {
                return Err(invalid("DSA certificate signatures are not supported"));
            }
            _ => {}
        }
        if cert.signature_key().algorithm() == Algorithm::Dsa {
            return Err(invalid("DSA CA keys are not supported"));
        }
        if let Some(rsa) = cert.signature_key().rsa() {
            let n = strip_leading_zeros(rsa.n().as_bytes());
            let bits = n.len() * 8 - n.first().map_or(0, |b| b.leading_zeros() as usize);
            if bits < MIN_RSA_CA_BITS {
                return Err(invalid(format!(
                    "RSA CA key must be at least {MIN_RSA_CA_BITS} bits"
                )));
            }
        }
        if cert.valid_after() >= cert.valid_before() {
            return Err(invalid("empty certificate validity interval"));
        }
        if cert.key_id().len() > MAX_CERT_KEY_ID_BYTES {
            return Err(invalid("certificate key ID exceeds maximum length"));
        }
        let principals = cert.valid_principals();
        if principals.len() > MAX_CERT_PRINCIPALS
            || principals
                .iter()
                .any(|p| p.len() > MAX_CERT_PRINCIPAL_BYTES)
        {
            return Err(invalid("certificate principals exceed maximum bounds"));
        }
        let critical_options = collect_options(cert.critical_options(), "critical options")?;
        let extensions = collect_options(cert.extensions(), "extensions")?;
        let subject = PublicKey::new(cert.public_key().clone(), "")
            .to_bytes()
            .map_err(invalid)?;
        SshPublicKey::from_ssh_blob(&subject)?.signing_algorithm()?;
        cert.verify_signature().map_err(invalid)?; // integrity only; sshd decides which CA is trusted
        cert.set_comment("");
        let blob = cert.to_bytes().map_err(invalid)?;
        let details = CertificateDetails {
            fingerprint: ssh_fingerprint_sha256(&blob),
            issuer: cert
                .signature_key()
                .fingerprint(HashAlg::Sha256)
                .to_string(),
            algorithm: cert.algorithm().to_certificate_type(),
            key_id: cert.key_id().to_owned(),
            principals: cert.valid_principals().iter().map(str::to_owned).collect(),
            critical_options,
            extensions,
            serial: cert.serial(),
            valid_after: cert.valid_after(),
            valid_before: cert.valid_before(),
        };
        Ok(Self {
            line: cert.to_openssh().map_err(invalid)?,
            blob,
            subject,
            details,
        })
    }
    pub fn details(&self) -> &CertificateDetails {
        &self.details
    }
    pub fn blob(&self) -> &[u8] {
        &self.blob
    }
    pub fn subject(&self) -> &[u8] {
        &self.subject
    }
    pub fn issuer(&self) -> &str {
        &self.details.issuer
    }
    pub fn expired(&self, now: u64) -> bool {
        now >= self.details.valid_before
    }
    pub fn valid_at(&self, now: u64) -> bool {
        self.details.valid_after <= now && !self.expired(now)
    }
    pub fn algorithm(&self) -> &str {
        &self.details.algorithm
    }
}
impl Serialize for UserCertificate {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.line)
    }
}
impl<'de> Deserialize<'de> for UserCertificate {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

fn collect_options(options: Options<'_>, kind: &str) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for (name, data) in options {
        if out.len() >= MAX_CERT_OPTIONS {
            return Err(invalid(format!("certificate {kind} exceed maximum count")));
        }
        let value = if data.is_flag() {
            ""
        } else {
            data.decode_string().map_err(invalid)?
        };
        if name.is_empty()
            || name.len() > MAX_CERT_OPTION_NAME_BYTES
            || value.len() > MAX_CERT_OPTION_VALUE_BYTES
        {
            return Err(invalid(format!(
                "certificate {kind} entry exceeds maximum length"
            )));
        }
        out.push((name.to_owned(), value.to_owned()));
    }
    Ok(out)
}

/// Check on the desktop that the private key signs for the advertised public key.
pub fn imported_public(key: &PrivateKey) -> Result<SshPublicKey> {
    let public = SshPublicKey::from_ssh_blob(&key.public_key().to_bytes().map_err(invalid)?)?;
    public.signing_algorithm()?;
    const CHECK: &[u8] = b"passhkey-import-key-consistency-v1";
    let signature = key.try_sign(CHECK).map_err(invalid)?;
    public.verify_ssh_signature(CHECK, &Vec::try_from(signature).map_err(invalid)?)?;
    Ok(public)
}
