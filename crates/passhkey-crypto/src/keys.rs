//! SSH public keys, software/unwrapped signers, and OpenSSH signature verification.
//!
//! Supported SSH key algorithms:
//! - `ssh-mldsa44-ed25519`
//! - `ssh-ed25519`
//! - `ecdsa-sha2-nistp384`
//! - `ssh-rsa` (3072- and 4096-bit)
//! - `ssh-mldsa87-p384` (experimental)
//!
//! Host verification for `session-bind@openssh.com` also supports `ecdsa-sha2-nistp256`
//! and `ssh-rsa` with 2048–16384-bit moduli.

use ed25519_dalek::{Signature as Ed25519Sig, SigningKey as Ed25519Sk, VerifyingKey as Ed25519Vk};
use ml_dsa::{
    EncodedSignature as MlDsaEncodedSig, EncodedVerifyingKey as MlDsaEncodedVk, Keypair as _,
    MlDsa44, MlDsa87, MlDsaParams, Seed as MlDsaSeed, Signature as MlDsaSig, SigningKey as MlDsaSk,
    VerifyingKey as MlDsaVk,
};
use p256::ecdsa::{Signature as P256Sig, VerifyingKey as P256Vk};
use p384::ecdsa::{
    Signature as P384Sig, SigningKey as P384Sk, VerifyingKey as P384Vk,
    signature::{Signer as _, Verifier as _},
};
use rsa::{BoxedUint, PublicKey as RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ssh_wire::{
    SshReader, SshWriter, encode_ssh_ecdsa_rs, format_authorized_key, ssh_fingerprint_sha256,
    strip_leading_zeros, validate_canonical_unsigned_mpint,
};
use crate::{CryptoError, Result, random_bytes, sanitize_error_str};

const MAX_ERROR_FIELD_BYTES: usize = 64;

/// RFC 10073 / `draft-ietf-sshm-composite-sigs` domain-separation prefix.
pub const COMPOSITE_SIG_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
pub const LABEL_MLDSA44_ED25519: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
pub const LABEL_MLDSA87_P384: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

pub const ALG_MLDSA44_ED25519: &str = "ssh-mldsa44-ed25519";
pub const ALG_ED25519: &str = "ssh-ed25519";
pub const ALG_ECDSA_P384: &str = "ecdsa-sha2-nistp384";
pub const ALG_ECDSA_P256: &str = "ecdsa-sha2-nistp256";
pub const ALG_MLDSA87_P384: &str = "ssh-mldsa87-p384";
pub const ALG_RSA: &str = "ssh-rsa";
pub const ALG_RSA_SHA2_256: &str = "rsa-sha2-256";
pub const ALG_RSA_SHA2_512: &str = "rsa-sha2-512";

/// OpenSSH agent `SSH_AGENTC_SIGN_REQUEST` flags for RSA SHA-2 signatures (RFC 8332).
pub const SSH_AGENT_RSA_SHA2_256: u32 = 0x02;
pub const SSH_AGENT_RSA_SHA2_512: u32 = 0x04;

pub const MLDSA44_PK_LEN: usize = 1312;
pub const MLDSA44_SIG_LEN: usize = 2420;
pub const MLDSA87_PK_LEN: usize = 2592;
pub const MLDSA87_SIG_LEN: usize = 4627;
pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const P384_UNCOMPRESSED_PK_LEN: usize = 97;
pub const P256_UNCOMPRESSED_PK_LEN: usize = 65;

/// SSH key algorithms that Passhkey can generate and sign with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshKeyAlgorithm {
    MlDsa44Ed25519,
    Ed25519,
    EcdsaP384,
    MlDsa87P384,
    Rsa3072,
    Rsa4096,
}

impl SshKeyAlgorithm {
    pub fn ssh_name(self) -> &'static str {
        match self {
            Self::MlDsa44Ed25519 => ALG_MLDSA44_ED25519,
            Self::Ed25519 => ALG_ED25519,
            Self::EcdsaP384 => ALG_ECDSA_P384,
            Self::MlDsa87P384 => ALG_MLDSA87_P384,
            Self::Rsa3072 => "rsa-3072",
            Self::Rsa4096 => "rsa-4096",
        }
    }

    pub fn from_ssh_name(name: &str) -> Result<Self> {
        match name {
            ALG_MLDSA44_ED25519 => Ok(Self::MlDsa44Ed25519),
            ALG_ED25519 => Ok(Self::Ed25519),
            ALG_ECDSA_P384 => Ok(Self::EcdsaP384),
            ALG_MLDSA87_P384 => Ok(Self::MlDsa87P384),
            "rsa-3072" => Ok(Self::Rsa3072),
            "rsa-4096" => Ok(Self::Rsa4096),
            other => Err(CryptoError::UnsupportedAlgorithm(sanitize_error_str(
                other,
                MAX_ERROR_FIELD_BYTES,
            ))),
        }
    }

    pub fn is_experimental(self) -> bool {
        matches!(self, Self::MlDsa87P384)
    }
}

/// Honest hardware protection tier reported by the mobile app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionTier {
    /// Non-exportable signing key executed inside secure hardware (StrongBox / TEE).
    HardwareSigningKey,
    /// Classical half is a hardware signing key; PQ half seed is sealed by a hardware AES key.
    HybridHardwarePlusSealedPqc,
    /// Software signing seed(s) sealed at rest by a hardware AES-256-GCM wrapping key.
    HardwareSealedSoftwareKey,
    /// Software-only key (hardware keystore unavailable or downgraded on device).
    SoftwareOnly,
}

/// Runtime-queried hardware security level (`KeyInfo.getSecurityLevel()`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareSecurityLevel {
    StrongBox,
    Tee,
    SecureEnclave,
    Software,
}

/// Biometric authorization policy enforced on the hardware key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BiometricAuthPolicy {
    /// Strict `timeout = 0` per-operation `BiometricPrompt.CryptoObject`.
    PerOperationCryptoObject,
    /// Short `HardwareAuthToken` validity window (e.g. 5 seconds) for split-hardware hybrid signing.
    AuthWindow { seconds: u32 },
}

/// Build the RFC 10073 / `draft-ietf-sshm-composite-sigs` message representative `M'`:
/// `Prefix || Label || len(ctx) || ctx || SHA-512(M)`.
pub fn composite_message_representative(
    label: &[u8],
    ctx: &[u8],
    message: &[u8],
) -> Result<Vec<u8>> {
    let ctx_len = u8::try_from(ctx.len())
        .map_err(|_| CryptoError::Wire("composite context exceeds 255 bytes".into()))?;
    let prehash = Sha512::digest(message);
    let mut mp = Vec::with_capacity(
        COMPOSITE_SIG_PREFIX.len() + label.len() + 1 + ctx.len() + prehash.len(),
    );
    mp.extend_from_slice(COMPOSITE_SIG_PREFIX);
    mp.extend_from_slice(label);
    mp.push(ctx_len);
    mp.extend_from_slice(ctx);
    mp.extend_from_slice(&prehash);
    Ok(mp)
}

/// An SSH public key (supports all Passhkey signing algorithms plus P-256 for verifying server host keys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshPublicKey {
    MlDsa44Ed25519 {
        mldsa44_pk: Vec<u8>,
        ed25519_pk: [u8; ED25519_PK_LEN],
    },
    Ed25519([u8; ED25519_PK_LEN]),
    EcdsaP384(Vec<u8>), // uncompressed SEC1 point (97 bytes)
    EcdsaP256(Vec<u8>), // uncompressed SEC1 point (65 bytes) — host-key verification
    MlDsa87P384 {
        mldsa87_pk: Vec<u8>,
        p384_q: Vec<u8>, // uncompressed SEC1 point (97 bytes)
    },
    Rsa {
        /// Big-endian unsigned public exponent `e`.
        e: Vec<u8>,
        /// Big-endian unsigned modulus `n`.
        n: Vec<u8>,
    },
}

impl SshPublicKey {
    /// Classical component of a composite identity. Only for secure import and
    /// validation; never advertise it as a standalone SSH identity.
    pub fn hybrid_classical(&self) -> Option<Self> {
        match self {
            Self::MlDsa44Ed25519 { ed25519_pk, .. } => Some(Self::Ed25519(*ed25519_pk)),
            Self::MlDsa87P384 { p384_q, .. } => Some(Self::EcdsaP384(p384_q.clone())),
            _ => None,
        }
    }

    /// P-256 is for host verification only. Both RSA sizes are encoded as ssh-rsa.
    pub fn signing_algorithm(&self) -> Result<SshKeyAlgorithm> {
        match self {
            Self::Rsa { n, .. } => {
                match n.len() * 8 - n.first().map_or(0, |b| b.leading_zeros() as usize) {
                    3072 => Ok(SshKeyAlgorithm::Rsa3072),
                    4096 => Ok(SshKeyAlgorithm::Rsa4096),
                    _ => Err(CryptoError::UnsupportedAlgorithm(
                        "expected 3072- or 4096-bit RSA".into(),
                    )),
                }
            }
            _ => SshKeyAlgorithm::from_ssh_name(self.algorithm_name()),
        }
    }

    pub fn algorithm_name(&self) -> &'static str {
        match self {
            Self::MlDsa44Ed25519 { .. } => ALG_MLDSA44_ED25519,
            Self::Ed25519(_) => ALG_ED25519,
            Self::EcdsaP384(_) => ALG_ECDSA_P384,
            Self::EcdsaP256(_) => ALG_ECDSA_P256,
            Self::MlDsa87P384 { .. } => ALG_MLDSA87_P384,
            Self::Rsa { .. } => ALG_RSA,
        }
    }

    pub fn to_ssh_blob(&self) -> Vec<u8> {
        let mut w = SshWriter::new();
        match self {
            Self::MlDsa44Ed25519 {
                mldsa44_pk,
                ed25519_pk,
            } => {
                w.write_str(ALG_MLDSA44_ED25519);
                w.write_u32(
                    u32::try_from(mldsa44_pk.len() + ed25519_pk.len())
                        .expect("SSH key blob exceeds u32::MAX"),
                );
                w.write_raw(mldsa44_pk);
                w.write_raw(ed25519_pk);
            }
            Self::Ed25519(pk) => {
                w.write_str(ALG_ED25519);
                w.write_bytes(pk);
            }
            Self::EcdsaP384(q) => {
                w.write_str(ALG_ECDSA_P384);
                w.write_str("nistp384");
                w.write_bytes(q);
            }
            Self::EcdsaP256(q) => {
                w.write_str(ALG_ECDSA_P256);
                w.write_str("nistp256");
                w.write_bytes(q);
            }
            Self::MlDsa87P384 { mldsa87_pk, p384_q } => {
                w.write_str(ALG_MLDSA87_P384);
                w.write_u32(
                    u32::try_from(mldsa87_pk.len() + 4 + p384_q.len())
                        .expect("SSH key blob exceeds u32::MAX"),
                );
                w.write_raw(mldsa87_pk);
                w.write_bytes(p384_q);
            }
            Self::Rsa { e, n } => {
                w.write_str(ALG_RSA);
                w.write_mpint_unsigned(e);
                w.write_mpint_unsigned(n);
            }
        }
        w.into_bytes()
    }

    pub fn from_ssh_blob(blob: &[u8]) -> Result<Self> {
        let mut r = SshReader::new(blob);
        let alg = r.read_str()?;
        let pk = match alg {
            ALG_MLDSA44_ED25519 => {
                let combined = r.read_bytes()?;
                if combined.len() != MLDSA44_PK_LEN + ED25519_PK_LEN {
                    return Err(CryptoError::InvalidKey(format!(
                        "invalid ssh-mldsa44-ed25519 key length: {}",
                        combined.len()
                    )));
                }
                let mut ed25519_pk = [0u8; ED25519_PK_LEN];
                ed25519_pk.copy_from_slice(&combined[MLDSA44_PK_LEN..]);
                Ed25519Vk::from_bytes(&ed25519_pk)
                    .map_err(|e| CryptoError::InvalidKey(format!("invalid ed25519 pk: {e}")))?;
                Self::MlDsa44Ed25519 {
                    mldsa44_pk: combined[..MLDSA44_PK_LEN].to_vec(),
                    ed25519_pk,
                }
            }
            ALG_ED25519 => {
                let pk: [u8; ED25519_PK_LEN] = r
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKey("invalid ed25519 pk length".into()))?;
                Ed25519Vk::from_bytes(&pk)
                    .map_err(|e| CryptoError::InvalidKey(format!("invalid ed25519 pk: {e}")))?;
                Self::Ed25519(pk)
            }
            ALG_ECDSA_P384 => {
                let curve = r.read_str()?;
                if curve != "nistp384" {
                    return Err(CryptoError::InvalidKey(format!(
                        "unexpected curve: {}",
                        sanitize_error_str(curve, MAX_ERROR_FIELD_BYTES)
                    )));
                }
                let q = r.read_bytes()?;
                if q.len() != P384_UNCOMPRESSED_PK_LEN || q[0] != 0x04 {
                    return Err(CryptoError::InvalidKey(
                        "P-384 point must be uncompressed SEC1 (97 bytes)".into(),
                    ));
                }
                P384Vk::from_sec1_bytes(q)
                    .map_err(|e| CryptoError::InvalidKey(format!("invalid P-384 point: {e}")))?;
                Self::EcdsaP384(q.to_vec())
            }
            ALG_ECDSA_P256 => {
                let curve = r.read_str()?;
                if curve != "nistp256" {
                    return Err(CryptoError::InvalidKey(format!(
                        "unexpected curve: {}",
                        sanitize_error_str(curve, MAX_ERROR_FIELD_BYTES)
                    )));
                }
                let q = r.read_bytes()?;
                if q.len() != P256_UNCOMPRESSED_PK_LEN || q[0] != 0x04 {
                    return Err(CryptoError::InvalidKey(
                        "P-256 point must be uncompressed SEC1 (65 bytes)".into(),
                    ));
                }
                P256Vk::from_sec1_bytes(q)
                    .map_err(|e| CryptoError::InvalidKey(format!("invalid P-256 point: {e}")))?;
                Self::EcdsaP256(q.to_vec())
            }
            ALG_MLDSA87_P384 => {
                let combined = r.read_bytes()?;
                if combined.len() < MLDSA87_PK_LEN + 4 {
                    return Err(CryptoError::InvalidKey(
                        "truncated ssh-mldsa87-p384 key".into(),
                    ));
                }
                let mut inner = SshReader::new(&combined[MLDSA87_PK_LEN..]);
                let p384_q = inner.read_bytes()?;
                inner.ensure_eof()?;
                if p384_q.len() != P384_UNCOMPRESSED_PK_LEN || p384_q[0] != 0x04 {
                    return Err(CryptoError::InvalidKey(
                        "P-384 point must be uncompressed SEC1 (97 bytes)".into(),
                    ));
                }
                P384Vk::from_sec1_bytes(p384_q)
                    .map_err(|e| CryptoError::InvalidKey(format!("invalid P-384 point: {e}")))?;
                Self::MlDsa87P384 {
                    mldsa87_pk: combined[..MLDSA87_PK_LEN].to_vec(),
                    p384_q: p384_q.to_vec(),
                }
            }
            ALG_RSA => {
                let e = validate_canonical_unsigned_mpint(r.read_bytes()?).map_err(|err| {
                    CryptoError::InvalidKey(format!("invalid RSA exponent mpint: {err}"))
                })?;
                let n = validate_canonical_unsigned_mpint(r.read_bytes()?).map_err(|err| {
                    CryptoError::InvalidKey(format!("invalid RSA modulus mpint: {err}"))
                })?;
                rsa_public_key(n, e)?;
                Self::Rsa {
                    e: e.to_vec(),
                    n: n.to_vec(),
                }
            }
            other => {
                return Err(CryptoError::UnsupportedAlgorithm(sanitize_error_str(
                    other,
                    MAX_ERROR_FIELD_BYTES,
                )));
            }
        };
        r.ensure_eof()?;
        Ok(pk)
    }

    pub fn fingerprint_sha256(&self) -> String {
        ssh_fingerprint_sha256(&self.to_ssh_blob())
    }

    pub fn to_authorized_key(&self, comment: Option<&str>) -> Result<String> {
        format_authorized_key(self.algorithm_name(), &self.to_ssh_blob(), comment)
    }

    /// Verify an OpenSSH wire signature blob (`string alg || string sig_data`) over `message`.
    pub fn verify_ssh_signature(&self, message: &[u8], sig_blob: &[u8]) -> Result<()> {
        self.verify_ssh_signature_inner(message, sig_blob, None)
    }

    /// Verify an OpenSSH wire signature blob against the `SSH_AGENTC_SIGN_REQUEST` flags.
    pub fn verify_ssh_signature_for_flags(
        &self,
        message: &[u8],
        sig_blob: &[u8],
        sign_flags: u32,
    ) -> Result<()> {
        let expected_rsa_alg = match self {
            Self::Rsa { .. } => Some(rsa_signature_algorithm_for_flags(sign_flags)?),
            _ => {
                if sign_flags != 0 {
                    return Err(CryptoError::InvalidSignature(format!(
                        "unexpected agent sign flags 0x{sign_flags:x} for {}",
                        self.algorithm_name()
                    )));
                }
                None
            }
        };
        self.verify_ssh_signature_inner(message, sig_blob, expected_rsa_alg)
    }

    fn verify_ssh_signature_inner(
        &self,
        message: &[u8],
        sig_blob: &[u8],
        expected_rsa_alg: Option<&str>,
    ) -> Result<()> {
        let mut r = SshReader::new(sig_blob);
        let sig_alg = r.read_str()?;
        let sig_data = r.read_bytes()?;
        r.ensure_eof()?;

        let alg_matches = match self {
            Self::Rsa { .. } => match expected_rsa_alg {
                Some(expected) => sig_alg == expected,
                None => sig_alg == ALG_RSA_SHA2_512 || sig_alg == ALG_RSA_SHA2_256,
            },
            _ => sig_alg == self.algorithm_name(),
        };
        if !alg_matches {
            return Err(CryptoError::InvalidSignature(format!(
                "signature algorithm {} does not match key {}",
                sanitize_error_str(sig_alg, MAX_ERROR_FIELD_BYTES),
                self.algorithm_name()
            )));
        }

        match self {
            Self::MlDsa44Ed25519 {
                mldsa44_pk,
                ed25519_pk,
            } => {
                if sig_data.len() != MLDSA44_SIG_LEN + ED25519_SIG_LEN {
                    return Err(CryptoError::InvalidSignature(format!(
                        "invalid mldsa44-ed25519 sig length: {}",
                        sig_data.len()
                    )));
                }
                let mp = composite_message_representative(LABEL_MLDSA44_ED25519, b"", message)?;
                verify_mldsa::<MlDsa44>(
                    mldsa44_pk,
                    &sig_data[..MLDSA44_SIG_LEN],
                    &mp,
                    LABEL_MLDSA44_ED25519,
                )?;
                verify_ed25519(ed25519_pk, &mp, &sig_data[MLDSA44_SIG_LEN..])
            }
            Self::Ed25519(pk) => verify_ed25519(pk, message, sig_data),
            Self::EcdsaP384(q) => verify_p384_ssh_rs(q, message, sig_data),
            Self::EcdsaP256(q) => {
                let mut sr = SshReader::new(sig_data);
                let r_bytes = sr.read_mpint_fixed::<32>()?;
                let s_bytes = sr.read_mpint_fixed::<32>()?;
                sr.ensure_eof()?;
                let mut raw = [0u8; 64];
                raw[..32].copy_from_slice(&r_bytes);
                raw[32..].copy_from_slice(&s_bytes);
                let sig = P256Sig::from_slice(&raw)
                    .map_err(|_| CryptoError::InvalidSignature("P-256 sig".into()))?;
                let vk = P256Vk::from_sec1_bytes(q)
                    .map_err(|_| CryptoError::InvalidKey("P-256 pk".into()))?;
                vk.verify(message, &sig)
                    .map_err(|_| CryptoError::VerificationFailed)
            }
            Self::MlDsa87P384 { mldsa87_pk, p384_q } => {
                if sig_data.len() <= MLDSA87_SIG_LEN {
                    return Err(CryptoError::InvalidSignature(
                        "truncated mldsa87-p384 sig".into(),
                    ));
                }
                let mp = composite_message_representative(LABEL_MLDSA87_P384, b"", message)?;
                verify_mldsa::<MlDsa87>(
                    mldsa87_pk,
                    &sig_data[..MLDSA87_SIG_LEN],
                    &mp,
                    LABEL_MLDSA87_P384,
                )?;
                verify_p384_ssh_rs(p384_q, &mp, &sig_data[MLDSA87_SIG_LEN..])
            }
            Self::Rsa { e, n } => {
                let rsa_pk = rsa_public_key(strip_leading_zeros(n), strip_leading_zeros(e))?;
                let verified = if sig_alg == ALG_RSA_SHA2_512 {
                    rsa_pk.pkcs1v15_verify::<Sha512>(message, sig_data)
                } else {
                    rsa_pk.pkcs1v15_verify::<Sha256>(message, sig_data)
                };
                verified.map_err(|_| CryptoError::VerificationFailed)
            }
        }
    }
}

/// Software / unwrapped seed keypair used for:
/// - Rust-side signing of StrongBox-unwrapped `ssh-mldsa44-ed25519` and `ssh-ed25519` seeds
/// - Desktop/mobile internal testing and simulated mobile peers
/// - Combining hardware-signed P-384 DER signatures with ML-DSA-87 signatures
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub enum SoftwareKeyPair {
    MlDsa44Ed25519 {
        mldsa44_seed: [u8; 32],
        ed25519_seed: [u8; 32],
    },
    Ed25519 {
        ed25519_seed: [u8; 32],
    },
    EcdsaP384 {
        scalar_be: [u8; 48],
    },
    MlDsa87P384 {
        mldsa87_seed: [u8; 32],
        p384_scalar_be: [u8; 48],
    },
}

impl SoftwareKeyPair {
    pub fn generate(alg: SshKeyAlgorithm) -> Result<Self> {
        match alg {
            SshKeyAlgorithm::MlDsa44Ed25519 => Ok(Self::MlDsa44Ed25519 {
                mldsa44_seed: random_bytes()?,
                ed25519_seed: random_bytes()?,
            }),
            SshKeyAlgorithm::Ed25519 => Ok(Self::Ed25519 {
                ed25519_seed: random_bytes()?,
            }),
            SshKeyAlgorithm::EcdsaP384 => Ok(Self::EcdsaP384 {
                scalar_be: *random_valid_p384_scalar()?,
            }),
            SshKeyAlgorithm::MlDsa87P384 => Ok(Self::MlDsa87P384 {
                mldsa87_seed: random_bytes()?,
                p384_scalar_be: *random_valid_p384_scalar()?,
            }),
            SshKeyAlgorithm::Rsa3072 | SshKeyAlgorithm::Rsa4096 => {
                Err(CryptoError::UnsupportedAlgorithm(
                    "RSA key generation requires Android Keystore".into(),
                ))
            }
        }
    }

    pub fn algorithm(&self) -> SshKeyAlgorithm {
        match self {
            Self::MlDsa44Ed25519 { .. } => SshKeyAlgorithm::MlDsa44Ed25519,
            Self::Ed25519 { .. } => SshKeyAlgorithm::Ed25519,
            Self::EcdsaP384 { .. } => SshKeyAlgorithm::EcdsaP384,
            Self::MlDsa87P384 { .. } => SshKeyAlgorithm::MlDsa87P384,
        }
    }

    pub fn public_key(&self) -> Result<SshPublicKey> {
        match self {
            Self::MlDsa44Ed25519 {
                mldsa44_seed,
                ed25519_seed,
            } => Ok(SshPublicKey::MlDsa44Ed25519 {
                mldsa44_pk: mldsa44_public_key_from_seed(mldsa44_seed),
                ed25519_pk: Ed25519Sk::from_bytes(ed25519_seed)
                    .verifying_key()
                    .to_bytes(),
            }),
            Self::Ed25519 { ed25519_seed } => Ok(SshPublicKey::Ed25519(
                Ed25519Sk::from_bytes(ed25519_seed)
                    .verifying_key()
                    .to_bytes(),
            )),
            Self::EcdsaP384 { scalar_be } => Ok(SshPublicKey::EcdsaP384(
                p384_public_key_from_scalar(scalar_be)?,
            )),
            Self::MlDsa87P384 {
                mldsa87_seed,
                p384_scalar_be,
            } => Ok(SshPublicKey::MlDsa87P384 {
                mldsa87_pk: mldsa87_public_key_from_seed(mldsa87_seed),
                p384_q: p384_public_key_from_scalar(p384_scalar_be)?,
            }),
        }
    }

    /// Sign `message` and return the OpenSSH signature wire blob (`string alg || string sig`).
    pub fn sign_ssh(&self, message: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::MlDsa44Ed25519 {
                mldsa44_seed,
                ed25519_seed,
            } => {
                let mp = composite_message_representative(LABEL_MLDSA44_ED25519, b"", message)?;
                let ed_sig = Ed25519Sk::from_bytes(ed25519_seed).sign(&mp);
                sign_mldsa_composite::<MlDsa44>(
                    ALG_MLDSA44_ED25519,
                    LABEL_MLDSA44_ED25519,
                    mldsa44_seed,
                    &mp,
                    &ed_sig.to_bytes(),
                )
            }
            Self::Ed25519 { ed25519_seed } => {
                let ed_sig = Ed25519Sk::from_bytes(ed25519_seed).sign(message);
                Ok(encode_ssh_signature(ALG_ED25519, &ed_sig.to_bytes()))
            }
            Self::EcdsaP384 { scalar_be } => Ok(encode_ssh_signature(
                ALG_ECDSA_P384,
                &sign_p384_ssh_rs(scalar_be, message)?,
            )),
            Self::MlDsa87P384 {
                mldsa87_seed,
                p384_scalar_be,
            } => {
                let mp = composite_message_representative(LABEL_MLDSA87_P384, b"", message)?;
                let ssh_rs = sign_p384_ssh_rs(p384_scalar_be, &mp)?;
                sign_mldsa_composite::<MlDsa87>(
                    ALG_MLDSA87_P384,
                    LABEL_MLDSA87_P384,
                    mldsa87_seed,
                    &mp,
                    &ssh_rs,
                )
            }
        }
    }
}

fn encode_ssh_signature(alg: &str, sig_data: &[u8]) -> Vec<u8> {
    let mut w = SshWriter::with_capacity(alg.len() + sig_data.len() + 8);
    w.write_str(alg);
    w.write_bytes(sig_data);
    w.into_bytes()
}

fn p384_signing_key(scalar_be: &[u8; 48]) -> Result<P384Sk> {
    let scalar = Zeroizing::new((*scalar_be).into());
    P384Sk::from_bytes(&scalar).map_err(|_| CryptoError::InvalidKey("P-384 scalar".into()))
}

fn p384_public_key_from_scalar(scalar_be: &[u8; 48]) -> Result<Vec<u8>> {
    Ok(p384_signing_key(scalar_be)?
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec())
}

fn sign_p384_ssh_rs(scalar_be: &[u8; 48], message: &[u8]) -> Result<Vec<u8>> {
    let sig: P384Sig = p384_signing_key(scalar_be)?.sign(message);
    let raw = sig.to_bytes();
    Ok(encode_ssh_ecdsa_rs(&raw[..48], &raw[48..]))
}

fn rsa_public_key(n: &[u8], e: &[u8]) -> Result<RsaPublicKey> {
    const MAX_BITS: usize = 16_384;

    // Bound allocations before the RSA constructor checks bit length and parity.
    if n.is_empty() || n.len() > MAX_BITS / 8 {
        return Err(CryptoError::InvalidKey("invalid RSA modulus length".into()));
    }
    if e.is_empty() || e.len() > 8 {
        return Err(CryptoError::InvalidKey(
            "RSA exponent must be between 1 and 8 bytes".into(),
        ));
    }
    RsaPublicKey::new_with_size_limits(
        BoxedUint::from_be_slice_vartime(n),
        BoxedUint::from_be_slice_vartime(e),
        2048..=MAX_BITS,
    )
    .map_err(|err| CryptoError::InvalidKey(format!("invalid RSA public key: {err}")))
}

fn verify_ed25519(pk: &[u8; ED25519_PK_LEN], message: &[u8], sig_data: &[u8]) -> Result<()> {
    let vk = Ed25519Vk::from_bytes(pk).map_err(|_| CryptoError::InvalidKey("ed25519 pk".into()))?;
    let sig = Ed25519Sig::from_slice(sig_data)
        .map_err(|_| CryptoError::InvalidSignature("ed25519 sig".into()))?;
    vk.verify_strict(message, &sig)
        .map_err(|_| CryptoError::VerificationFailed)
}

fn verify_mldsa<P: MlDsaParams>(
    pk: &[u8],
    sig_bytes: &[u8],
    mp: &[u8],
    label: &[u8],
) -> Result<()> {
    let pk_arr: MlDsaEncodedVk<P> = pk
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("mldsa pk size".into()))?;
    let ml_vk = MlDsaVk::<P>::decode(&pk_arr);
    let sig_arr: MlDsaEncodedSig<P> = sig_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature("mldsa sig size".into()))?;
    let ml_sig = MlDsaSig::<P>::decode(&sig_arr)
        .ok_or_else(|| CryptoError::InvalidSignature("malformed mldsa sig".into()))?;
    if !ml_vk.verify_with_context(mp, label, &ml_sig) {
        return Err(CryptoError::VerificationFailed);
    }
    Ok(())
}

fn verify_p384_ssh_rs(q: &[u8], message: &[u8], sig_data: &[u8]) -> Result<()> {
    let mut sr = SshReader::new(sig_data);
    let r_bytes = sr.read_mpint_fixed::<48>()?;
    let s_bytes = sr.read_mpint_fixed::<48>()?;
    sr.ensure_eof()?;
    let mut raw = [0u8; 96];
    raw[..48].copy_from_slice(&r_bytes);
    raw[48..].copy_from_slice(&s_bytes);
    let sig =
        P384Sig::from_slice(&raw).map_err(|_| CryptoError::InvalidSignature("P-384 sig".into()))?;
    let vk = P384Vk::from_sec1_bytes(q).map_err(|_| CryptoError::InvalidKey("P-384 pk".into()))?;
    vk.verify(message, &sig)
        .map_err(|_| CryptoError::VerificationFailed)
}

fn sign_mldsa_composite<P: MlDsaParams>(
    alg: &str,
    label: &[u8],
    seed: &[u8; 32],
    mp: &[u8],
    classical_sig: &[u8],
) -> Result<Vec<u8>> {
    let seed = Zeroizing::new(MlDsaSeed::from(*seed));
    // FIPS 204 hedged (randomized) signing; also used by DeviceIdentityKeyPair::sign.
    let ml_sig = MlDsaSk::<P>::from_seed(&seed)
        .expanded_key()
        .sign_randomized(mp, label, &mut getrandom::SysRng)
        .map_err(|e| CryptoError::InvalidSignature(format!("{alg} sign: {e}")))?;
    let ml_bytes = ml_sig.encode();
    let mut w = SshWriter::with_capacity(alg.len() + ml_bytes.len() + classical_sig.len() + 8);
    w.write_str(alg);
    w.write_u32(
        u32::try_from(ml_bytes.len() + classical_sig.len())
            .expect("SSH signature exceeds u32::MAX"),
    );
    w.write_raw(ml_bytes.as_slice());
    w.write_raw(classical_sig);
    Ok(w.into_bytes())
}

/// Derive the raw 1312-byte ML-DSA-44 public key from a 32-byte seed so downstream crates
/// do not need a direct `ml-dsa` dependency.
pub fn mldsa44_public_key_from_seed(seed: &[u8; 32]) -> Vec<u8> {
    let seed = Zeroizing::new(MlDsaSeed::from(*seed));
    MlDsaSk::<MlDsa44>::from_seed(&seed)
        .verifying_key()
        .encode()
        .to_vec()
}

/// Derive the raw 2592-byte ML-DSA-87 public key from a 32-byte seed so downstream crates
/// do not need a direct `ml-dsa` dependency.
pub fn mldsa87_public_key_from_seed(seed: &[u8; 32]) -> Vec<u8> {
    let seed = Zeroizing::new(MlDsaSeed::from(*seed));
    MlDsaSk::<MlDsa87>::from_seed(&seed)
        .verifying_key()
        .encode()
        .to_vec()
}

/// Wrap a 64-byte hardware Ed25519 signature into an OpenSSH `ssh-ed25519` signature blob.
pub fn assemble_ed25519_ssh_signature(raw_sig: &[u8]) -> Result<Vec<u8>> {
    if raw_sig.len() != ED25519_SIG_LEN {
        return Err(CryptoError::InvalidSignature(format!(
            "invalid Ed25519 signature length {}, expected {ED25519_SIG_LEN}",
            raw_sig.len()
        )));
    }
    Ok(encode_ssh_signature(ALG_ED25519, raw_sig))
}

/// Combine an ML-DSA-44 seed signature over `M'` with a 64-byte hardware Ed25519 signature over `M'`.
pub fn assemble_mldsa44_ed25519_ssh_signature_from_hw_ed25519(
    mldsa44_seed: &[u8; 32],
    message: &[u8],
    ed25519_raw_sig_over_mp: &[u8],
) -> Result<Vec<u8>> {
    if ed25519_raw_sig_over_mp.len() != ED25519_SIG_LEN {
        return Err(CryptoError::InvalidSignature(format!(
            "invalid hardware Ed25519 signature length {}, expected {ED25519_SIG_LEN}",
            ed25519_raw_sig_over_mp.len()
        )));
    }
    let mp = composite_message_representative(LABEL_MLDSA44_ED25519, b"", message)?;
    sign_mldsa_composite::<MlDsa44>(
        ALG_MLDSA44_ED25519,
        LABEL_MLDSA44_ED25519,
        mldsa44_seed,
        &mp,
        ed25519_raw_sig_over_mp,
    )
}

fn p384_der_to_ssh_rs(der_sig: &[u8]) -> Result<Vec<u8>> {
    let sig = P384Sig::from_der(der_sig)
        .map_err(|e| CryptoError::InvalidSignature(format!("invalid P-384 DER signature: {e}")))?;
    let raw = sig.to_bytes();
    Ok(encode_ssh_ecdsa_rs(&raw[..48], &raw[48..]))
}

/// Convert a hardware ASN.1 DER ECDSA P-384 signature into an OpenSSH `ecdsa-sha2-nistp384` signature blob.
pub fn assemble_ecdsa_p384_ssh_signature_from_der(der_sig: &[u8]) -> Result<Vec<u8>> {
    Ok(encode_ssh_signature(
        ALG_ECDSA_P384,
        &p384_der_to_ssh_rs(der_sig)?,
    ))
}

/// Map `SSH_AGENTC_SIGN_REQUEST` flags to the required RSA SHA-2 signature algorithm,
/// rejecting legacy SHA-1 (`0`), dual-set flags, and unknown flag bits.
pub fn rsa_signature_algorithm_for_flags(flags: u32) -> Result<&'static str> {
    match flags {
        SSH_AGENT_RSA_SHA2_512 => Ok(ALG_RSA_SHA2_512),
        SSH_AGENT_RSA_SHA2_256 => Ok(ALG_RSA_SHA2_256),
        0 => Err(CryptoError::UnsupportedAlgorithm(
            "legacy SHA-1 ssh-rsa signatures are disabled; client must request rsa-sha2-256 or rsa-sha2-512".into(),
        )),
        _ => Err(CryptoError::InvalidSignature(format!(
            "invalid or ambiguous RSA agent sign flags: 0x{flags:x}"
        ))),
    }
}

/// Wrap raw RSASSA-PKCS1-v1_5 signature bytes into an OpenSSH `rsa-sha2-512` or `rsa-sha2-256`
/// signature blob according to `SSH_AGENTC_SIGN_REQUEST` flags.
pub fn assemble_rsa_ssh_signature(flags: u32, raw_sig: &[u8]) -> Result<Vec<u8>> {
    let sig_alg = rsa_signature_algorithm_for_flags(flags)?;
    if raw_sig.is_empty() {
        return Err(CryptoError::InvalidSignature("empty RSA signature".into()));
    }
    Ok(encode_ssh_signature(sig_alg, raw_sig))
}

/// Combine an ML-DSA-87 seed signature over `M'` with a hardware ASN.1 DER ECDSA P-384 signature over `M'`.
pub fn assemble_mldsa87_p384_ssh_signature_from_der(
    mldsa87_seed: &[u8; 32],
    message: &[u8],
    p384_der_sig_over_mp: &[u8],
) -> Result<Vec<u8>> {
    let mp = composite_message_representative(LABEL_MLDSA87_P384, b"", message)?;
    let ssh_rs = p384_der_to_ssh_rs(p384_der_sig_over_mp)?;
    sign_mldsa_composite::<MlDsa87>(
        ALG_MLDSA87_P384,
        LABEL_MLDSA87_P384,
        mldsa87_seed,
        &mp,
        &ssh_rs,
    )
}

fn random_valid_p384_scalar() -> Result<Zeroizing<[u8; 48]>> {
    // Rejection sample until non-zero and < P-384 curve order.
    for _ in 0..64 {
        let bytes = Zeroizing::new(random_bytes::<48>()?);
        if p384_signing_key(&bytes).is_ok() {
            return Ok(bytes);
        }
    }
    Err(CryptoError::Rng)
}
