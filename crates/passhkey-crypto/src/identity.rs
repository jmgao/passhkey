//! Long-term device signing identities (ML-DSA-87 + ECDSA P-384).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keys::{SoftwareKeyPair, SshKeyAlgorithm, SshPublicKey};
use crate::{CryptoError, Result};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DeviceIdentityKeyPair {
    inner: SoftwareKeyPair,
    // Derivation expands the ML-DSA seed and computes a P-384 point. Keep
    // the immutable public blob rather than doing both on every TLS flight.
    public_blob: Vec<u8>,
}

/// Serialized public identity key (`ML-DSA-87 + ECDSA P-384` in canonical SSH blob encoding).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceIdentityPublicKey {
    #[serde(with = "crate::serde_b64")]
    pub bytes: Vec<u8>,
}

impl<'de> Deserialize<'de> for DeviceIdentityPublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            #[serde(with = "crate::serde_b64")]
            bytes: Vec<u8>,
        }
        let raw = Raw::deserialize(deserializer)?;
        Self::from_bytes(raw.bytes).map_err(serde::de::Error::custom)
    }
}

impl DeviceIdentityKeyPair {
    pub fn generate() -> Result<Self> {
        Self::from_inner(SoftwareKeyPair::generate(SshKeyAlgorithm::MlDsa87P384)?)
    }

    fn from_inner(inner: SoftwareKeyPair) -> Result<Self> {
        let public_blob = inner.public_key()?.to_ssh_blob();
        Ok(Self { inner, public_blob })
    }

    pub fn from_seeds(mldsa87_seed: [u8; 32], p384_scalar_be: [u8; 48]) -> Result<Self> {
        // Validates the P-384 scalar eagerly via public key derivation.
        Self::from_inner(SoftwareKeyPair::MlDsa87P384 {
            mldsa87_seed,
            p384_scalar_be,
        })
    }

    pub fn to_seeds(&self) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 48]>) {
        match &self.inner {
            SoftwareKeyPair::MlDsa87P384 {
                mldsa87_seed,
                p384_scalar_be,
            } => (
                Zeroizing::new(*mldsa87_seed),
                Zeroizing::new(*p384_scalar_be),
            ),
            _ => unreachable!("DeviceIdentityKeyPair always uses MlDsa87P384"),
        }
    }

    pub fn public_key(&self) -> Result<DeviceIdentityPublicKey> {
        Ok(DeviceIdentityPublicKey {
            bytes: self.public_blob.clone(),
        })
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.inner.sign_ssh(message)
    }
}

impl DeviceIdentityPublicKey {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        let pk = SshPublicKey::from_ssh_blob(&bytes)?;
        if !matches!(pk, SshPublicKey::MlDsa87P384 { .. }) {
            return Err(CryptoError::InvalidKey(
                "device identity key must be ML-DSA-87 + P-384".into(),
            ));
        }
        Ok(Self { bytes })
    }

    /// SHA-256 commitment used in compact pairing QR codes (`pkh`).
    pub fn sha256_hash(&self) -> [u8; 32] {
        Sha256::digest(&self.bytes).into()
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let pk = SshPublicKey::from_ssh_blob(&self.bytes)?;
        if !matches!(pk, SshPublicKey::MlDsa87P384 { .. }) {
            return Err(CryptoError::InvalidKey(
                "device identity key must be ML-DSA-87 + P-384".into(),
            ));
        }
        pk.verify_ssh_signature(message, signature)
    }
}
