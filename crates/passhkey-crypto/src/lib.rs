//! Core cryptographic primitives for Passhkey.

#[cfg(all(feature = "aead", not(target_family = "wasm")))]
pub mod aead;
pub mod identity;
pub mod keys;
pub mod openssh;
pub mod ssh_request;
pub mod ssh_wire;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("SSH wire encoding error: {0}")]
    Wire(String),

    #[error("unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),

    #[error("invalid key material: {0}")]
    InvalidKey(String),

    #[error("invalid signature: {0}")]
    InvalidSignature(String),

    #[error("signature verification failed")]
    VerificationFailed,

    #[error("unrecognized SSH signing payload: {0}")]
    UnrecognizedSignPayload(String),

    #[error("invalid or mismatched session-bind proof: {0}")]
    InvalidSessionBind(String),

    #[error("AES-GCM operation failed")]
    Aead,

    #[error("random number generation failed")]
    Rng,
}

pub type Result<T> = std::result::Result<T, CryptoError>;

pub fn fill_random(dest: &mut [u8]) -> Result<()> {
    getrandom::fill(dest).map_err(|_| CryptoError::Rng)
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    fill_random(&mut buf)?;
    Ok(buf)
}

/// Unpadded URL-safe base64 serde helpers shared across JSON wire and IPC structs.
pub mod serde_b64 {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        bytes: &[u8],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        URL_SAFE_NO_PAD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

/// Escape control and non-ASCII characters and bound length before echoing
/// peer-supplied text in error messages (prevents log/ANSI/BiDi injection and bloat).
pub(crate) fn sanitize_error_str(s: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    let mut truncated = false;
    for ch in s.chars() {
        let mut buf = [0u8; 4];
        let escaped;
        let piece: &str = if (ch.is_ascii_graphic() || ch == ' ') && ch != '\\' {
            ch.encode_utf8(&mut buf)
        } else {
            escaped = ch.escape_default().to_string();
            &escaped
        };
        if out.len() + piece.len() > max_bytes {
            truncated = true;
            break;
        }
        out.push_str(piece);
    }
    if truncated {
        out.push_str("...");
    }
    out
}
