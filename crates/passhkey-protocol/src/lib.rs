//! Passhkey wire protocol:
//! - Canonical little-endian binary encoding
//! - TLS 1.3 with a pairing-derived external PSK, P-384 ECDHE and AES-256-GCM
//! - Hybrid TLS pairing with a QR pin and one-time secret
//! - BLE GATT chunked framing & reassembly
//! - Request deduplication & cancellation state machine
//! - Authenticated FCM wake grants and optional WebSocket relay

#[cfg(feature = "bluetooth")]
pub mod ble;
#[cfg(not(target_family = "wasm"))]
pub mod channel;
pub mod codec;
mod counter;
mod der;
#[cfg(not(target_family = "wasm"))]
pub mod envelope;
#[cfg(feature = "https")]
pub mod https;
pub mod key_import;
#[cfg(not(target_family = "wasm"))]
pub mod key_sync;
#[cfg(not(target_family = "wasm"))]
pub mod pairing;
#[cfg(feature = "relay")]
pub mod remote;
pub mod request_state;
pub mod types;
pub mod wake;

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Monotonic + wall-clock timestamp so deadlines advance across OS suspend/Doze
/// (where `Instant` pauses on Linux/Android) without regressing on backward NTP jumps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stamp {
    pub(crate) mono: Instant,
    pub(crate) unix: u64,
}

impl Stamp {
    pub(crate) fn now() -> Self {
        Self {
            mono: Instant::now(),
            unix: unix_now(),
        }
    }

    #[cfg(test)]
    pub(crate) fn at(mono: Instant, unix: u64) -> Self {
        Self { mono, unix }
    }

    pub(crate) fn elapsed_since(self, earlier: Self) -> Duration {
        self.mono
            .saturating_duration_since(earlier.mono)
            .max(Duration::from_secs(self.unix.saturating_sub(earlier.unix)))
    }
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("binary codec error: {0}")]
    Codec(String),

    #[error("crypto error: {0}")]
    Crypto(#[from] passhkey_crypto::CryptoError),

    #[error("pairing error: {0}")]
    Pairing(String),

    #[error("envelope validation failed: {0}")]
    Envelope(String),

    #[error("BLE framing error: {0}")]
    Ble(String),

    #[error("serialization error: {0}")]
    Serialization(String),
}

pub type Result<T> = std::result::Result<T, ProtocolError>;
