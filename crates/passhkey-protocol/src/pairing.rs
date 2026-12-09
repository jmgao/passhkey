//! QR-pinned TLS 1.3 pairing. The desktop signs the hybrid ClientHello; the
//! phone signs its reply bound to the TLS exporter. Neither signature nor
//! possession of the one-time invitation alone authorizes a persistent pairing.
use base64::{Engine, engine::general_purpose::STANDARD};
use passhkey_crypto::identity::DeviceIdentityPublicKey;
use passhkey_crypto::serde_b64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::codec::{LeReader, LeWriter};
use crate::request_state::MAX_CLOCK_SKEW_SECS;
use crate::types::{PROTOCOL_VERSION, PublicKeySummary};
use crate::wake::Credentials;
use crate::{ProtocolError, Result};
mod exchange;
mod qr;
pub use exchange::{
    DesktopPairAccepted, DesktopPairing, PhonePairAccepted, PhonePairing,
    pairing_attestation_challenge,
};
pub use qr::{PAIRING_QR_PREFIX, PairingQrUri, RelayOffer};

/// The only long-lived TLS credential. Serialize only inside protected state,
/// never in a pairing message, public metadata, a status response or a log.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PairingPsk([u8; 48]);

impl PairingPsk {
    pub fn from_bytes(bytes: [u8; 48]) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8; 48] {
        &self.0
    }
}
impl std::fmt::Debug for PairingPsk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairingPsk(REDACTED)")
    }
}
impl Serialize for PairingPsk {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}
impl<'de> Deserialize<'de> for PairingPsk {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Bytes;
        impl<'de> serde::de::Visitor<'de> for Bytes {
            type Value = PairingPsk;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("48-byte pairing secret")
            }
            fn visit_bytes<E: serde::de::Error>(
                self,
                v: &[u8],
            ) -> std::result::Result<Self::Value, E> {
                Ok(PairingPsk(
                    v.try_into()
                        .map_err(|_| E::invalid_length(v.len(), &self))?,
                ))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut key = PairingPsk([0; 48]);
                for (i, b) in key.0.iter_mut().enumerate() {
                    *b = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &self))?;
                }
                if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::invalid_length(49, &self));
                }
                Ok(key)
            }
        }
        d.deserialize_bytes(Bytes)
    }
}

pub const MAX_PAIRING_TTL_SECS: u64 = 300;
pub const MAX_PAIRING_FUTURE_EXPIRES_SECS: u64 = MAX_PAIRING_TTL_SECS + MAX_CLOCK_SKEW_SECS;
pub const MAX_DEVICE_NAME_CHARS: usize = 64;
pub const MAX_DEVICE_NAME_BYTES: usize = 256;
pub const MAX_ATTESTATION_CHAIN_CERTS: usize = 10;
pub const MAX_ATTESTATION_CERT_B64_BYTES: usize = 8 * 1024;
/// Keeps `PhonePairAckPayload` (with identity key, wake grant, inline keys, and
/// signature) under `channel::MAX_BODY` (48 KiB) and `MAX_BLE_MESSAGE_SIZE`.
pub const MAX_ATTESTATION_CHAIN_TOTAL_BYTES: usize = 20 * 1024;

/// Leave room for identity keys, attestation chain, wake grant, signature and TLS.
const MAX_INLINE_KEYS: usize = 10 * 1024;

/// Format the first 128 bits (16 bytes) of a SHA-256 device identity digest as
/// grouped uppercase hex (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`).
pub fn format_identity_fingerprint(sha256_hash: &[u8; 32]) -> String {
    let hex = hex::encode_upper(&sha256_hash[..16]);
    (0..8)
        .map(|i| &hex[i * 4..i * 4 + 4])
        .collect::<Vec<_>>()
        .join("-")
}

/// 128-bit grouped uppercase hex verification fingerprint for a device identity key.
pub fn identity_fingerprint(pk: &DeviceIdentityPublicKey) -> String {
    format_identity_fingerprint(&pk.sha256_hash())
}

pub(crate) fn check_pairing_expiry(expires_at: u64, now: u64) -> Result<()> {
    if now >= expires_at {
        return Err(ProtocolError::Pairing("pairing invitation expired".into()));
    }
    if expires_at > now.saturating_add(MAX_PAIRING_FUTURE_EXPIRES_SECS) {
        return Err(ProtocolError::Pairing(
            "pairing invitation expiry exceeds maximum lifetime".into(),
        ));
    }
    Ok(())
}

pub(crate) fn check_device_name(name: &str, field: &str) -> Result<()> {
    if name.len() > MAX_DEVICE_NAME_BYTES || name.chars().count() > MAX_DEVICE_NAME_CHARS {
        return Err(ProtocolError::Pairing(format!(
            "{field} exceeds maximum length ({MAX_DEVICE_NAME_CHARS} chars / {MAX_DEVICE_NAME_BYTES} bytes)"
        )));
    }
    Ok(())
}

/// Validate count, byte bounds, and standard base64 encoding of a leaf-first
/// Android Keystore attestation certificate chain.
pub fn validate_attestation_chain(chain: &[String]) -> Result<()> {
    if chain.len() > MAX_ATTESTATION_CHAIN_CERTS {
        return Err(ProtocolError::Pairing(
            "attestation chain exceeds maximum certificate count".into(),
        ));
    }
    let mut total = 0usize;
    for cert in chain {
        if cert.is_empty() || cert.len() > MAX_ATTESTATION_CERT_B64_BYTES {
            return Err(ProtocolError::Pairing(
                "invalid attestation certificate length".into(),
            ));
        }
        total = total.saturating_add(cert.len());
        if total > MAX_ATTESTATION_CHAIN_TOTAL_BYTES {
            return Err(ProtocolError::Pairing(
                "attestation chain exceeds maximum size".into(),
            ));
        }
        let der = STANDARD
            .decode(cert.as_bytes())
            .map_err(|_| ProtocolError::Pairing("invalid base64 in attestation chain".into()))?;
        if der.is_empty() {
            return Err(ProtocolError::Pairing(
                "empty attestation certificate".into(),
            ));
        }
    }
    Ok(())
}

/// Signed, public first flight. The QR pins the key and commits to metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPairHello {
    pub version: u16,
    pub channel_id: [u8; 16],
    pub expires_at: u64,
    pub hostname: String,
    pub skip_attestation: bool,
    pub agent_id_pk: DeviceIdentityPublicKey,
    #[serde(with = "serde_b64")]
    pub client_hello: Vec<u8>,
    #[serde(with = "serde_b64")]
    pub signature: Vec<u8>,
}

impl AgentPairHello {
    fn unsigned(&self) -> LeWriter {
        let mut w = LeWriter::new();
        w.write_u16(self.version);
        w.write_fixed(&self.channel_id);
        w.write_u64(self.expires_at);
        w.write_str(&self.hostname);
        w.write_bool(self.skip_attestation);
        w.write_bytes(&self.agent_id_pk.bytes);
        w.write_bytes(&self.client_hello);
        w
    }

    fn sign_input(&self, qr: &PairingQrUri) -> Result<[u8; 64]> {
        let mut invitation = Sha512::new().chain_update(&*qr.to_compact_bytes()?);
        // Bind the resolved broker even when the QR uses the default shortcut.
        if let Some(invite) = &qr.remote {
            invitation.update(invite.broker);
            invitation.update(&invite.target.key);
        }
        Ok(Sha512::new()
            .chain_update(b"passhkey/1/agent-hello\0")
            .chain_update(invitation.finalize())
            .chain_update(self.unsigned().as_slice())
            .finalize()
            .into())
    }

    pub fn verify_against_qr(&self, qr: &PairingQrUri, now: u64) -> Result<()> {
        qr.check_expiry(now)?;
        check_device_name(&self.hostname, "hostname")?;
        if self.version != PROTOCOL_VERSION
            || qr.version != self.version
            || self.channel_id != qr.channel_id
            || self.expires_at != qr.expires_at
            || self.hostname != qr.hostname
            || self.agent_id_pk.sha256_hash() != qr.agent_pk_hash
        {
            return Err(ProtocolError::Pairing(
                "expired invitation or QR pin mismatch".into(),
            ));
        }
        DeviceIdentityPublicKey::from_bytes(self.agent_id_pk.bytes.clone())?
            .verify(&self.sign_input(qr)?, &self.signature)?;
        Ok(())
    }

    pub fn to_ble_bytes(&self) -> Vec<u8> {
        let mut w = self.unsigned();
        w.write_bytes(&self.signature);
        w.into_bytes()
    }

    pub fn from_ble_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = LeReader::new(bytes);
        let version = r.read_u16()?;
        let channel_id = r.read_fixed()?;
        let expires_at = r.read_u64()?;
        let hostname = r.read_str()?.to_owned();
        check_device_name(&hostname, "hostname")?;
        let skip_attestation = r.read_bool()?;
        let agent_id_pk = DeviceIdentityPublicKey::from_bytes(r.read_bytes()?.to_vec())?;
        let client_hello = r.read_bytes()?.to_vec();
        let signature = r.read_bytes()?.to_vec();
        r.ensure_eof()?;
        Ok(Self {
            version,
            channel_id,
            expires_at,
            hostname,
            skip_attestation,
            agent_id_pk,
            client_hello,
            signature,
        })
    }
}

/// An untrusted routing hint and one complete TLS flight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairFlight {
    pub channel_id: [u8; 16],
    #[serde(with = "serde_b64")]
    pub bytes: Vec<u8>,
}
impl PairFlight {
    pub fn to_ble_bytes(&self) -> Vec<u8> {
        let mut w = LeWriter::new();
        w.write_fixed(&self.channel_id);
        w.write_bytes(&self.bytes);
        w.into_bytes()
    }
    pub fn from_ble_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        let mut r = LeReader::new(bytes);
        let channel_id = r.read_fixed()?;
        let bytes = r.read_bytes()?.to_vec();
        r.ensure_eof()?;
        anyhow::ensure!(
            (1..=60 * 1024).contains(&bytes.len()),
            "invalid pairing flight length"
        );
        Ok(Self { channel_id, bytes })
    }
}

/// Authenticated phone identity, optional attestation chain, wake grant, and initial key snapshot.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhonePairAckPayload {
    pub phone_id_pk: DeviceIdentityPublicKey,
    pub phone_name: String,
    /// Leaf-first standard base64 DER certificates; empty iff `AgentPairHello::skip_attestation`.
    pub attestation_chain: Vec<String>,
    pub wake: Option<Credentials>,
    /// A large initial cache is deferred to paginated KeySync, never partially listed.
    pub key_count: usize,
    pub keys: Vec<PublicKeySummary>,
}

impl Zeroize for PhonePairAckPayload {
    fn zeroize(&mut self) {
        self.phone_id_pk.bytes.zeroize();
        self.phone_name.zeroize();
        for cert in &mut self.attestation_chain {
            cert.zeroize();
        }
        self.attestation_chain.clear();
        self.wake.zeroize();
        self.key_count = 0;
        self.keys.clear();
    }
}

impl std::fmt::Debug for PhonePairAckPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PhonePairAckPayload")
            .field("phone_id_pk", &self.phone_id_pk)
            .field("phone_name", &self.phone_name)
            .field("attestation_chain_len", &self.attestation_chain.len())
            .field("wake", &self.wake)
            .field("key_count", &self.key_count)
            .field("keys_len", &self.keys.len())
            .finish()
    }
}

impl PhonePairAckPayload {
    fn to_binary(&self) -> Result<Vec<u8>> {
        check_device_name(&self.phone_name, "phone name")?;
        validate_attestation_chain(&self.attestation_chain)?;
        let compressed_keys = crate::key_sync::encode(&self.keys)?;

        let mut w =
            LeWriter::with_capacity(self.phone_id_pk.bytes.len() + compressed_keys.len() + 160);
        w.write_bytes(&self.phone_id_pk.bytes);
        w.write_str(&self.phone_name);
        w.write_u32(self.attestation_chain.len() as u32);
        for cert in &self.attestation_chain {
            w.write_str(cert);
        }
        if let Some(wake) = &self.wake {
            w.write_bytes(
                &serde_json::to_vec(wake)
                    .map_err(|e| ProtocolError::Serialization(e.to_string()))?,
            );
        } else {
            w.write_bytes(&[]);
        }
        if compressed_keys.len() > MAX_INLINE_KEYS {
            w.write_bytes(&[]);
            let count = u32::try_from(self.keys.len())
                .map_err(|_| ProtocolError::Pairing("key list count exceeds u32::MAX".into()))?;
            w.write_u32(count);
        } else {
            w.write_bytes(&compressed_keys);
        }
        Ok(w.into_bytes())
    }

    fn from_binary(bytes: &[u8]) -> Result<Self> {
        let mut r = LeReader::new(bytes);
        let phone_id_pk = DeviceIdentityPublicKey::from_bytes(r.read_bytes()?.to_vec())?;
        let phone_name = r.read_str()?.to_owned();
        check_device_name(&phone_name, "phone name")?;
        let chain_len = r.read_u32()? as usize;
        if chain_len > MAX_ATTESTATION_CHAIN_CERTS {
            return Err(ProtocolError::Pairing(
                "attestation chain exceeds maximum certificate count".into(),
            ));
        }
        let mut attestation_chain = Vec::with_capacity(chain_len);
        let mut chain_bytes = 0usize;
        for _ in 0..chain_len {
            let cert = r.read_str()?;
            if cert.is_empty() || cert.len() > MAX_ATTESTATION_CERT_B64_BYTES {
                return Err(ProtocolError::Pairing(
                    "invalid attestation certificate length".into(),
                ));
            }
            chain_bytes = chain_bytes.saturating_add(cert.len());
            if chain_bytes > MAX_ATTESTATION_CHAIN_TOTAL_BYTES {
                return Err(ProtocolError::Pairing(
                    "attestation chain exceeds maximum size".into(),
                ));
            }
            attestation_chain.push(cert.to_owned());
        }
        validate_attestation_chain(&attestation_chain)?;
        let raw = r.read_bytes()?;
        let wake = if raw.is_empty() {
            None
        } else {
            Some(
                serde_json::from_slice(raw)
                    .map_err(|e| ProtocolError::Serialization(e.to_string()))?,
            )
        };
        let compressed_keys = r.read_bytes()?;
        let (keys, key_count) = if compressed_keys.is_empty() {
            (Vec::new(), r.read_u32()? as usize)
        } else {
            let keys = crate::key_sync::decode(compressed_keys)?;
            let count = keys.len();
            (keys, count)
        };
        r.ensure_eof()?;
        Ok(Self {
            phone_id_pk,
            phone_name,
            attestation_chain,
            wake,
            key_count,
            keys,
        })
    }
}
