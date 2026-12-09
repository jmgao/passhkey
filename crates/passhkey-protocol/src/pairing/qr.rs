use super::{
    MAX_DEVICE_NAME_BYTES, check_device_name, check_pairing_expiry, format_identity_fingerprint,
};
use crate::{
    ProtocolError, Result,
    channel::hkdf,
    codec::{LeReader, LeWriter},
    types::PROTOCOL_VERSION,
    wake::{DEFAULT_WAKE_URL, Invite, Target, service_id},
};
use passhkey_crypto::random_bytes;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const PAIRING_QR_PREFIX: &str = "passhkey://pair?";
// QR alphanumeric mode minus space and percent, which require URI escaping.
// Two bytes fit in three digits (43^3 > 65536); a final byte takes two.
const ALPHABET: &[u8; 43] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ$*+-./:";
const MAX_BYTES: usize = 2 + 32 + 32 + 8 + 2 + MAX_DEVICE_NAME_BYTES + 1 + 32 + 32;

fn encode_uri(bytes: &[u8]) -> String {
    let mut uri = String::with_capacity(PAIRING_QR_PREFIX.len() + (bytes.len() * 3).div_ceil(2));
    uri.push_str(PAIRING_QR_PREFIX);
    for chunk in bytes.chunks(2) {
        let mut value = chunk.iter().fold(0usize, |v, &b| v * 256 + b as usize);
        for _ in 0..=chunk.len() {
            uri.push(ALPHABET[value % 43] as char);
            value /= 43;
        }
    }
    uri
}

fn decode_uri(uri: &str) -> Result<Zeroizing<Vec<u8>>> {
    let encoded = uri.trim().strip_prefix(PAIRING_QR_PREFIX).ok_or_else(|| {
        ProtocolError::Pairing(format!("URI must start with {PAIRING_QR_PREFIX}"))
    })?;
    let invalid = || ProtocolError::Pairing("invalid Base43 pairing payload".into());
    if encoded.len() > (MAX_BYTES * 3).div_ceil(2) || encoded.len() % 3 == 1 {
        return Err(invalid());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(encoded.len() * 2 / 3));
    for digits in encoded.as_bytes().chunks(3) {
        let mut value = 0usize;
        for digit in digits.iter().rev() {
            let index = ALPHABET
                .iter()
                .position(|c| c == digit)
                .ok_or_else(invalid)?;
            value = value * 43 + index;
        }
        if digits.len() == 3 {
            bytes.extend_from_slice(&u16::try_from(value).map_err(|_| invalid())?.to_be_bytes());
        } else {
            bytes.push(u8::try_from(value).map_err(|_| invalid())?);
        }
    }
    Ok(bytes)
}

/// The CLI opens the relay room before the signing agent creates the QR.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct RelayOffer {
    pub broker: [u8; 32],
    channel: [u8; 32],
    seed: [u8; 32],
}

impl std::fmt::Debug for RelayOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RelayOffer(REDACTED)")
    }
}

impl RelayOffer {
    pub fn new(broker: [u8; 32], channel: [u8; 32]) -> Result<Self> {
        Ok(Self {
            broker,
            channel,
            seed: random_bytes()?,
        })
    }

    pub(crate) fn target(&self) -> Result<Target> {
        Ok(Target {
            channel: self.channel,
            key: *derive(&self.seed, b"passhkey/1/qr-rendezvous\0")?,
        })
    }
}

fn derive<const N: usize>(seed: &[u8; 32], label: &[u8]) -> Result<Zeroizing<[u8; N]>> {
    hkdf(seed, &[label])
        .map_err(|e| ProtocolError::Pairing(format!("QR key derivation failed: {e}")))
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PairingQrUri {
    pub version: u16,
    pub channel_id: [u8; 16],
    pub agent_pk_hash: [u8; 32],
    /// Input to the pairing TLS PSK KDF, never used as a PSK directly.
    pub seed: [u8; 32],
    pub expires_at: u64,
    pub hostname: String,
    pub remote: Option<Invite>,
}

impl std::fmt::Debug for PairingQrUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairingQrUri(REDACTED)")
    }
}

impl PairingQrUri {
    pub fn new(
        agent_pk_hash: [u8; 32],
        expires_at: u64,
        hostname: String,
        remote: Option<RelayOffer>,
    ) -> Result<Self> {
        let seed = match &remote {
            Some(offer) => offer.seed,
            None => random_bytes()?,
        };
        Self::assemble(agent_pk_hash, seed, expires_at, hostname, remote)
    }

    fn assemble(
        agent_pk_hash: [u8; 32],
        seed: [u8; 32],
        expires_at: u64,
        hostname: String,
        remote: Option<RelayOffer>,
    ) -> Result<Self> {
        check_device_name(&hostname, "hostname")?;
        let remote = match remote {
            Some(offer) => Some(Invite {
                broker: offer.broker,
                target: offer.target()?,
            }),
            None => None,
        };
        Ok(Self {
            version: PROTOCOL_VERSION,
            channel_id: *derive(&seed, b"passhkey/1/qr-channel\0")?,
            agent_pk_hash,
            seed,
            expires_at,
            hostname,
            remote,
        })
    }

    pub fn check_expiry(&self, now: u64) -> Result<()> {
        check_pairing_expiry(self.expires_at, now)
    }

    pub fn short_fingerprint(&self) -> String {
        format_identity_fingerprint(&self.agent_pk_hash)
    }

    pub fn to_uri(&self) -> Result<String> {
        Ok(encode_uri(&self.to_compact_bytes()?))
    }

    pub(super) fn to_compact_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        check_device_name(&self.hostname, "hostname")?;
        let mut w = LeWriter::with_capacity(MAX_BYTES);
        w.write_u16(self.version);
        w.write_fixed(&self.agent_pk_hash);
        w.write_fixed(&self.seed);
        w.write_u64(self.expires_at);
        w.write_u16(self.hostname.len() as u16);
        w.write_raw(self.hostname.as_bytes());
        match &self.remote {
            None => w.write_u8(0),
            Some(invite) => {
                if invite.broker == service_id(DEFAULT_WAKE_URL) {
                    w.write_u8(1);
                } else {
                    w.write_u8(2);
                    w.write_fixed(&invite.broker);
                }
                w.write_fixed(&invite.target.channel);
            }
        }
        Ok(Zeroizing::new(w.into_bytes()))
    }

    pub fn from_uri(uri: &str) -> Result<Self> {
        let bytes = decode_uri(uri)?;
        let mut r = LeReader::new(&bytes);
        let version = r.read_u16()?;
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::Pairing(format!(
                "unsupported pairing QR version {version}"
            )));
        }
        let agent_pk_hash = r.read_fixed()?;
        let seed = r.read_fixed()?;
        let expires_at = r.read_u64()?;
        let hostname_len = r.read_u16()? as usize;
        let hostname = std::str::from_utf8(r.read_raw(hostname_len)?)
            .map_err(|_| ProtocolError::Pairing("invalid UTF-8 string in pairing QR".into()))?
            .to_owned();
        let broker = match r.read_u8()? {
            0 => None,
            1 => Some(service_id(DEFAULT_WAKE_URL)),
            2 => {
                let broker = r.read_fixed()?;
                if broker == service_id(DEFAULT_WAKE_URL) {
                    return Err(ProtocolError::Pairing("noncanonical default broker".into()));
                }
                Some(broker)
            }
            _ => return Err(ProtocolError::Pairing("invalid transport flag".into())),
        };
        let remote = match broker {
            Some(broker) => Some(RelayOffer {
                broker,
                channel: r.read_fixed()?,
                seed,
            }),
            None => None,
        };
        r.ensure_eof()?;
        Self::assemble(agent_pk_hash, seed, expires_at, hostname, remote)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base43_has_one_encoding_per_byte_string() {
        let bytes = [0, 0, 1, 2, 255, 255, 255];
        let uri = encode_uri(&bytes);
        assert_eq!(uri, "passhkey://pair?0000603JZ.5");
        assert_eq!(decode_uri(&uri).unwrap().as_slice(), bytes);
        for bad in ["0", "0000", "::", ":::", "%20", "A B", "ab", "🦀0"] {
            assert!(decode_uri(&format!("{PAIRING_QR_PREFIX}{bad}")).is_err());
        }
        assert!(decode_uri(&encode_uri(&[0; MAX_BYTES + 1])).is_err());
    }

    #[test]
    fn seed_derivations_and_canonical_relay_encoding() -> Result<()> {
        let offer = RelayOffer {
            broker: service_id(DEFAULT_WAKE_URL),
            channel: [5; 32],
            seed: std::array::from_fn(|i| i as u8),
        };
        let qr = PairingQrUri::new([2; 32], 1_800_000_300, "atlas".into(), Some(offer))?;
        assert_eq!(
            hex::encode(qr.channel_id),
            "a26e0ed9855837d203f8097c8eb291bc"
        );
        let target = &qr.remote.as_ref().unwrap().target;
        assert_eq!(
            hex::encode(target.key),
            "26de20818cdd6c89095f3b12a79ec9a7fac181da013ae9ae18824e746f998a46"
        );
        let raw = qr.to_compact_bytes()?;
        let flag = raw.len() - 33;
        assert_eq!(raw[flag], 1);
        assert_eq!(&raw[flag + 1..], target.channel);
        let mut malformed = raw.to_vec();
        malformed[flag] = 2;
        malformed.splice(flag + 1..flag + 1, service_id(DEFAULT_WAKE_URL));
        assert!(PairingQrUri::from_uri(&encode_uri(&malformed)).is_err());
        for invalid in [0, 2, 3] {
            let mut malformed = raw.to_vec();
            malformed[flag] = invalid;
            assert!(PairingQrUri::from_uri(&encode_uri(&malformed)).is_err());
        }
        assert!(PairingQrUri::from_uri(&encode_uri(&raw[..raw.len() - 1])).is_err());
        Ok(())
    }

    #[test]
    fn largest_invitation_fits_the_decoder_bound() -> Result<()> {
        let offer = RelayOffer::new([1; 32], [2; 32])?;
        let qr = PairingQrUri::new([3; 32], 1_800_000_300, "🦀".repeat(64), Some(offer))?;
        assert_eq!(qr.to_compact_bytes()?.len(), MAX_BYTES);
        assert_eq!(PairingQrUri::from_uri(&qr.to_uri()?)?, qr);
        Ok(())
    }
}
