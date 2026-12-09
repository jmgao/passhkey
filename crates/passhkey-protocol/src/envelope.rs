//! Outer framing for pairing completion and operational TLS.
//! Route hints are untrusted until checked against the authenticated channel.
use crate::codec::{LeReader, LeWriter};
use crate::types::PROTOCOL_VERSION;
use crate::{ProtocolError, Result};
use sha2::{Digest, Sha512};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EnvelopeKind {
    Operational = 1,
    PairComplete = 2,
}

/// Reveals no logical request ID, request expiry, or reply public keys.
/// `HELLO` flights carry a Unix timestamp for freshness and distinguish hybrid
/// key-import channels from standard operational channels; `DATA` flights do not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeHeader {
    pub version: u16,
    pub kind: EnvelopeKind,
    /// Untrusted pairing hint for requests or one-shot reply address.
    pub route_handle: [u8; 16],
    /// TLS channel routing or invitation ID.
    pub encapsulation: Vec<u8>,
}

impl EnvelopeHeader {
    pub fn is(&self, kind: EnvelopeKind) -> bool {
        self.version == PROTOCOL_VERSION && self.kind == kind
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = LeWriter::with_capacity(32 + self.encapsulation.len());
        w.write_u16(self.version);
        w.write_u8(self.kind as u8);
        w.write_fixed(&self.route_handle);
        w.write_bytes(&self.encapsulation);
        w.into_bytes()
    }

    pub fn from_reader(r: &mut LeReader<'_>) -> Result<Self> {
        let version = r.read_u16()?;
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::Envelope(format!(
                "unsupported protocol version {version}"
            )));
        }
        let kind = match r.read_u8()? {
            1 => EnvelopeKind::Operational,
            2 => EnvelopeKind::PairComplete,
            _ => return Err(ProtocolError::Envelope("unknown envelope kind".into())),
        };
        let route_handle = r.read_fixed()?;
        let encapsulation = r.read_bytes()?.to_vec();
        Ok(Self {
            version,
            kind,
            route_handle,
            encapsulation,
        })
    }
}

/// Opaque QR completion or TLS packet transmitted over BLE GATT or the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasshkeyEnvelope {
    pub header: EnvelopeHeader,
    pub ciphertext: Vec<u8>,
}

impl PasshkeyEnvelope {
    pub fn to_bytes(&self) -> Vec<u8> {
        let header_bytes = self.header.to_bytes();
        let mut w = LeWriter::with_capacity(header_bytes.len() + self.ciphertext.len() + 8);
        w.write_bytes(&header_bytes);
        w.write_bytes(&self.ciphertext);
        w.into_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = LeReader::new(bytes);
        let mut hr = LeReader::new(r.read_bytes()?);
        let header = EnvelopeHeader::from_reader(&mut hr)?;
        hr.ensure_eof()?;
        let ciphertext = r.read_bytes()?.to_vec();
        r.ensure_eof()?;
        Ok(Self { header, ciphertext })
    }

    /// Header and ciphertext commitment for authenticated replies and receipts.
    pub fn digest_sha512(&self) -> [u8; 64] {
        let header_bytes = self.header.to_bytes();
        let mut h = Sha512::new();
        h.update(b"passhkey/1/flight-digest\0");
        h.update(
            u32::try_from(header_bytes.len())
                .expect("envelope header exceeds u32::MAX")
                .to_le_bytes(),
        );
        h.update(&header_bytes);
        h.update(
            u32::try_from(self.ciphertext.len())
                .expect("envelope ciphertext exceeds u32::MAX")
                .to_le_bytes(),
        );
        h.update(&self.ciphertext);
        h.finalize().into()
    }
}
