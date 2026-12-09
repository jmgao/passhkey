//! RFC 4251 big-endian SSH wire format reader/writer and helpers.
//!
//! Only OpenSSH wire payloads use big-endian encoding; Passhkey's own
//! internal framing and transcripts use little-endian encoding.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use sha2::{Digest, Sha256};

use crate::{CryptoError, Result};

#[derive(Debug, Default, Clone)]
pub struct SshWriter {
    buf: Vec<u8>,
}

impl SshWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        let len = u32::try_from(bytes.len()).expect("SSH byte string exceeds u32::MAX");
        self.write_u32(len);
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    /// Write an unsigned big-endian integer in SSH `mpint` format (RFC 4251 §5).
    pub fn write_mpint_unsigned(&mut self, be_bytes: &[u8]) {
        let trimmed = strip_leading_zeros(be_bytes);
        if trimmed.is_empty() {
            self.write_u32(0);
            return;
        }
        if trimmed[0] & 0x80 != 0 {
            let len = u32::try_from(trimmed.len() + 1).expect("SSH mpint exceeds u32::MAX");
            self.write_u32(len);
            self.buf.push(0x00);
            self.buf.extend_from_slice(trimmed);
        } else {
            self.write_bytes(trimmed);
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

#[derive(Debug, Clone)]
pub struct SshReader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> SshReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    pub fn is_empty(&self) -> bool {
        self.offset >= self.data.len()
    }

    pub fn read_raw(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| CryptoError::Wire("length overflow".into()))?;
        if end > self.data.len() {
            return Err(CryptoError::Wire(format!(
                "unexpected EOF: need {len} bytes, have {}",
                self.remaining()
            )));
        }
        let slice = &self.data[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    pub fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_raw(1)?[0])
    }

    pub fn read_bool(&mut self) -> Result<bool> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(CryptoError::Wire(format!("invalid SSH boolean: {other}"))),
        }
    }

    pub fn read_u32(&mut self) -> Result<u32> {
        let bytes = self.read_raw(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub fn read_bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.read_u32()? as usize;
        self.read_raw(len)
    }

    pub fn read_str(&mut self) -> Result<&'a str> {
        let bytes = self.read_bytes()?;
        std::str::from_utf8(bytes)
            .map_err(|_| CryptoError::Wire("invalid UTF-8 in SSH string".into()))
    }

    /// Read an unsigned SSH `mpint` as fixed-width big-endian bytes of length `N`,
    /// enforcing strict RFC 4251 §5 minimal encoding.
    pub fn read_mpint_fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        let raw = self.read_bytes()?;
        let trimmed = validate_canonical_unsigned_mpint(raw)?;
        if trimmed.len() > N {
            return Err(CryptoError::Wire(format!(
                "mpint too large: {} bytes > {N}",
                trimmed.len()
            )));
        }
        let mut out = [0u8; N];
        out[N - trimmed.len()..].copy_from_slice(trimmed);
        Ok(out)
    }

    pub fn ensure_eof(&self) -> Result<()> {
        if !self.is_empty() {
            return Err(CryptoError::Wire(format!(
                "trailing {} unexpected bytes",
                self.remaining()
            )));
        }
        Ok(())
    }
}

/// Validate RFC 4251 §5 canonical unsigned `mpint` encoding and return its
/// minimal big-endian magnitude bytes (empty slice for zero, no leading `0x00`).
pub fn validate_canonical_unsigned_mpint(raw: &[u8]) -> Result<&[u8]> {
    if raw.is_empty() {
        return Ok(raw);
    }
    if raw[0] & 0x80 != 0 {
        return Err(CryptoError::Wire(
            "negative mpint where unsigned expected".into(),
        ));
    }
    if raw[0] == 0x00 {
        if raw.len() == 1 || (raw[1] & 0x80 == 0) {
            return Err(CryptoError::Wire(
                "non-canonical mpint with unnecessary leading zero byte".into(),
            ));
        }
        return Ok(&raw[1..]);
    }
    Ok(raw)
}

pub fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_non_zero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_non_zero..]
}

pub fn ssh_fingerprint_sha256(key_blob: &[u8]) -> String {
    format!(
        "SHA256:{}",
        STANDARD_NO_PAD.encode(Sha256::digest(key_blob))
    )
}

/// Rejects comments with control characters to prevent `authorized_keys` injection.
pub fn format_authorized_key(
    algorithm: &str,
    key_blob: &[u8],
    comment: Option<&str>,
) -> Result<String> {
    let b64 = STANDARD.encode(key_blob);
    let Some(c) = comment.filter(|c| !c.is_empty()) else {
        return Ok(format!("{algorithm} {b64}"));
    };
    if c.chars().any(char::is_control) {
        return Err(CryptoError::Wire(
            "authorized_keys comment must not contain newlines or control characters".into(),
        ));
    }
    Ok(format!("{algorithm} {b64} {c}"))
}

/// Encode fixed-width `(r, s)` ECDSA signature components into SSH `mpint r || mpint s`.
pub fn encode_ssh_ecdsa_rs(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut w = SshWriter::with_capacity(r.len() + s.len() + 10);
    w.write_mpint_unsigned(r);
    w.write_mpint_unsigned(s);
    w.into_bytes()
}
