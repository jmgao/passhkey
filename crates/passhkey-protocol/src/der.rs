//! Minimal strict ASN.1 DER TLV reader/writer shared by `key_import` and `https`.
//! Rejects indefinite lengths, non-minimal long-form lengths, and truncated values.

use anyhow::{Result, bail, ensure};

/// One parsed DER TLV element with a single-byte tag.
pub(crate) struct Tlv<'a> {
    pub tag: u8,
    /// Full encoded TLV including tag and length octets.
    pub raw: &'a [u8],
    /// Value octets only.
    pub value: &'a [u8],
}

/// Read one canonical DER TLV with a single-byte tag (tag number < 31) from `*input`,
/// advancing `*input` past it.
pub(crate) fn read_tlv<'a>(input: &mut &'a [u8]) -> Result<Tlv<'a>> {
    let start = *input;
    let (&tag, rest) = start
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("unexpected end of DER input"))?;
    ensure!(tag & 0x1f != 0x1f, "unexpected high-tag-number DER tag");
    let (&first, mut rest) = rest
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("truncated DER length"))?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        ensure!(count > 0, "indefinite DER length is not allowed");
        ensure!(count <= std::mem::size_of::<usize>(), "DER length overflow");
        let (len_bytes, after) = rest
            .split_at_checked(count)
            .ok_or_else(|| anyhow::anyhow!("truncated DER long-form length"))?;
        ensure!(len_bytes[0] != 0, "non-canonical DER length leading zero");
        let mut n = 0usize;
        for &b in len_bytes {
            n = (n << 8) | usize::from(b);
        }
        ensure!(n >= 0x80, "non-canonical DER long-form length");
        rest = after;
        n
    };
    let (value, tail) = rest
        .split_at_checked(len)
        .ok_or_else(|| anyhow::anyhow!("truncated DER value"))?;
    let consumed = start.len() - tail.len();
    *input = tail;
    Ok(Tlv {
        tag,
        raw: &start[..consumed],
        value,
    })
}

pub(crate) fn expect_tlv<'a>(input: &mut &'a [u8], expected_tag: u8) -> Result<Tlv<'a>> {
    let tlv = read_tlv(input)?;
    if tlv.tag != expected_tag {
        bail!(
            "unexpected DER tag 0x{:02x}, expected 0x{expected_tag:02x}",
            tlv.tag
        );
    }
    Ok(tlv)
}

#[cfg(feature = "https")]
pub(crate) fn is_canonical_non_negative_int(value: &[u8]) -> bool {
    match value {
        [] => false,
        [b, ..] if b & 0x80 != 0 => false,
        [0x00, second, ..] if second & 0x80 == 0 => false,
        _ => true,
    }
}

pub(crate) fn push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let be = len.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap();
    let bytes = &be[first..];
    out.push(0x80 | bytes.len() as u8);
    out.extend_from_slice(bytes);
}

pub(crate) fn encode_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + value.len());
    out.push(tag);
    push_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

pub(crate) fn encode_u64(value: u64) -> Vec<u8> {
    if value == 0 {
        return vec![0x02, 0x01, 0x00];
    }
    let be = value.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap();
    let bytes = &be[first..];
    let pad = usize::from(bytes[0] & 0x80 != 0);
    let mut out = Vec::with_capacity(2 + pad + bytes.len());
    out.push(0x02);
    out.push((pad + bytes.len()) as u8);
    if pad == 1 {
        out.push(0x00);
    }
    out.extend_from_slice(bytes);
    out
}

/// Encode an EXPLICIT context-specific constructed tag (`[tag] EXPLICIT value`).
pub(crate) fn push_context_explicit(out: &mut Vec<u8>, tag: u64, value: &[u8]) {
    if tag < 31 {
        out.push(0xa0 | tag as u8);
    } else {
        out.push(0xbf);
        let mut buf = [0u8; 10];
        let mut n = tag;
        let mut i = buf.len();
        loop {
            i -= 1;
            buf[i] = (n & 0x7f) as u8;
            if i + 1 < buf.len() {
                buf[i] |= 0x80;
            }
            n >>= 7;
            if n == 0 {
                break;
            }
        }
        out.extend_from_slice(&buf[i..]);
    }
    push_len(out, value.len());
    out.extend_from_slice(value);
}
