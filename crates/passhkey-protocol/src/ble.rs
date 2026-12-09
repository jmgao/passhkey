//! BLE GATT UUIDs, wire message discriminator, and bounded little-endian chunked framing.

use std::collections::{HashMap, hash_map::Entry};
use std::time::{Duration, Instant};

use crate::codec::{LeReader, LeWriter};
use crate::{ProtocolError, Result};

pub const PASSHKEY_SERVICE_UUID: &str = "70617373-686b-6579-0001-000000000001";
/// Desktop -> Phone write characteristic.
pub const PASSHKEY_REQUEST_CHAR_UUID: &str = "70617373-686b-6579-0001-000000000002";
/// Phone -> Desktop notify/indicate characteristic.
pub const PASSHKEY_RESPONSE_CHAR_UUID: &str = "70617373-686b-6579-0001-000000000003";

/// 1-byte outer wire discriminator prepended to reassembled BLE messages.
/// PairingHello carries the signed TLS ClientHello, PairingContinue the desktop
/// Finished. Replies and other messages use EncryptedBlob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BleWireKind {
    PairingHello = 0x01,
    EncryptedBlob = 0x02,
    PairingContinue = 0x03,
}

impl BleWireKind {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x01 => Ok(Self::PairingHello),
            0x02 => Ok(Self::EncryptedBlob),
            0x03 => Ok(Self::PairingContinue),
            other => Err(ProtocolError::Ble(format!(
                "unknown BLE wire message kind 0x{other:02x}"
            ))),
        }
    }
}

pub fn tag_ble_message(kind: BleWireKind, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(kind as u8);
    out.extend_from_slice(body);
    out
}

pub fn untag_ble_message(raw: &[u8]) -> Result<(BleWireKind, &[u8])> {
    let (&kind, body) = raw
        .split_first()
        .ok_or_else(|| ProtocolError::Ble("empty BLE payload".into()))?;
    Ok((BleWireKind::from_u8(kind)?, body))
}

/// Little-endian BLE chunk header: `[transfer_id: u32][seq: u16][total: u16]` = 8 bytes.
pub const BLE_FRAME_HEADER_LEN: usize = 8;
/// Default safe BLE 5 ATT payload size (247 MTU - 3 ATT header = 244 bytes; min BLE 4.0 is 20 bytes).
pub const DEFAULT_BLE_CHUNK_SIZE: usize = 240;
/// Maximum BLE 5 ATT payload size when a 517-byte ATT MTU is negotiated (517 - 3 = 514, 509 with margin).
pub const MAX_BLE_CHUNK_SIZE: usize = 509;
pub const MAX_BLE_MESSAGE_SIZE: usize = 64 * 1024;
/// Hard cap on chunk count per transfer to prevent pre-auth metadata OOM while
/// still fitting `MAX_BLE_MESSAGE_SIZE` (64 KiB) at ATT MTU 23 (12 B payload/chunk).
pub const MAX_BLE_CHUNKS: u16 = 5500;
pub const MAX_CONCURRENT_TRANSFERS: usize = 8;
pub const BLE_TRANSFER_TTL: Duration = Duration::from_secs(30);

pub fn chunk_message(
    transfer_id: u32,
    payload: &[u8],
    max_frame_size: usize,
) -> Result<Vec<Vec<u8>>> {
    if max_frame_size <= BLE_FRAME_HEADER_LEN {
        return Err(ProtocolError::Ble(format!(
            "max_frame_size ({max_frame_size}) must exceed header length ({BLE_FRAME_HEADER_LEN})"
        )));
    }
    if payload.is_empty() {
        return Err(ProtocolError::Ble("cannot chunk empty payload".into()));
    }
    if payload.len() > MAX_BLE_MESSAGE_SIZE {
        return Err(ProtocolError::Ble(format!(
            "payload size {} exceeds max {}",
            payload.len(),
            MAX_BLE_MESSAGE_SIZE
        )));
    }

    let chunk_cap = max_frame_size - BLE_FRAME_HEADER_LEN;
    let total = payload.len().div_ceil(chunk_cap);
    if total > MAX_BLE_CHUNKS as usize {
        return Err(ProtocolError::Ble(format!(
            "chunk count {total} exceeds max {MAX_BLE_CHUNKS}"
        )));
    }
    let total_u16 = total as u16;

    Ok(payload
        .chunks(chunk_cap)
        .enumerate()
        .map(|(idx, chunk)| {
            let mut w = LeWriter::with_capacity(BLE_FRAME_HEADER_LEN + chunk.len());
            w.write_u32(transfer_id);
            w.write_u16(idx as u16);
            w.write_u16(total_u16);
            w.write_raw(chunk);
            w.into_bytes()
        })
        .collect())
}

#[derive(Debug)]
struct PartialTransfer {
    total: u16,
    created_at: Instant,
    /// Flat payload arena capped at `MAX_BLE_MESSAGE_SIZE`, avoiding one heap
    /// allocation per chunk when a peer sends thousands of tiny frames.
    data: Vec<u8>,
    /// Sparse map (`seq -> (offset, len)`) so advertising `total = MAX_BLE_CHUNKS`
    /// with 1 packet allocates 1 entry instead of `total` slots upfront.
    chunks: HashMap<u16, (u32, u32)>,
}

/// Bounded, time-evicting BLE frame reassembler (resilient to out-of-order and duplicate chunks).
#[derive(Debug, Default)]
pub struct BleReassembler {
    in_flight: HashMap<u32, PartialTransfer>,
}

impl BleReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn evict_stale(&mut self, now: Instant) {
        self.in_flight
            .retain(|_, t| now.saturating_duration_since(t.created_at) <= BLE_TRANSFER_TTL);
    }

    pub fn push_frame(&mut self, frame: &[u8]) -> Result<Option<(u32, Vec<u8>)>> {
        self.push_frame_at(frame, Instant::now())
    }

    pub fn push_frame_at(&mut self, frame: &[u8], now: Instant) -> Result<Option<(u32, Vec<u8>)>> {
        self.evict_stale(now);

        if frame.len() <= BLE_FRAME_HEADER_LEN {
            return Err(ProtocolError::Ble("truncated or empty BLE frame".into()));
        }
        let mut r = LeReader::new(frame);
        let transfer_id = r.read_u32()?;
        let seq = r.read_u16()?;
        let total = r.read_u16()?;
        let chunk_data = &frame[BLE_FRAME_HEADER_LEN..];

        if total == 0 || total > MAX_BLE_CHUNKS || seq >= total {
            return Err(ProtocolError::Ble(format!(
                "invalid BLE frame seq={seq} total={total} (max {MAX_BLE_CHUNKS})"
            )));
        }
        // Every remaining chunk carries at least 1 byte; reject impossible sizes
        // before evicting any in-flight transfer.
        if chunk_data.len().saturating_add(usize::from(total) - 1) > MAX_BLE_MESSAGE_SIZE {
            self.in_flight.remove(&transfer_id);
            return Err(ProtocolError::Ble(
                "BLE reassembly exceeded size limit".into(),
            ));
        }

        if !self.in_flight.contains_key(&transfer_id)
            && self.in_flight.len() >= MAX_CONCURRENT_TRANSFERS
            && let Some(&oldest_id) = self
                .in_flight
                .iter()
                .min_by_key(|(_, t)| t.created_at)
                .map(|(id, _)| id)
        {
            self.in_flight.remove(&oldest_id);
        }

        let entry = self
            .in_flight
            .entry(transfer_id)
            .or_insert_with(|| PartialTransfer {
                total,
                created_at: now,
                data: Vec::new(),
                chunks: HashMap::new(),
            });
        if entry.total != total {
            self.in_flight.remove(&transfer_id);
            return Err(ProtocolError::Ble("conflicting BLE total count".into()));
        }

        let received = entry.chunks.len();
        if let Entry::Vacant(slot) = entry.chunks.entry(seq) {
            let new_total = entry.data.len().saturating_add(chunk_data.len());
            let remaining_min = usize::from(entry.total) - (received + 1);
            if new_total.saturating_add(remaining_min) > MAX_BLE_MESSAGE_SIZE {
                self.in_flight.remove(&transfer_id);
                return Err(ProtocolError::Ble(
                    "BLE reassembly exceeded size limit".into(),
                ));
            }
            let offset = entry.data.len() as u32;
            entry.data.extend_from_slice(chunk_data);
            slot.insert((offset, chunk_data.len() as u32));
        }

        if entry.chunks.len() < usize::from(entry.total) {
            return Ok(None);
        }

        let done = self.in_flight.remove(&transfer_id).unwrap();
        let mut full = Vec::with_capacity(done.data.len());
        for i in 0..done.total {
            let (offset, len) = done.chunks[&i];
            let start = offset as usize;
            full.extend_from_slice(&done.data[start..start + len as usize]);
        }
        Ok(Some((transfer_id, full)))
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    pub fn clear(&mut self) {
        self.in_flight.clear();
    }
}
