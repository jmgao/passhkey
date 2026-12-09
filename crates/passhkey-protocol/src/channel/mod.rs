//! Paired virtual TLS 1.3 channels. The transport moves opaque, complete flights.
//! A channel is checked out exclusively for one request; concurrent operations
//! use different streams. Retry a flight by retransmitting the exact bytes.
mod client;
mod psk;
pub(crate) use psk::hkdf;
mod server;
pub(crate) mod tls;

pub use client::{Client, ClientPool, ResponseError};
pub use server::{
    Arrival, ChannelTransport, MAX_LIVE, MAX_LIVE_PER_PAIRING, MAX_PENDING,
    MAX_PENDING_PER_PAIRING_TRANSPORT, MAX_PENDING_PER_TRANSPORT, Server,
};

use crate::{
    Stamp,
    envelope::{EnvelopeHeader, EnvelopeKind, PasshkeyEnvelope},
    pairing::PairingPsk,
    request_state::MAX_CLOCK_SKEW_SECS,
    types::{CancelRequestPayload, InnerEnvelope, InnerPayload, MsgType},
    unix_now,
};
use anyhow::{Context, Result, bail, ensure};
use passhkey_crypto::random_bytes;
use sha2::{Digest, Sha256};
use std::{io, time::Duration};
use tls::Tls;
use zeroize::Zeroizing;

type Id = [u8; 16];
pub const MAX_BODY: usize = 48 * 1024;
const MAX_FLIGHT: usize = 60 * 1024;
const FLIGHT_MAC_LEN: usize = 32;
const DIR_CLIENT: u8 = 0;
const DIR_SERVER: u8 = 1;
const MAX_AUTH_AGE: Duration = Duration::from_secs(24 * 3600);
const IDLE: Duration = Duration::from_secs(900);
const HELLO: u8 = 1;
const HELLO_IMPORT: u8 = 2;
const DATA: u8 = 3;

/// Returned when an incoming flight fails routing-header or outer-HMAC checks
/// before touching TLS state. The underlying session remains intact so callers
/// may invalidate only the offending transport and keep waiting on other paths.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct RejectedFlight(pub(crate) String);

/// Returns `true` if `err` (or any error in its `source` chain) is a pre-TLS
/// [`RejectedFlight`] that left the underlying TLS session intact.
pub fn is_rejected_flight(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        e.is::<RejectedFlight>()
            || e.downcast_ref::<ResponseError>()
                .is_some_and(ResponseError::is_rejected_flight)
    })
}

/// Verify that `payload` fits inside [`MAX_BODY`] once wrapped in a worst-case
/// serialized [`InnerEnvelope`], without allocating or incrementing counters.
pub fn check_payload_size(payload: &InnerPayload) -> Result<()> {
    #[derive(serde::Serialize)]
    struct WorstCaseEnvelope<'a> {
        msg_type: MsgType,
        pairing_id: Id,
        msg_id: Id,
        request_id: Id,
        created_at: u64,
        expires_at: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        reply_handle: Option<Id>,
        #[serde(skip_serializing_if = "Option::is_none")]
        req_digest: Option<&'a str>,
        payload: &'a InnerPayload,
    }
    struct CountingWriter(usize);
    impl io::Write for CountingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 = self.0.saturating_add(buf.len());
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    // 64 bytes in unpadded base64url is always 86 ASCII characters.
    const MAX_DIGEST_B64: &str =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let is_request = matches!(
        payload,
        InnerPayload::SignRequest(_)
            | InnerPayload::KeySyncRequest { .. }
            | InnerPayload::KeyImportRequest(_)
    );
    let env = WorstCaseEnvelope {
        msg_type: message_type(payload),
        pairing_id: [0xff; 16],
        msg_id: [0xff; 16],
        request_id: [0xff; 16],
        created_at: u64::MAX,
        expires_at: u64::MAX,
        reply_handle: is_request.then_some([0xff; 16]),
        req_digest: (!is_request).then_some(MAX_DIGEST_B64),
        payload,
    };
    let mut counter = CountingWriter(0);
    serde_json::to_writer(&mut counter, &env)?;
    ensure!(counter.0 <= MAX_BODY, "application message too large");
    Ok(())
}

fn mode_byte(hybrid: bool) -> u8 {
    if hybrid { HELLO_IMPORT } else { HELLO }
}

pub(crate) fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; FLIGHT_MAC_LEN] {
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad.as_slice());
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad.as_slice());
    outer.update(inner_hash);
    outer.finalize().into()
}

fn export_flight_mac_key(tls: &Tls, binding: &Binding) -> Result<Zeroizing<[u8; 32]>> {
    let mut context = [0u8; 33];
    context[..16].copy_from_slice(&binding.pairing);
    context[16..32].copy_from_slice(&binding.id);
    context[32] = mode_byte(binding.hybrid);
    tls.export("EXPORTER-passhkey-1-flight-mac", &context)
}

fn flight_mac(
    key: &[u8; 32],
    dir: u8,
    hybrid: bool,
    header: &EnvelopeHeader,
    tls_bytes: &[u8],
) -> [u8; FLIGHT_MAC_LEN] {
    let header_bytes = header.to_bytes();
    let header_len = u32::try_from(header_bytes.len())
        .expect("envelope header exceeds u32::MAX")
        .to_le_bytes();
    let body_len = u32::try_from(tls_bytes.len())
        .expect("TLS flight exceeds u32::MAX")
        .to_le_bytes();
    hmac_sha256(
        key,
        &[
            b"passhkey/1/flight-mac\0",
            &[dir, mode_byte(hybrid)],
            &header_len,
            &header_bytes,
            &body_len,
            tls_bytes,
        ],
    )
}

fn seal_flight(
    key: &[u8; 32],
    dir: u8,
    hybrid: bool,
    header: EnvelopeHeader,
    mut tls_bytes: Vec<u8>,
) -> PasshkeyEnvelope {
    let tag = flight_mac(key, dir, hybrid, &header, &tls_bytes);
    tls_bytes.extend_from_slice(&tag);
    PasshkeyEnvelope {
        header,
        ciphertext: tls_bytes,
    }
}

fn open_flight<'a>(
    key: &[u8; 32],
    dir: u8,
    hybrid: bool,
    env: &'a PasshkeyEnvelope,
) -> Result<&'a [u8]> {
    ensure!(
        env.ciphertext.len() > FLIGHT_MAC_LEN,
        "truncated authenticated TLS flight"
    );
    let (tls_bytes, tag) = env
        .ciphertext
        .split_at(env.ciphertext.len() - FLIGHT_MAC_LEN);
    let expected = flight_mac(key, dir, hybrid, &env.header, tls_bytes);
    ensure!(
        openssl::memcmp::eq(&expected, tag),
        "invalid TLS flight MAC"
    );
    Ok(tls_bytes)
}

struct Binding {
    pairing: Id,
    id: Id,
    scope: [u8; 32],
    hybrid: bool,
}
// Local-only cache discriminator. Never send a PSK-derived identifier on the wire.
fn scope(pairing: Id, psk: &PairingPsk) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"passhkey/1/cache-scope\0")
        .chain_update(pairing)
        .chain_update(psk.as_bytes())
        .finalize()
        .into()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderKind {
    Hello { hybrid: bool, timestamp: u64 },
    Data { seq: u64 },
}

// Public routing fields are bound into the PSK binder (for HELLO/HELLO_IMPORT)
// or the outer flight MAC (for DATA); TLS and InnerEnvelope bind each operation.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Header {
    kind: HeaderKind,
    id: Id,
    handle: Id,
}
impl Header {
    fn parse(env: &PasshkeyEnvelope) -> Result<Self> {
        ensure!(
            env.header.is(EnvelopeKind::Operational)
                && (1..=MAX_FLIGHT).contains(&env.ciphertext.len()),
            "invalid TLS packet"
        );
        let m = &env.header.encapsulation;
        ensure!(m.len() == 41, "bad TLS routing header");
        let word = u64::from_le_bytes(m[33..41].try_into()?);
        let kind = match m[0] {
            HELLO => HeaderKind::Hello {
                hybrid: false,
                timestamp: word,
            },
            HELLO_IMPORT => HeaderKind::Hello {
                hybrid: true,
                timestamp: word,
            },
            DATA => HeaderKind::Data { seq: word },
            _ => bail!("bad TLS routing header"),
        };
        Ok(Self {
            kind,
            id: m[1..17].try_into()?,
            handle: m[17..33].try_into()?,
        })
    }
    fn is_hello(self) -> bool {
        matches!(self.kind, HeaderKind::Hello { .. })
    }
    fn envelope_header(self, route_handle: Id) -> EnvelopeHeader {
        let (tag, word) = match self.kind {
            HeaderKind::Hello { hybrid, timestamp } => (mode_byte(hybrid), timestamp),
            HeaderKind::Data { seq } => (DATA, seq),
        };
        let encapsulation = [&[tag][..], &self.id, &self.handle, &word.to_le_bytes()].concat();
        EnvelopeHeader {
            version: crate::types::PROTOCOL_VERSION,
            kind: EnvelopeKind::Operational,
            route_handle,
            encapsulation,
        }
    }
    fn packet(self, route_handle: Id, ciphertext: Vec<u8>) -> PasshkeyEnvelope {
        PasshkeyEnvelope {
            header: self.envelope_header(route_handle),
            ciphertext,
        }
    }
    fn reply(self, bytes: Vec<u8>) -> PasshkeyEnvelope {
        self.packet(self.handle, bytes)
    }
    fn sealed_packet(
        self,
        route_handle: Id,
        key: &[u8; 32],
        dir: u8,
        hybrid: bool,
        tls_bytes: Vec<u8>,
    ) -> PasshkeyEnvelope {
        seal_flight(
            key,
            dir,
            hybrid,
            self.envelope_header(route_handle),
            tls_bytes,
        )
    }
    fn sealed_reply(self, key: &[u8; 32], hybrid: bool, tls_bytes: Vec<u8>) -> PasshkeyEnvelope {
        self.sealed_packet(self.handle, key, DIR_SERVER, hybrid, tls_bytes)
    }
    fn check(self, env: &PasshkeyEnvelope) -> Result<()> {
        ensure!(
            env.header.route_handle == self.handle && Self::parse(env)? == self,
            "TLS reply routing mismatch"
        );
        Ok(())
    }
}

/// Only the hello exchange is handshake-only. The first DATA flight carries
/// Finished as well as an application record and requires normal delivery.
pub fn is_handshake(env: &PasshkeyEnvelope) -> bool {
    Header::parse(env).is_ok_and(Header::is_hello)
}
pub fn is_packet(env: &PasshkeyEnvelope) -> bool {
    Header::parse(env).is_ok()
}

/// One-shot routing handle carried in a `HELLO`, `HELLO_IMPORT`, or `DATA` header.
/// Authenticated by the PSK binder (hello) or outer flight MAC (data).
#[cfg(feature = "relay")]
pub(crate) fn packet_handle(env: &PasshkeyEnvelope) -> Option<Id> {
    Header::parse(env).ok().map(|h| h.handle)
}

/// Public DATA routing hints, not proof of identity. A cancellation uses
/// the next sequence number on the same channel as the request.
pub fn data_route(env: &PasshkeyEnvelope) -> Option<(Id, u64)> {
    let h = Header::parse(env).ok()?;
    match h.kind {
        HeaderKind::Data { seq } => Some((h.id, seq)),
        HeaderKind::Hello { .. } => None,
    }
}

struct Stream {
    binding: Binding,
    tls: Tls,
    mac_key: Zeroizing<[u8; 32]>,
    awaiting_finished: bool,
    seq: u64,
    authenticated: Stamp,
    touched: Stamp,
}
impl Stream {
    fn live(&self) -> bool {
        self.live_at(Stamp::now())
    }
    fn live_at(&self, now: Stamp) -> bool {
        now.elapsed_since(self.authenticated) < MAX_AUTH_AGE
            && now.elapsed_since(self.touched) < IDLE
    }
    fn send(&mut self, inner: &InnerEnvelope) -> Result<Vec<u8>> {
        let mut body = Zeroizing::new(serde_json::to_vec(inner)?);
        ensure!(body.len() <= MAX_BODY, "application message too large");
        // Pad the application body before adding the length field and TLS framing.
        let size = body.len().next_multiple_of(1024);
        body.resize(size, 0);
        self.tls.send(&body)
    }
    fn receive(&mut self, tls_bytes: &[u8]) -> Result<InnerEnvelope> {
        self.receive_at(tls_bytes, Stamp::now())
    }
    fn receive_at(&mut self, tls_bytes: &[u8], now: Stamp) -> Result<InnerEnvelope> {
        self.tls.input(tls_bytes)?;
        if self.awaiting_finished {
            // Do not read, acknowledge or dispatch data until the client proves
            // PSK possession and authenticates the fresh ephemeral exchange.
            self.tls.finish()?;
            self.awaiting_finished = false;
        }
        let body = self.tls.read(MAX_BODY)?;
        let n = body.iter().position(|b| *b == 0).unwrap_or(body.len());
        ensure!(
            body.len() == n.next_multiple_of(1024) && body[n..].iter().all(|x| *x == 0),
            "invalid TLS message padding"
        );
        let inner: InnerEnvelope = serde_json::from_slice(&body[..n])?;
        ensure!(
            inner.pairing_id == self.binding.pairing,
            "invalid channel binding"
        );
        ensure!(
            inner.created_at <= inner.expires_at
                && now.unix <= inner.expires_at
                && inner.expires_at
                    <= now
                        .unix
                        .saturating_add(crate::request_state::MAX_ACCEPTED_FUTURE_EXPIRES_SECS),
            "invalid channel message expiry"
        );
        self.touched = now;
        Ok(inner)
    }
}

fn message_type(payload: &InnerPayload) -> MsgType {
    match payload {
        InnerPayload::SignRequest(_) => MsgType::SignRequest,
        InnerPayload::SignResponse(_) => MsgType::SignResponse,
        InnerPayload::CancelRequest(_) => MsgType::CancelRequest,
        InnerPayload::KeySyncRequest { .. } | InnerPayload::KeySyncResponse(_) => MsgType::KeySync,
        InnerPayload::KeyImportRequest(_) | InnerPayload::KeyImportReply(_) => MsgType::KeyImport,
    }
}
fn expected_response(payload: &InnerPayload) -> Result<MsgType> {
    match payload {
        InnerPayload::SignRequest(_) => Ok(MsgType::SignResponse),
        InnerPayload::KeySyncRequest { .. } => Ok(MsgType::KeySync),
        InnerPayload::KeyImportRequest(_) => Ok(MsgType::KeyImport),
        _ => bail!("not a channel request"),
    }
}
struct Pending {
    header: Header,
    request: Id,
    expires: u64,
    digest: [u8; 64],
    expected: MsgType,
}
impl Pending {
    fn check(&self, payload: &InnerPayload) -> Result<()> {
        ensure!(
            matches!(
                payload,
                InnerPayload::SignResponse(_)
                    | InnerPayload::KeyImportReply(_)
                    | InnerPayload::KeySyncResponse(_)
            ) && message_type(payload) == self.expected,
            "unexpected response kind"
        );
        Ok(())
    }
}
