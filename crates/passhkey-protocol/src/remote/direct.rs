//! Paired traffic carries TLS flights. A stream ID equals the flight's
//! authenticated routing handle; request freshness and deduplication belong to ingress.
use super::*;
use crate::codec::{LeReader, LeWriter};
use crate::request_state::MAX_CLOCK_SKEW_SECS;
use crate::wake::{DesktopBearer, Routed};
use passhkey_crypto::identity::{
    DeviceIdentityKeyPair as Identity, DeviceIdentityPublicKey as Public,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::sync::{mpsc, watch};

const REQUEST_RETRY: Duration = Duration::from_millis(500);
const RECOVERY_RETRY: Duration = Duration::from_secs(5);
const EXPIRY_POLL_CAP_SECS: u64 = 3600;

pub(super) const REQUEST: u8 = 0;
pub(super) const ACCEPTED: u8 = 1;
pub(super) const RESPONSE: u8 = 4;
pub(super) const RECEIPT: u8 = 5;
pub(super) const KEYS_CHANGED: u8 = 6;

pub(super) fn encode_response(reply_bytes: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut w = LeWriter::with_capacity(8 + reply_bytes.len() + signature.len());
    w.write_bytes(reply_bytes);
    w.write_bytes(signature);
    w.into_bytes()
}

pub(super) fn decode_response(body: &[u8]) -> Result<(&[u8], &[u8])> {
    let mut r = LeReader::new(body);
    let reply_bytes = r.read_bytes()?;
    let signature = r.read_bytes()?;
    r.ensure_eof()?;
    Ok((reply_bytes, signature))
}

// Advisory only. The desktop must obtain a fresh authenticated snapshot;
// no key material or cache contents are carried in this packet.
pub(super) fn change_digest(pairing: Id, nonce: Id, issued: u64) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"passhkey/relay/keys-changed/1")
        .chain_update(pairing)
        .chain_update(nonce)
        .chain_update(issued.to_be_bytes())
        .finalize()
        .into()
}

struct Changes {
    pairing: Id,
    phone: Public,
    expires: u64,
    notify: watch::Sender<Id>,
    seen: Mutex<HashMap<Id, u64>>,
}

impl Changes {
    fn receive(&self, packet: &[u8]) {
        let now = crate::unix_now();
        let Some((stamp, signature)) = packet[HEADER..].split_first_chunk::<8>() else {
            return;
        };
        let issued = u64::from_be_bytes(*stamp);
        if now >= self.expires || issued.abs_diff(now) > MAX_CLOCK_SKEW_SECS {
            return;
        }
        let nonce = packet[16..32].try_into().unwrap();
        // Check `seen` before ML-DSA-87 verification to drop replays cheaply,
        // without inserting until the signature is verified (prevents poisoning).
        {
            let mut seen = self.seen.lock().unwrap();
            seen.retain(|_, expires| *expires >= now);
            if seen.len() >= 128 || seen.contains_key(&nonce) {
                return;
            }
        }
        if self
            .phone
            .verify(&change_digest(self.pairing, nonce, issued), signature)
            .is_err()
        {
            return;
        }
        let mut seen = self.seen.lock().unwrap();
        seen.retain(|_, expires| *expires >= now);
        if seen.len() >= 128 || seen.contains_key(&nonce) {
            return;
        }
        seen.insert(nonce, issued.saturating_add(MAX_CLOCK_SKEW_SECS));
        self.notify.send_replace(self.pairing);
    }
}

/// Untrusted until the envelope is verified.
pub struct Offer(pub(super) Vec<u8>);

struct ActiveRoute {
    tx: mpsc::Sender<Vec<u8>>,
    reply_digest: Option<[u8; 64]>,
}

#[derive(Default, Clone)]
pub(super) struct Routes {
    active: Arc<Mutex<HashMap<Id, ActiveRoute>>>,
    offers: Option<mpsc::Sender<Offer>>,
    changes: Option<Arc<Changes>>,
}
impl Routes {
    pub(super) fn phone(offers: mpsc::Sender<Offer>) -> Self {
        Self {
            offers: Some(offers),
            ..Self::default()
        }
    }
    pub(super) fn is_phone(&self) -> bool {
        self.offers.is_some()
    }
    pub(super) fn receive(&self, packet: &[u8]) {
        if packet[32] == KEYS_CHANGED {
            if packet[..16] == [0; 16]
                && let Some(changes) = &self.changes
            {
                changes.receive(packet);
            }
            return;
        }
        let routes = self.active.lock().unwrap();
        let route = routes.get(&packet[..16]).filter(|r| !r.tx.is_closed());
        if packet[32] == REQUEST {
            if let Some(offers) = &self.offers
                && route.is_none()
            {
                let _ = offers.try_send(Offer(packet.to_vec()));
            }
        } else if let Some(route) = route {
            let _ = route.tx.try_send(packet.to_vec());
        }
    }
    pub(super) fn register(&self, stream: Id) -> Result<(mpsc::Receiver<Vec<u8>>, RouteGuard)> {
        self.register_inner(stream, None)
    }

    /// Register a phone-side response route, allowing at most one concurrent
    /// in-flight route per `reply_digest` so replaying a cached `DATA` request
    /// under distinct stream IDs cannot exhaust `MAX_ROUTES`.
    pub(super) fn register_reply(
        &self,
        stream: Id,
        reply_digest: [u8; 64],
    ) -> Result<(mpsc::Receiver<Vec<u8>>, RouteGuard)> {
        self.register_inner(stream, Some(reply_digest))
    }

    fn register_inner(
        &self,
        stream: Id,
        reply_digest: Option<[u8; 64]>,
    ) -> Result<(mpsc::Receiver<Vec<u8>>, RouteGuard)> {
        let mut routes = self.active.lock().unwrap();
        routes.retain(|_, r| !r.tx.is_closed());
        if let Some(digest) = reply_digest {
            ensure!(
                !routes.values().any(|r| r.reply_digest == Some(digest)),
                "reply delivery already in flight"
            );
        }
        ensure!(
            routes.len() < MAX_ROUTES && !routes.contains_key(&stream),
            "relay stream busy"
        );
        let (tx, rx) = mpsc::channel(8);
        routes.insert(stream, ActiveRoute { tx, reply_digest });
        Ok((
            rx,
            RouteGuard {
                routes: self.clone(),
                stream,
            },
        ))
    }

    pub(super) fn remove(&self, stream: &Id) {
        self.active.lock().unwrap().remove(stream);
    }

    #[cfg(test)]
    pub(super) fn active_len(&self) -> usize {
        self.active.lock().unwrap().len()
    }
}

pub(super) struct RouteGuard {
    routes: Routes,
    stream: Id,
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        self.routes.remove(&self.stream);
    }
}

pub(super) struct Peer {
    pub(super) pairing: Id,
    pub(super) identity: Identity,
    pub(super) remote: Public,
    pub(super) connection: Connection,
    pub(super) routes: Routes,
    pub(super) expires: u64,
}
impl Peer {
    pub(super) fn start(
        broker: Broker,
        credentials: &Credentials,
        token: Zeroizing<[u8; 32]>,
        pairing: Id,
        identity: Identity,
        remote: Public,
        routes: Routes,
    ) -> Result<Self> {
        ensure!(credentials.broker == broker.id(), "wrong relay service");
        ensure!(
            credentials.expires() > crate::unix_now(),
            "expired wake grant"
        );
        let connection = Connection::start(broker, token, Endpoint::Paired(routes.clone()))?;
        Ok(Self {
            pairing,
            identity,
            remote,
            connection,
            routes,
            expires: credentials.expires(),
        })
    }
    pub(super) async fn sender_for(&self, data: &[u8]) -> Result<Sender> {
        ensure!(data.len() <= u16::MAX as usize, "oversized relay packet");
        loop {
            let now = crate::unix_now();
            ensure!(self.expires > now, "expired relay grant");
            let slice = Duration::from_secs((self.expires - now).min(EXPIRY_POLL_CAP_SECS));
            if let Ok(tx) = timeout(slice, self.connection.sender()).await {
                let tx = tx?;
                ensure!(self.expires > crate::unix_now(), "expired relay grant");
                return Ok(tx);
            }
        }
    }
    pub(super) async fn send(&self, stream: Id, nonce: Id, kind: u8, data: &[u8]) -> Result<()> {
        self.sender_for(data)
            .await?
            .packet(packet(stream, nonce, kind, data))
            .await
    }
    pub(super) fn control(&self, stream: Id, nonce: Id, kind: u8, digest: &[u8; 64]) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"passhkey/relay/control/1")
            .chain_update(self.pairing)
            .chain_update(stream)
            .chain_update(nonce)
            .chain_update([kind])
            .chain_update(digest)
            .finalize()
            .into()
    }
}

/// Outstanding reply routes live only as long as exchange().
#[derive(Clone)]
pub struct Client(Arc<Peer>);
impl Client {
    pub fn start(
        broker: Broker,
        route: &Routed<DesktopBearer>,
        pairing: Id,
        identity: Identity,
        phone: Public,
        notify: watch::Sender<Id>,
    ) -> Result<Self> {
        let changes = Changes {
            pairing,
            phone: phone.clone(),
            expires: route.credentials.expires(),
            notify,
            seen: Mutex::default(),
        };
        Ok(Self(Arc::new(Peer::start(
            broker,
            &route.credentials,
            Zeroizing::new(route.bearer.0),
            pairing,
            identity,
            phone,
            Routes {
                changes: Some(Arc::new(changes)),
                ..Routes::default()
            },
        )?)))
    }
    fn encode(&self, request: &PasshkeyEnvelope) -> Result<(Id, Vec<u8>)> {
        ensure!(
            request.header.route_handle == self.0.pairing,
            "wrong relay pairing"
        );
        let handle =
            crate::channel::packet_handle(request).context("expected virtual TLS flight")?;
        // Restore the local pairing route on the receiving side before TLS dispatch.
        let mut envelope = request.clone();
        envelope.header.route_handle = [0; 16];
        let bytes = envelope.to_bytes();
        ensure!(bytes.len() <= u16::MAX as usize, "request too large");
        Ok((handle, bytes))
    }

    pub async fn send_cancel(&self, cancel: &PasshkeyEnvelope) -> Result<()> {
        let (stream, bytes) = self.encode(cancel)?;
        self.0.send(stream, [0; 16], REQUEST, &bytes).await
    }

    pub async fn exchange(
        &self,
        request: &PasshkeyEnvelope,
        handle: Id,
    ) -> Result<PasshkeyEnvelope> {
        let peer = &self.0;
        ensure!(peer.expires > crate::unix_now(), "expired relay grant");
        let (stream, bytes) = self.encode(request)?;
        ensure!(stream == handle, "request handle mismatch");
        let (mut rx, _guard) = peer.routes.register(stream)?;
        let digest = request.digest_sha512();
        let (accepted_tx, mut accepted_rx) = watch::channel(false);

        // Run retries as a sibling future so a stalled/reconnecting send never
        // blocks delivering an already-queued RESPONSE. Fail fast on grant expiry.
        let deliver = async {
            let mut delay = REQUEST_RETRY;
            loop {
                let tx = peer.sender_for(&bytes).await?;
                let _ = tx.packet(packet(stream, [0; 16], REQUEST, &bytes)).await;
                let now = crate::unix_now();
                ensure!(peer.expires > now, "expired relay grant");
                let is_accepted = *accepted_rx.borrow_and_update();
                let wait = if is_accepted {
                    RECOVERY_RETRY
                } else {
                    let current = delay;
                    delay = (delay * 2).min(RECOVERY_RETRY);
                    current
                };
                let remaining = Duration::from_secs(peer.expires - now);
                tokio::select! {
                    _ = sleep(wait.min(remaining)) => {}
                    changed = accepted_rx.changed(), if !is_accepted => {
                        if changed.is_ok() && *accepted_rx.borrow_and_update() {
                            // BLE may own the prompt. Keep a slow path to its cached
                            // reply if BLE fails or the phone exhausts response retries.
                            let now = crate::unix_now();
                            ensure!(peer.expires > now, "expired relay grant");
                            sleep(RECOVERY_RETRY.min(Duration::from_secs(peer.expires - now))).await;
                        }
                    }
                }
            }
        };

        let receive = async {
            let mut accepted = false;
            loop {
                let frame = rx.recv().await.context("request dropped")?;
                let nonce = frame[16..32].try_into()?;
                let body = &frame[HEADER..];
                match frame[32] {
                    ACCEPTED if !accepted => {
                        if peer
                            .remote
                            .verify(&peer.control(stream, nonce, ACCEPTED, &digest), body)
                            .is_ok()
                        {
                            accepted = true;
                            accepted_tx.send_replace(true);
                        }
                    }
                    RESPONSE => {
                        let Ok((reply_bytes, signature)) = decode_response(body) else {
                            continue;
                        };
                        let Ok(reply) = PasshkeyEnvelope::from_bytes(reply_bytes) else {
                            continue;
                        };
                        if reply.header.route_handle != handle
                            || !crate::channel::is_packet(&reply)
                            || reply.header.encapsulation != request.header.encapsulation
                        {
                            continue;
                        }
                        let hash = reply.digest_sha512();
                        // Verify the phone's control signature before signing a receipt
                        // or exiting exchange(), so a hostile relay cannot abort a
                        // concurrent BLE request or elicit receipts for forged replies.
                        if peer
                            .remote
                            .verify(&peer.control(stream, nonce, RESPONSE, &hash), signature)
                            .is_err()
                        {
                            continue;
                        }
                        // Delivery receipt only, never an authorization decision.
                        // Client::response verifies the TLS record and request binding.
                        if crate::channel::is_handshake(&reply) {
                            return Ok(reply);
                        }
                        let receipt = peer
                            .identity
                            .sign(&peer.control(stream, nonce, RECEIPT, &hash))?;
                        // Don't lose a delivered reply if the socket dies just
                        // before its acknowledgement can be written.
                        let _ = timeout(
                            Duration::from_secs(1),
                            peer.send(stream, nonce, RECEIPT, &receipt),
                        )
                        .await;
                        return Ok(reply);
                    }
                    _ => {}
                }
            }
        };

        tokio::select! {
            result = receive => result,
            result = deliver => result,
        }
    }

    #[cfg(test)]
    pub(super) fn peer(&self) -> &Peer {
        &self.0
    }

    #[cfg(test)]
    pub(super) fn with_peer(peer: Peer) -> Self {
        Self(Arc::new(peer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn change_notices_are_fresh_pairing_bound_and_deduplicated() -> Result<()> {
        let phone = Identity::generate()?;
        let (notify, mut rx) = watch::channel([0; 16]);
        let now = crate::unix_now();
        let pairing = [1; 16];
        let changes = Changes {
            pairing,
            phone: phone.public_key()?,
            expires: now + 120,
            notify,
            seen: Mutex::default(),
        };
        let make = |id, issued: u64| -> Result<Vec<u8>> {
            let nonce = [2; 16];
            let sig = phone.sign(&change_digest(id, nonce, issued))?;
            Ok(packet(
                [0; 16],
                nonce,
                KEYS_CHANGED,
                &[issued.to_be_bytes().as_slice(), &sig].concat(),
            ))
        };
        let valid = make(pairing, now)?;
        let mut altered = valid.clone();
        altered[16] ^= 1;
        // Forged signature with the SAME nonce must not poison `seen`.
        let mut forged_same_nonce = valid.clone();
        *forged_same_nonce.last_mut().unwrap() ^= 1;
        for invalid in [
            altered,
            forged_same_nonce,
            make([3; 16], now)?,
            make(pairing, now - 120)?,
            make(pairing, now + 120)?,
        ] {
            changes.receive(&invalid);
            ensure!(!rx.has_changed()?);
        }
        changes.receive(&valid);
        ensure!(*rx.borrow_and_update() == pairing);
        changes.receive(&valid);
        ensure!(!rx.has_changed()?);
        Ok(())
    }

    #[test]
    fn register_reply_deduplicates_in_flight_reply_digest() -> Result<()> {
        let routes = Routes::default();
        let digest = [0xab; 64];
        let (_rx1, guard1) = routes.register_reply([1; 16], digest)?;
        for i in 2u8..=20 {
            assert!(routes.register_reply([i; 16], digest).is_err());
        }
        assert_eq!(routes.active_len(), 1);
        // A distinct reply digest on another stream still succeeds.
        let (_rx2, _guard2) = routes.register_reply([2; 16], [0xcd; 64])?;
        assert_eq!(routes.active_len(), 2);
        drop(guard1);
        // Once released, the same reply digest may be delivered again.
        let (_rx3, _guard3) = routes.register_reply([3; 16], digest)?;
        Ok(())
    }
}
