//! One socket for TLS flights from a paired desktop. All offers are untrusted.
use super::{direct::*, *};
use crate::wake::{PhoneBearer, Routed};
use passhkey_crypto::{
    identity::{DeviceIdentityKeyPair, DeviceIdentityPublicKey},
    random_bytes,
};
use std::sync::Arc;
use tokio::sync::mpsc;

const RECEIPT_TIMEOUT: Duration = Duration::from_secs(7);
const RESPONSE_RETRY: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub struct Phone(Arc<Peer>);

impl Phone {
    pub fn start(
        broker: Broker,
        route: &Routed<PhoneBearer>,
        pairing: Id,
        identity: DeviceIdentityKeyPair,
        desktop: DeviceIdentityPublicKey,
    ) -> Result<(Self, mpsc::Receiver<Offer>)> {
        let (tx, rx) = mpsc::channel(MAX_ROUTES);
        let peer = Peer::start(
            broker,
            &route.credentials,
            Zeroizing::new(route.bearer.0),
            pairing,
            identity,
            desktop,
            Routes::phone(tx),
        )?;
        Ok((Self(Arc::new(peer)), rx))
    }
    pub async fn probe(&self) -> Result<()> {
        self.0.connection.probe().await
    }

    /// A best-effort hint on this connection only. Never wait for a reconnect.
    pub async fn keys_changed(&self) -> Result<()> {
        let Some(sender) = self.0.connection.current() else {
            return Ok(());
        };
        let now = crate::unix_now();
        ensure!(now < self.0.expires, "expired relay grant");
        let nonce = random_bytes()?;
        let signature = self
            .0
            .identity
            .sign(&change_digest(self.0.pairing, nonce, now))?;
        let data = [now.to_be_bytes().as_slice(), &signature].concat();
        sender
            .packet(packet([0; 16], nonce, KEYS_CHANGED, &data))
            .await
    }

    pub fn accept(&self, offer: Offer) -> Result<Session> {
        let stream = offer.0[..16].try_into()?;
        let mut request = PasshkeyEnvelope::from_bytes(&offer.0[HEADER..])?;
        ensure!(
            request.header.route_handle == [0; 16],
            "unexpected relay route"
        );
        request.header.route_handle = self.0.pairing;
        let handle =
            crate::channel::packet_handle(&request).context("expected virtual TLS flight")?;
        ensure!(
            stream == handle,
            "relay stream does not match flight handle"
        );
        ensure!(self.0.expires > crate::unix_now(), "expired relay grant");
        let digest = request.digest_sha512();
        Ok(Session {
            phone: self.clone(),
            stream,
            digest,
            request: Some(request),
        })
    }

    pub async fn respond(&self, stream: Id, reply: &PasshkeyEnvelope) -> Result<()> {
        self.respond_with_timeout(stream, reply, RECEIPT_TIMEOUT)
            .await
    }

    pub(super) async fn respond_with_timeout(
        &self,
        stream: Id,
        reply: &PasshkeyEnvelope,
        receipt_timeout: Duration,
    ) -> Result<()> {
        ensure!(crate::channel::is_packet(reply), "invalid reply flight");
        let peer = &self.0;
        ensure!(peer.expires > crate::unix_now(), "expired relay grant");
        let reply_bytes = reply.to_bytes();
        let reply_digest = reply.digest_sha512();
        if crate::channel::is_handshake(reply) {
            let nonce = [0; 16];
            let sig = peer
                .identity
                .sign(&peer.control(stream, nonce, RESPONSE, &reply_digest))?;
            let framed = encode_response(&reply_bytes, &sig);
            return timeout(receipt_timeout, peer.send(stream, nonce, RESPONSE, &framed))
                .await
                .context("timed out sending handshake reply")?;
        }
        let (mut rx, _guard) = peer.routes.register_reply(stream, reply_digest)?;
        let nonce = random_bytes()?;
        let sig = peer
            .identity
            .sign(&peer.control(stream, nonce, RESPONSE, &reply_digest))?;
        let framed = encode_response(&reply_bytes, &sig);
        let receipt_hash = peer.control(stream, nonce, RECEIPT, &reply_digest);
        // A successful write can still be lost during a handoff. Reuse the
        // signed flight and receipt route, but reacquire the socket each time.
        let deliver = async {
            loop {
                let tx = peer.sender_for(&framed).await?;
                let _ = tx.packet(packet(stream, nonce, RESPONSE, &framed)).await;
                sleep(RESPONSE_RETRY).await;
            }
        };
        let receipt = async {
            while let Some(frame) = rx.recv().await {
                if frame[16..32] == nonce
                    && frame[32] == RECEIPT
                    && peer.remote.verify(&receipt_hash, &frame[HEADER..]).is_ok()
                {
                    return Ok(());
                }
            }
            bail!("no authenticated receipt")
        };
        tokio::select! {
            result = receipt => result,
            result = deliver => result,
            _ = sleep(receipt_timeout) => bail!("timed out waiting for authenticated receipt"),
        }
    }

    #[cfg(test)]
    pub(super) fn active_route_count(&self) -> usize {
        self.0.routes.active_len()
    }
}

pub struct Session {
    phone: Phone,
    stream: Id,
    digest: [u8; 64],
    request: Option<PasshkeyEnvelope>,
}
impl Session {
    pub fn stream(&self) -> Id {
        self.stream
    }

    /// Slow retries while waiting for the user. Never required for dispatch.
    pub async fn acknowledge(&self) -> Result<()> {
        let nonce = [0; 16];
        let peer = &self.phone.0;
        let ack = peer
            .identity
            .sign(&peer.control(self.stream, nonce, ACCEPTED, &self.digest))?;
        peer.send(self.stream, nonce, ACCEPTED, &ack).await
    }

    /// The caller must run Server::receive before trusting any contents.
    pub fn receive_request(&mut self) -> Result<PasshkeyEnvelope> {
        self.request.take().context("request already consumed")
    }
    pub async fn respond(&self, reply: &PasshkeyEnvelope) -> Result<()> {
        self.phone.respond(self.stream, reply).await
    }
}
