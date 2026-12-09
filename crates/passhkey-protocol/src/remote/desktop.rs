//! One self-reconnecting desktop WebSocket, with independent, bounded streams.
//! The task only routes bytes. The request future owns the right to answer a
//! fresh invitation TLS handshake; dropping it removes the stream even if the socket lives.
use super::*;
use crate::pairing::RelayOffer;
use passhkey_crypto::random_bytes;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::sync::mpsc;

#[derive(Clone, Default)]
pub(super) struct Routes(Arc<Mutex<HashMap<Id, Route>>>);

impl Routes {
    pub(super) fn receive(&self, frame: &[u8], tx: &Sender) {
        if let Some(route) = self.0.lock().unwrap().get_mut(&frame[..16]) {
            let _ = route.receive(frame, tx);
        }
    }

    pub(super) fn disconnected(&self) {
        for route in self.0.lock().unwrap().values_mut() {
            route.active = None;
        }
    }
}

#[derive(Clone)]
pub struct Hub(Arc<Inner>);
struct Inner {
    broker: [u8; 32],
    channel: [u8; 32],
    connection: Connection,
    routes: Routes,
}

impl Hub {
    /// The QR invitation should never disclose the paired room capability.
    pub fn start(broker: Broker) -> Result<Self> {
        let token = Zeroizing::new(random_bytes()?);
        let channel = Sha256::digest(token.as_slice()).into();
        let routes = Routes::default();
        let broker_id = broker.id();
        let connection = Connection::start(broker, token, Endpoint::Pairing(routes.clone()))?;
        Ok(Self(Arc::new(Inner {
            broker: broker_id,
            channel,
            connection,
            routes,
        })))
    }

    pub async fn listen(&self) -> Result<(Listener, RelayOffer)> {
        self.0.connection.probe().await?;
        let offer = RelayOffer::new(self.0.broker, self.0.channel)?;
        let target = offer.target()?;
        let stream = stream_id(&target);
        let (tx, incoming) = mpsc::channel(2);
        let mut routes = self.0.routes.0.lock().unwrap();
        ensure!(
            routes.len() < MAX_ROUTES && !routes.contains_key(&stream),
            "too many relay requests"
        );
        routes.insert(
            stream,
            Route {
                target,
                tx,
                active: None,
                seen: Vec::new(),
            },
        );
        let listener = Listener {
            incoming,
            lease: Arc::new(Lease {
                hub: self.clone(),
                stream,
            }),
        };
        Ok((listener, offer))
    }
}

pub(super) struct Lease {
    hub: Hub,
    stream: Id,
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.hub.0.routes.0.lock().unwrap().remove(&self.stream);
    }
}

pub struct Listener {
    incoming: mpsc::Receiver<Incoming>,
    lease: Arc<Lease>,
}
impl Listener {
    pub async fn accept(&mut self) -> Result<Link> {
        loop {
            let mut incoming = self
                .incoming
                .recv()
                .await
                .context("relay listener closed")?;
            if incoming.rx.is_closed() {
                continue;
            }
            let stream = self.lease.stream;
            let mut wire = Wire::Stream {
                _lease: Some(self.lease.clone()),
                tx: incoming.tx,
                rx: incoming.rx,
            };
            if wire
                .send(packet(stream, incoming.attempt, WELCOME, &incoming.welcome))
                .await
                .is_err()
            {
                continue;
            }
            let Ok(Ok(data)) = timeout(Duration::from_secs(3), wire.read()).await else {
                continue;
            };
            if data.len() <= HEADER
                || data[..16] != stream
                || data[16..32] != incoming.attempt
                || data[32] != FINISHED
                || incoming.tls.input(&data[HEADER..]).is_err()
                || incoming.tls.finish().is_err()
            {
                continue;
            }
            return Ok(Link {
                wire,
                stream,
                attempt: incoming.attempt,
                tls: incoming.tls,
            });
        }
    }
}

struct Incoming {
    attempt: Id,
    welcome: Vec<u8>,
    tls: Tls,
    tx: Sender,
    rx: mpsc::Receiver<Vec<u8>>,
}
struct Route {
    target: Target,
    tx: mpsc::Sender<Incoming>,
    active: Option<(Id, mpsc::Sender<Vec<u8>>)>,
    seen: Vec<Id>,
}
impl Route {
    fn receive(&mut self, frame: &[u8], tx: &Sender) -> Result<()> {
        let attempt = frame[16..32].try_into()?;
        if matches!(frame[32], DATA | FINISHED) {
            if let Some((id, channel)) = &self.active
                && *id == attempt
                && channel.try_send(frame.to_vec()).is_err()
            {
                self.active = None;
            }
            return Ok(());
        }
        // Neither unauthenticated joins nor replays can evict a live reader.
        ensure!(
            frame[32] == HELLO && (HEADER + 1..=HEADER + 1024).contains(&frame.len()),
            "invalid relay handshake"
        );
        ensure!(
            self.seen.len() < 32 && !self.seen.contains(&attempt),
            "repeated relay handshake"
        );
        let mut tls = Tls::rendezvous(&self.target, &attempt, true)?;
        tls.input(&frame[HEADER..])?;
        // No server credential other than this invitation: a server flight
        // requires a valid binder for the attempt and room.
        let welcome = tls.start()?;
        let (channel, rx) = mpsc::channel(4);
        if self
            .tx
            .try_send(Incoming {
                attempt,
                welcome,
                tls,
                tx: tx.clone(),
                rx,
            })
            .is_ok()
        {
            self.seen.push(attempt);
            // Closing the previous inbox wakes a request parked on a dead phone.
            self.active = Some((attempt, channel));
        }
        Ok(())
    }
}
