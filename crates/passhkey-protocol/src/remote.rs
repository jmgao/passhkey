//! A paired phone and desktop each keep one socket open. Requests share those
//! sockets but never a stream lifetime or application authorization.
//! The QR rendezvous uses a separate temporary room.
use crate::{
    channel::tls::Tls,
    envelope::PasshkeyEnvelope,
    https::HttpError,
    wake::{Confirmation, Credentials, Registration, Revocation, Target, WakeRequest},
};
use anyhow::{Context, Result, bail, ensure};
use futures_util::{SinkExt, StreamExt};
use hyper::StatusCode;
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{
        Error as WsError, Message, client::IntoClientRequest, http::HeaderValue,
        protocol::WebSocketConfig,
    },
};
use zeroize::Zeroizing;

mod connection;
mod desktop;
mod direct;
mod phone;
use connection::{Connection, Endpoint, Sender};
pub use desktop::{Hub, Listener};
pub use direct::{Client, Offer};
pub use phone::{Phone, Session};
#[cfg(test)]
mod tests;

type Socket = WebSocketStream<crate::https::Stream>;
type Id = [u8; 16];
const HELLO: u8 = 0;
const WELCOME: u8 = 1;
const DATA: u8 = 2;
const FINISHED: u8 = 3;
const HEADER: usize = 16 + 16 + 1;
const MAX_PACKET: usize = HEADER + u16::MAX as usize;
const MAX_WIRE: usize = 16 + MAX_PACKET; // reserved outer stream + packet
const MAX_ROUTES: usize = 16;

/// Typed error returned by [`Broker`] HTTP and WebSocket-upgrade operations.
#[derive(Debug, thiserror::Error)]
pub enum BrokerError {
    #[error("wake service {endpoint} returned HTTP {status}")]
    Http { endpoint: &'static str, status: u16 },
    #[error("wake service {endpoint} timed out")]
    Timeout { endpoint: &'static str },
    #[error("wake service {endpoint} network error: {source}")]
    Network {
        endpoint: &'static str,
        #[source]
        source: anyhow::Error,
    },
    #[error("wake service {endpoint} decode error: {source}")]
    Decode {
        endpoint: &'static str,
        #[source]
        source: anyhow::Error,
    },
}

impl BrokerError {
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Http { status, .. } => Some(*status),
            _ => None,
        }
    }

    fn from_http(endpoint: &'static str, err: HttpError) -> Self {
        match err {
            HttpError::Status(status) => Self::Http {
                endpoint,
                status: status.as_u16(),
            },
            HttpError::Timeout => Self::Timeout { endpoint },
            HttpError::Other(source) => Self::Network { endpoint, source },
        }
    }
}

/// Only constructed from local configuration. No HTTP redirects, including on POST.
#[derive(Clone)]
pub struct Broker {
    base_url: String,
    client: crate::https::Web,
}
impl Broker {
    pub fn new(raw: &str) -> Result<Self> {
        let base_url = crate::wake::base_url(raw)?;
        let client = crate::https::Web::new()?;
        Ok(Self { base_url, client })
    }
    /// Fetch only public Android client settings from the user's selected base URL.
    pub async fn android_config(
        &self,
    ) -> std::result::Result<crate::wake::AndroidConfig, BrokerError> {
        const MAX_CONFIG: usize = 16 * 1024;
        const ENDPOINT: &str = "google-services.json";
        let bytes = self
            .client
            .get_checked(
                &format!("{}/{ENDPOINT}", self.base_url),
                MAX_CONFIG,
                Duration::from_secs(6),
            )
            .await
            .map_err(|e| BrokerError::from_http(ENDPOINT, e))?;
        crate::wake::AndroidConfig::from_google_services(&bytes).map_err(|source| {
            BrokerError::Decode {
                endpoint: ENDPOINT,
                source,
            }
        })
    }

    pub fn id(&self) -> [u8; 32] {
        crate::wake::service_id(&self.base_url)
    }
    async fn post(
        &self,
        endpoint: &'static str,
        body: &impl serde::Serialize,
        expected: &[StatusCode],
    ) -> std::result::Result<StatusCode, BrokerError> {
        let json = serde_json::to_vec(body).map_err(|e| BrokerError::Decode {
            endpoint,
            source: e.into(),
        })?;
        let status = self
            .client
            .status(&format!("{}/{endpoint}", self.base_url), Some(json))
            .await
            .map_err(|e| BrokerError::from_http(endpoint, e))?;
        if !expected.contains(&status) {
            return Err(BrokerError::Http {
                endpoint,
                status: status.as_u16(),
            });
        }
        Ok(status)
    }
    pub async fn register(
        &self,
        registration: &Registration,
        wait: bool,
    ) -> std::result::Result<(), BrokerError> {
        let status = self
            .post(
                "register",
                registration,
                &[StatusCode::ACCEPTED, StatusCode::NO_CONTENT],
            )
            .await?;
        if status == StatusCode::ACCEPTED && wait {
            let url = format!(
                "{}/ready/{}/{}",
                self.base_url,
                hex::encode(registration.phone.sha256_hash()),
                hex::encode(crate::wake::token_hash(&registration.token))
            );
            timeout(Duration::from_secs(30), async {
                loop {
                    sleep(Duration::from_millis(750)).await;
                    let status = self
                        .client
                        .status(&url, None)
                        .await
                        .map_err(|e| BrokerError::from_http("ready", e))?;
                    if status == StatusCode::NO_CONTENT {
                        return Ok(());
                    }
                    if status != StatusCode::NOT_FOUND {
                        return Err(BrokerError::Http {
                            endpoint: "ready",
                            status: status.as_u16(),
                        });
                    }
                }
            })
            .await
            .map_err(|_| BrokerError::Timeout { endpoint: "ready" })??;
        }
        Ok(())
    }
    pub async fn confirm(&self, c: &Confirmation) -> std::result::Result<(), BrokerError> {
        self.post("confirm", c, &[StatusCode::NO_CONTENT]).await?;
        Ok(())
    }
    pub async fn revoke(&self, r: &Revocation) -> std::result::Result<(), BrokerError> {
        self.post("revoke", r, &[StatusCode::NO_CONTENT]).await?;
        Ok(())
    }
    pub async fn wake(&self, r: &WakeRequest) -> std::result::Result<(), BrokerError> {
        self.post("wake", r, &[StatusCode::ACCEPTED]).await?;
        Ok(())
    }

    async fn socket(
        &self,
        token: &[u8; 32],
        stream: Option<Id>,
    ) -> std::result::Result<Socket, BrokerError> {
        const ENDPOINT: &str = "relay";
        let net = |source: anyhow::Error| BrokerError::Network {
            endpoint: ENDPOINT,
            source,
        };
        // Never accept a URL from an invitation or push; no redirects on upgrade.
        let url = self.base_url.replacen("https://", "wss://", 1) + "/relay";
        let mut req = url.into_client_request().map_err(|e| net(e.into()))?;
        let headers = req.headers_mut();
        let hex_token = Zeroizing::new(hex::encode(token));
        let auth_header = Zeroizing::new(format!("Bearer {}", hex_token.as_str()));
        let mut auth = auth_header
            .parse::<HeaderValue>()
            .map_err(|e| net(e.into()))?;
        auth.set_sensitive(true);
        headers.insert("authorization", auth);
        if let Some(id) = stream {
            headers.insert("x-passhkey-role", HeaderValue::from_static("phone"));
            headers.insert(
                "x-passhkey-stream",
                hex::encode(id)
                    .parse()
                    .map_err(|e: hyper::header::InvalidHeaderValue| net(e.into()))?,
            );
        } else {
            headers.insert("x-passhkey-role", HeaderValue::from_static("desktop"));
        }
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_WIRE))
            .max_frame_size(Some(MAX_WIRE))
            .read_buffer_size(8192)
            .write_buffer_size(0);
        timeout(Duration::from_secs(5), async {
            let stream = self
                .client
                .stream(&self.base_url)
                .await
                .context("relay TLS connection failed")
                .map_err(net)?;
            // Upstream errors may contain arbitrary response headers and bodies.
            match client_async_with_config(req, stream, Some(config)).await {
                Ok((socket, _)) => Ok(socket),
                Err(WsError::Http(resp)) => Err(BrokerError::Http {
                    endpoint: ENDPOINT,
                    status: resp.status().as_u16(),
                }),
                Err(_) => Err(net(anyhow::anyhow!("relay connection failed"))),
            }
        })
        .await
        .map_err(|_| BrokerError::Timeout { endpoint: ENDPOINT })?
    }
}

fn stream_id(target: &Target) -> Id {
    let hash = Sha256::new()
        .chain_update(b"passhkey/relay/stream/1")
        .chain_update(target.key)
        .finalize();
    hash[..16].try_into().unwrap()
}

fn packet(stream: Id, attempt: Id, kind: u8, data: &[u8]) -> Vec<u8> {
    [stream.as_slice(), &attempt, &[kind], data].concat()
}

async fn binary(socket: &mut Socket) -> Result<Vec<u8>> {
    loop {
        match socket.next().await {
            Some(Ok(Message::Binary(bytes))) => return Ok(bytes.to_vec()),
            Some(Ok(Message::Ping(_))) => socket.flush().await?,
            Some(Ok(Message::Pong(_))) => {}
            _ => bail!("relay disconnected"),
        }
    }
}

enum Wire {
    Pairing(Box<Socket>),
    Stream {
        tx: Sender,
        rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
        // An accepted desktop stream keeps its live request registered.
        _lease: Option<std::sync::Arc<desktop::Lease>>,
    },
}

impl Wire {
    async fn send(&mut self, bytes: Vec<u8>) -> Result<()> {
        match self {
            Self::Pairing(ws) => ws.send(Message::binary(bytes)).await?,
            Self::Stream { tx, .. } => tx.packet(bytes).await?,
        }
        Ok(())
    }

    async fn read(&mut self) -> Result<Vec<u8>> {
        match self {
            Self::Pairing(ws) => binary(ws).await,
            Self::Stream { rx, .. } => rx.recv().await.context("relay connection replaced"),
        }
    }
}

/// One ordered, authenticated conversation on the relay.
pub struct Link {
    wire: Wire,
    stream: Id,
    attempt: Id,
    tls: Tls,
}

impl Link {
    /// One-off QR rendezvous.
    pub async fn connect(broker: &Broker, target: &Target) -> Result<Self> {
        // A sleeping or roaming desktop may be reconnecting. Only retry the
        // handshake, never replay an application message or an approval.
        timeout(Duration::from_secs(6), async {
            let mut delay = Duration::from_millis(150);
            loop {
                if let Ok(Ok(link)) =
                    timeout(Duration::from_secs(2), Self::join(broker, target)).await
                {
                    return link;
                }
                sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(1));
            }
        })
        .await
        .context("desktop did not authenticate a live request")
    }

    async fn join(broker: &Broker, target: &Target) -> Result<Self> {
        let stream = stream_id(target);
        let attempt = passhkey_crypto::random_bytes()?;
        let mut tls = Tls::rendezvous(target, &attempt, false)?;
        let hello = tls.start()?;
        let mut wire = Wire::Pairing(Box::new(
            broker.socket(&target.channel, Some(stream)).await?,
        ));
        wire.send(packet(stream, attempt, HELLO, &hello)).await?;
        let data = wire.read().await?;
        ensure!(
            data.len() > HEADER
                && data[..16] == stream
                && data[16..32] == attempt
                && data[32] == WELCOME,
            "wrong relay handshake"
        );
        tls.input(&data[HEADER..])?;
        tls.finish()?;
        // Desktop sends the first application message (AgentPairHello).
        wire.send(packet(stream, attempt, FINISHED, &tls.take()?))
            .await?;
        Ok(Self {
            wire,
            stream,
            attempt,
            tls,
        })
    }

    pub async fn send(&mut self, bytes: &[u8]) -> Result<()> {
        let encrypted = self.tls.send(bytes)?;
        self.wire
            .send(packet(self.stream, self.attempt, DATA, &encrypted))
            .await
    }

    pub async fn read(&mut self) -> Result<Vec<u8>> {
        let data = self.wire.read().await?;
        ensure!(
            data.len() > HEADER
                && data[..16] == self.stream
                && data[16..32] == self.attempt
                && data[32] == DATA,
            "unexpected relay frame"
        );
        self.tls.input(&data[HEADER..])?;
        Ok(self.tls.read(crate::channel::MAX_BODY)?.to_vec())
    }

    pub async fn receipt(&mut self) -> Result<()> {
        ensure!(self.read().await?.is_empty(), "missing relay receipt");
        Ok(())
    }
    pub async fn finish(mut self) -> Result<()> {
        if let Wire::Pairing(ws) = &mut self.wire {
            let _ = timeout(Duration::from_millis(250), ws.as_mut().close(None)).await;
        }
        Ok(())
    }
}
