//! Pairing uses one selected transport from the hello through PairComplete.
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use passhkey::config::Config;
#[cfg(feature = "bluetooth")]
use passhkey::pairing_flow::PAIRING_TTL_SECS;
use passhkey_protocol::envelope::PasshkeyEnvelope;
use passhkey_protocol::pairing::{AgentPairHello, PairFlight, RelayOffer};
use passhkey_protocol::unix_now;
use tracing::warn;

pub enum PairingTransport {
    #[cfg(feature = "bluetooth")]
    Bluetooth(Box<passhkey::bluetooth::Transport>),
    #[cfg(feature = "relay")]
    Relay(passhkey::relay::Listener),
}

pub enum PairingLink {
    #[cfg(feature = "bluetooth")]
    Bluetooth(passhkey::bluetooth::PairingLink),
    #[cfg(feature = "relay")]
    Relay(passhkey::relay::PairingLink),
}

pub enum CompleteOutcome {
    Delivered,
    #[cfg(feature = "bluetooth")]
    BleDeferred(String),
}

impl PairingTransport {
    pub async fn start(
        cfg: &Config,
        #[cfg_attr(not(feature = "relay"), allow(unused_variables))] ble_only: bool,
    ) -> Result<(Self, Option<RelayOffer>)> {
        #[cfg(feature = "relay")]
        if !ble_only {
            let (listener, offer) = passhkey::relay::Listener::start(cfg.wake_url()).await?;
            return Ok((Self::Relay(listener), Some(offer)));
        }
        #[cfg(feature = "bluetooth")]
        if cfg.bluetooth.enabled {
            let timeout = Duration::from_secs(PAIRING_TTL_SECS);
            let ble = passhkey::bluetooth::Transport::new(timeout);
            return Ok((Self::Bluetooth(Box::new(ble)), None));
        }
        bail!("Bluetooth LE is not available for pairing (enable Bluetooth LE or pair via relay)");
    }

    pub async fn await_verified_ack<T, C, CF, V, VF, R, RF>(
        self,
        hello: &AgentPairHello,
        mut continue_handshake: C,
        mut verify: V,
        mut reset_attempt: R,
    ) -> Result<(T, PairingLink)>
    where
        C: FnMut(PairFlight) -> CF,
        CF: std::future::Future<Output = Result<PairFlight>>,
        V: FnMut(PairFlight) -> VF,
        VF: std::future::Future<Output = Result<T>>,
        R: FnMut() -> RF,
        RF: std::future::Future<Output = Result<AgentPairHello>>,
    {
        let now = unix_now();
        ensure!(now < hello.expires_at, "pairing invitation expired");
        let timeout = Duration::from_secs(hello.expires_at - now);
        let outcome = match self {
            #[cfg(feature = "relay")]
            Self::Relay(mut listener) => {
                println!("Waiting for phone pairing acknowledgement over the WebSocket relay...");
                tokio::time::timeout(timeout, async {
                    let mut current_hello = hello.clone();
                    loop {
                        let mut link = listener.accept().await?;
                        let server = match link.begin(&current_hello).await {
                            Ok(server) => server,
                            Err(err) => {
                                warn!("ignoring unverified relay pairing attempt: {err:#}");
                                continue;
                            }
                        };
                        let finished = match continue_handshake(server).await {
                            Ok(finished) => finished,
                            Err(err) => {
                                warn!("ignoring rejected relay pairing server flight: {err:#}");
                                current_hello = reset_attempt().await?;
                                continue;
                            }
                        };
                        // After authenticating the server, this invitation belongs to this link.
                        let ack = link.continue_pairing(&finished).await?;
                        let verified = verify(ack).await?;
                        break Ok((verified, PairingLink::Relay(link)));
                    }
                })
                .await
            }
            #[cfg(feature = "bluetooth")]
            Self::Bluetooth(ble) => {
                println!("Waiting for phone pairing acknowledgement over Bluetooth LE...");
                tokio::time::timeout(timeout, async {
                    let (verified, link) = ble
                        .pair_over_ble_verified(
                            hello,
                            &mut continue_handshake,
                            &mut verify,
                            &mut reset_attempt,
                        )
                        .await?;
                    Ok((verified, PairingLink::Bluetooth(link)))
                })
                .await
            }
        };
        outcome
            .context("pairing timed out without a verified phone response")
            .and_then(|result| result)
            .context("pairing failed; run `passhkey pair` again for a fresh invitation")
    }
}

impl PairingLink {
    pub async fn abort(self) {
        match self {
            #[cfg(feature = "bluetooth")]
            Self::Bluetooth(link) => link.close().await,
            #[cfg(feature = "relay")]
            Self::Relay(link) => drop(link),
        }
    }

    pub async fn complete(self, env: &PasshkeyEnvelope) -> Result<CompleteOutcome> {
        match self {
            #[cfg(feature = "bluetooth")]
            Self::Bluetooth(link) => match link.send_pair_complete_and_close(env).await {
                Ok(()) => Ok(CompleteOutcome::Delivered),
                Err(e) => {
                    let msg = format!("{e:#}");
                    warn!(
                        "BLE PairComplete send failed (pairing is saved; phone can promote on the first authenticated request): {msg}"
                    );
                    Ok(CompleteOutcome::BleDeferred(msg))
                }
            },
            #[cfg(feature = "relay")]
            Self::Relay(link) => {
                link.deliver(env).await.context(
                    "Pairing saved on the desktop, but delivery of PairComplete to the phone failed",
                )?;
                Ok(CompleteOutcome::Delivered)
            }
        }
    }
}

#[cfg(all(test, feature = "bluetooth", feature = "relay"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ble_only_ignores_the_configured_relay() {
        let cfg = Config {
            wake_url: Some("https://relay.invalid".into()),
            ..Config::default()
        };
        let (transport, offer) = PairingTransport::start(&cfg, true).await.unwrap();
        assert!(offer.is_none());
        assert!(matches!(transport, PairingTransport::Bluetooth(_)));
    }
}
