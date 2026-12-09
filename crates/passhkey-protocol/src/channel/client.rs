use super::*;
use std::sync::{Arc, Mutex};

/// Error returned by [`Client::response`].
#[derive(Debug, thiserror::Error)]
pub enum ResponseError {
    /// Rejected by routing-header or outer flight-MAC checks before touching
    /// TLS state; the `Client` stays waiting and can accept another reply or cancel.
    #[error(transparent)]
    RejectedFlight(#[from] RejectedFlight),
    /// Fatal channel, TLS, or protocol error; the `Client` is now failed.
    #[error(transparent)]
    Fatal(#[from] anyhow::Error),
}

impl ResponseError {
    pub fn is_rejected_flight(&self) -> bool {
        matches!(self, Self::RejectedFlight(_))
    }
}

fn ensure_non_zero_psk(psk: &PairingPsk) -> Result<()> {
    ensure!(psk.as_bytes().iter().any(|&x| x != 0), "missing TLS PSK");
    Ok(())
}

#[derive(Default)]
pub struct ClientPool(Arc<Mutex<Vec<Stream>>>);

impl ClientPool {
    pub fn checkout(&self, pairing: Id, psk: &PairingPsk) -> Result<Client> {
        self.checkout_with_reuse(pairing, psk, true)
    }

    /// Discard idle streams and require a new handshake. Other in-flight
    /// requests keep their own channels and can still complete normally.
    pub fn checkout_fresh(&self, pairing: Id, psk: &PairingPsk) -> Result<Client> {
        self.checkout_with_reuse(pairing, psk, false)
    }

    /// Open a fresh, unpooled hybrid PQ (`SecP384r1MLKEM1024`, `passhkey/import/1`)
    /// channel for key import. Never reuses or returns streams to the pool.
    pub fn checkout_fresh_import(&self, pairing: Id, psk: &PairingPsk) -> Result<Client> {
        ensure_non_zero_psk(psk)?;
        let scope = scope(pairing, psk);
        self.0
            .lock()
            .unwrap()
            .retain(|s| !s.binding.hybrid && s.binding.scope == scope && s.live());
        Client::new_import(pairing, psk)
    }

    fn checkout_with_reuse(&self, pairing: Id, psk: &PairingPsk, reuse: bool) -> Result<Client> {
        ensure_non_zero_psk(psk)?;
        let scope = scope(pairing, psk);
        let mut idle = self.0.lock().unwrap();
        idle.retain(|s| reuse && !s.binding.hybrid && s.binding.scope == scope && s.live());
        let state = if let Some(stream) = idle.pop() {
            State::Ready(stream)
        } else {
            drop(idle);
            State::Start(Start {
                binding: Binding {
                    pairing,
                    id: random_bytes()?,
                    scope,
                    hybrid: false,
                },
                psk: psk.clone(),
            })
        };
        Ok(Client {
            cache: Some(self.0.clone()),
            state,
        })
    }

    pub fn checkin(&self, client: Client) {
        if client
            .cache
            .as_ref()
            .is_some_and(|c| Arc::ptr_eq(&self.0, c))
            && let State::Ready(stream) = client.state
            && !stream.binding.hybrid
            && stream.seq > 0
            && stream.live()
        {
            let mut idle = self.0.lock().unwrap();
            if idle.len() < 4 {
                idle.push(stream);
            }
        }
    }
}

struct Start {
    binding: Binding,
    psk: PairingPsk,
}
struct Handshake {
    binding: Binding,
    tls: Tls,
}
enum State {
    Start(Start),
    Hello(Handshake, Header),
    Ready(Stream),
    Waiting(Stream, Pending),
    Failed,
}
pub struct Client {
    cache: Option<Arc<Mutex<Vec<Stream>>>>,
    state: State,
}
impl Client {
    /// Create a fresh, unpooled hybrid PQ (`SecP384r1MLKEM1024`, `passhkey/import/1`)
    /// client channel for key import.
    pub fn new_import(pairing: Id, psk: &PairingPsk) -> Result<Self> {
        ensure_non_zero_psk(psk)?;
        Ok(Self {
            cache: None,
            state: State::Start(Start {
                binding: Binding {
                    pairing,
                    id: random_bytes()?,
                    scope: scope(pairing, psk),
                    hybrid: true,
                },
                psk: psk.clone(),
            }),
        })
    }

    pub fn is_hybrid(&self) -> bool {
        match &self.state {
            State::Start(s) => s.binding.hybrid,
            State::Hello(h, _) => h.binding.hybrid,
            State::Ready(s) | State::Waiting(s, _) => s.binding.hybrid,
            State::Failed => false,
        }
    }

    /// Return the next flight and expected reply handle, or None once the
    /// server has proved its identity. Routing-header mismatches return a
    /// [`RejectedFlight`] without consuming the handshake; other errors consume it.
    pub fn handshake(
        &mut self,
        response: Option<&PasshkeyEnvelope>,
    ) -> Result<Option<(PasshkeyEnvelope, Id)>> {
        if let (State::Hello(_, header), Some(env)) = (&self.state, response)
            && let Err(err) = header.check(env)
        {
            return Err(RejectedFlight(err.to_string()).into());
        }
        match (std::mem::replace(&mut self.state, State::Failed), response) {
            (State::Ready(s), None) => {
                self.state = State::Ready(s);
                Ok(None)
            }
            (State::Start(start), None) => {
                let handle = random_bytes()?;
                let timestamp = unix_now();
                let mut tls = Tls::new(
                    &start.psk,
                    &start.binding.id,
                    &handle,
                    timestamp,
                    start.binding.hybrid,
                    false,
                )?;
                let header = Header {
                    kind: HeaderKind::Hello {
                        hybrid: start.binding.hybrid,
                        timestamp,
                    },
                    id: start.binding.id,
                    handle,
                };
                let env = header.packet(start.binding.pairing, tls.start()?);
                self.state = State::Hello(
                    Handshake {
                        binding: start.binding,
                        tls,
                    },
                    header,
                );
                Ok(Some((env, header.handle)))
            }
            (State::Hello(mut h, _), Some(env)) => {
                h.tls.input(&env.ciphertext)?;
                h.tls.finish()?;
                let mac_key = export_flight_mac_key(&h.tls, &h.binding)?;
                let now = Stamp::now();
                self.state = State::Ready(Stream {
                    binding: h.binding,
                    tls: h.tls,
                    mac_key,
                    seq: 0,
                    awaiting_finished: false,
                    authenticated: now,
                    touched: now,
                });
                Ok(None)
            }
            _ => bail!("unexpected TLS handshake state"),
        }
    }

    pub fn request(
        &mut self,
        request_id: Id,
        expires_at: u64,
        payload: InnerPayload,
    ) -> Result<(PasshkeyEnvelope, Id)> {
        let State::Ready(mut s) = std::mem::replace(&mut self.state, State::Failed) else {
            bail!("channel not ready")
        };
        ensure!(s.live(), "channel expired");
        let expected = expected_response(&payload)?;
        let header = Header {
            kind: HeaderKind::Data { seq: s.seq },
            id: s.binding.id,
            handle: random_bytes()?,
        };
        let bytes = s.send(&InnerEnvelope {
            msg_type: message_type(&payload),
            pairing_id: s.binding.pairing,
            msg_id: random_bytes()?,
            request_id,
            created_at: unix_now(),
            expires_at,
            reply_handle: Some(header.handle),
            req_digest: None,
            payload,
        })?;
        let env = header.sealed_packet(
            s.binding.pairing,
            &s.mac_key,
            DIR_CLIENT,
            s.binding.hybrid,
            bytes,
        );
        self.state = State::Waiting(
            s,
            Pending {
                header,
                request: request_id,
                expires: expires_at,
                digest: env.digest_sha512(),
                expected,
            },
        );
        Ok((env, header.handle))
    }

    pub fn response(
        &mut self,
        env: &PasshkeyEnvelope,
    ) -> std::result::Result<InnerPayload, ResponseError> {
        // Validate routing and outer flight MAC before transitioning to Failed
        // so an unauthenticated packet on one transport cannot abort a healthy
        // concurrent leg on another transport or suppress cancellation.
        let tls_bytes = {
            let State::Waiting(s, p) = &self.state else {
                self.state = State::Failed;
                return Err(ResponseError::Fatal(anyhow::anyhow!(
                    "no outstanding operation"
                )));
            };
            p.header
                .check(env)
                .map_err(|e| RejectedFlight(e.to_string()))?;
            open_flight(&s.mac_key, DIR_SERVER, s.binding.hybrid, env)
                .map_err(|e| RejectedFlight(e.to_string()))?
        };
        let State::Waiting(mut s, p) = std::mem::replace(&mut self.state, State::Failed) else {
            unreachable!()
        };
        let inner = s.receive(tls_bytes)?;
        if !(inner.request_id == p.request
            && inner.msg_type == p.expected
            && inner.reply_handle.is_none()
            && inner.expires_at == p.expires
            && inner.req_digest.as_deref() == Some(&p.digest[..]))
        {
            return Err(anyhow::anyhow!("response does not match operation").into());
        }
        p.check(&inner.payload)?;
        s.seq = s.seq.checked_add(1).context("sequence exhausted")?;
        self.state = State::Ready(s);
        Ok(inner.payload)
    }

    pub fn cancel(&mut self, reason: String) -> Result<PasshkeyEnvelope> {
        let State::Waiting(mut s, p) = std::mem::replace(&mut self.state, State::Failed) else {
            bail!("no outstanding operation")
        };
        let now = unix_now();
        let bytes = s.send(&InnerEnvelope {
            msg_type: MsgType::CancelRequest,
            pairing_id: s.binding.pairing,
            msg_id: random_bytes()?,
            request_id: p.request,
            created_at: now,
            expires_at: now + 60,
            reply_handle: None,
            req_digest: Some(p.digest.to_vec()),
            payload: InnerPayload::CancelRequest(CancelRequestPayload {
                target_request_id: p.request,
                reason,
            }),
        })?;
        let h = Header {
            kind: HeaderKind::Data {
                seq: s.seq.checked_add(1).context("sequence exhausted")?,
            },
            id: p.header.id,
            handle: random_bytes()?,
        };
        Ok(h.sealed_packet(
            s.binding.pairing,
            &s.mac_key,
            DIR_CLIENT,
            s.binding.hybrid,
            bytes,
        ))
    }
}
