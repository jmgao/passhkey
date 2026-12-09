use super::*;
use std::{cmp::Reverse, collections::HashMap};

pub const MAX_LIVE: usize = 64;
pub const MAX_LIVE_PER_PAIRING: usize = 16;
pub const MAX_PENDING: usize = 32;
pub const MAX_PENDING_PER_TRANSPORT: usize = 16;
pub const MAX_PENDING_PER_PAIRING_TRANSPORT: usize = 8;
const MAX_SEEN_HELLOS: usize = 1024;
const MAX_SEEN_HELLOS_PER_PAIRING: usize = 256;
const HANDSHAKE_TTL: Duration = Duration::from_secs(45);

/// Arrival transport used to isolate incomplete-handshake (`MAX_PENDING`) quotas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChannelTransport {
    Ble,
    Relay,
}

struct Active {
    stream: Stream,
    transport: ChannelTransport,
    order: u64,
    hello: Option<Cached>,
    reply: Option<(u64, Cached)>,
    pending: Option<Pending>,
    // A cancellation racing the request on another path may arrive first.
    // Hold at most one authenticated flight until TLS can process it in order.
    ahead: Option<PasshkeyEnvelope>,
}

impl Active {
    fn has_unexpired_reply(&self, now_unix: u64) -> bool {
        self.reply.as_ref().is_some_and(|(exp, _)| *exp >= now_unix)
    }
}

type Slot = (Id, Id);
struct Cached {
    digest: [u8; 64],
    reply: PasshkeyEnvelope,
}

#[derive(Default)]
pub struct Server {
    active: HashMap<Slot, Active>,
    /// Authenticated `(pairing, channel_id) -> timestamp + MAX_CLOCK_SKEW_SECS`
    /// so evicted or expired `HELLO`s cannot be replayed within the skew window.
    seen_hellos: HashMap<Slot, u64>,
    next_order: u64,
}

pub enum Arrival {
    Reply(PasshkeyEnvelope),
    Duplicate,
    Request {
        inner: Box<InnerEnvelope>,
        /// `true` iff this channel negotiated `passhkey/import/1` with `SecP384r1MLKEM1024`.
        hybrid: bool,
    },
}

impl Server {
    pub fn retain(&mut self, keep: impl Fn(Id) -> bool) {
        self.retain_at(Stamp::now(), keep);
    }

    fn retain_at(&mut self, now: Stamp, keep: impl Fn(Id) -> bool) {
        // Keep replay-filter entries across `keep` drops until their freshness
        // window closes so a retained/re-checked `HELLO` cannot be replayed.
        self.seen_hellos.retain(|_, &mut exp| exp >= now.unix);
        self.active.retain(|(p, _), a| {
            if now.elapsed_since(a.stream.authenticated) >= HANDSHAKE_TTL {
                if a.stream.awaiting_finished {
                    return false;
                }
                a.hello = None;
            }
            if a.reply
                .as_ref()
                .is_some_and(|(expires, _)| *expires < now.unix)
            {
                a.reply = None;
            }
            keep(*p)
                && a.stream.live_at(now)
                && a.pending.as_ref().is_none_or(|p| p.expires >= now.unix)
        });
    }

    fn evict_pending(&mut self, pairing: Id, transport: ChannelTransport) {
        while self
            .active
            .iter()
            .filter(|((p, _), a)| {
                a.stream.awaiting_finished && *p == pairing && a.transport == transport
            })
            .count()
            >= MAX_PENDING_PER_PAIRING_TRANSPORT
        {
            let Some(oldest) = self
                .active
                .iter()
                .filter(|((p, _), a)| {
                    a.stream.awaiting_finished && *p == pairing && a.transport == transport
                })
                .min_by_key(|(_, a)| (a.stream.touched.mono, a.order))
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.active.remove(&oldest);
        }
        while self
            .active
            .values()
            .filter(|a| a.stream.awaiting_finished && a.transport == transport)
            .count()
            >= MAX_PENDING_PER_TRANSPORT
        {
            let mut per_pairing: HashMap<Id, usize> = HashMap::new();
            for ((p, _), a) in &self.active {
                if a.stream.awaiting_finished && a.transport == transport {
                    *per_pairing.entry(*p).or_default() += 1;
                }
            }
            let Some(victim) = self
                .active
                .iter()
                .filter(|(_, a)| a.stream.awaiting_finished && a.transport == transport)
                .min_by_key(|((p, _), a)| (Reverse(per_pairing[p]), a.stream.touched.mono, a.order))
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.active.remove(&victim);
        }
        while self
            .active
            .values()
            .filter(|a| a.stream.awaiting_finished)
            .count()
            >= MAX_PENDING
        {
            let mut per_transport: HashMap<ChannelTransport, usize> = HashMap::new();
            let mut per_pairing: HashMap<Id, usize> = HashMap::new();
            for ((p, _), a) in &self.active {
                if a.stream.awaiting_finished {
                    *per_transport.entry(a.transport).or_default() += 1;
                    *per_pairing.entry(*p).or_default() += 1;
                }
            }
            let Some(victim) = self
                .active
                .iter()
                .filter(|(_, a)| a.stream.awaiting_finished)
                .min_by_key(|((p, _), a)| {
                    (
                        Reverse(per_transport[&a.transport]),
                        Reverse(per_pairing[p]),
                        a.stream.touched.mono,
                        a.order,
                    )
                })
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.active.remove(&victim);
        }
    }

    fn evict_live(&mut self, pairing: Id, now_unix: u64) -> Result<()> {
        while self
            .active
            .iter()
            .filter(|((p, _), s)| !s.stream.awaiting_finished && *p == pairing)
            .count()
            >= MAX_LIVE_PER_PAIRING
        {
            let victim = self
                .active
                .iter()
                .filter(|((p, _), s)| {
                    !s.stream.awaiting_finished && *p == pairing && s.pending.is_none()
                })
                .min_by_key(|(_, s)| {
                    (
                        s.has_unexpired_reply(now_unix),
                        s.stream.touched.mono,
                        s.order,
                    )
                })
                .map(|(k, _)| *k)
                .context("phone busy")?;
            self.active.remove(&victim);
        }
        while self
            .active
            .values()
            .filter(|s| !s.stream.awaiting_finished)
            .count()
            >= MAX_LIVE
        {
            let victim = self
                .active
                .iter()
                .filter(|(_, s)| !s.stream.awaiting_finished && s.pending.is_none())
                .min_by_key(|((p, _), s)| {
                    (
                        *p != pairing,
                        s.has_unexpired_reply(now_unix),
                        s.stream.touched.mono,
                        s.order,
                    )
                })
                .map(|(k, _)| *k)
                .context("phone busy")?;
            self.active.remove(&victim);
        }
        Ok(())
    }

    /// Consume one complete reassembled flight. Only `Arrival::Request` may enter
    /// the durable replay tracker and authorization path. No partial dispatch.
    pub fn receive(
        &mut self,
        env: &PasshkeyEnvelope,
        psk: &PairingPsk,
        transport: ChannelTransport,
    ) -> Result<Arrival> {
        self.receive_at(env, psk, transport, Stamp::now())
    }

    fn receive_at(
        &mut self,
        env: &PasshkeyEnvelope,
        psk: &PairingPsk,
        transport: ChannelTransport,
        now: Stamp,
    ) -> Result<Arrival> {
        let header = Header::parse(env)?;
        let pairing = env.header.route_handle;
        let slot = (pairing, header.id);
        let digest = env.digest_sha512();
        self.retain_at(now, |_| true);
        let scope = scope(pairing, psk);
        if let Some(a) = self.active.get(&slot) {
            ensure!(a.stream.binding.scope == scope, "pairing changed");
            let cached = if header.is_hello() {
                a.hello.as_ref()
            } else {
                a.reply.as_ref().map(|(_, c)| c)
            };
            if let Some(c) = cached.filter(|c| c.digest == digest) {
                return Ok(Arrival::Reply(c.reply.clone()));
            }
        }
        if let HeaderKind::Hello { hybrid, timestamp } = header.kind {
            ensure!(!self.active.contains_key(&slot), "reused channel ID");
            // Check freshness and replay filter before allocating or running OpenSSL.
            ensure!(
                timestamp.abs_diff(now.unix) <= MAX_CLOCK_SKEW_SECS,
                "stale TLS handshake"
            );
            ensure!(!self.seen_hellos.contains_key(&slot), "replayed channel ID");
            let pairing_seen = self
                .seen_hellos
                .keys()
                .filter(|(p, _)| *p == pairing)
                .count();
            ensure!(
                pairing_seen < MAX_SEEN_HELLOS_PER_PAIRING
                    && self.seen_hellos.len() < MAX_SEEN_HELLOS,
                "too many recent TLS handshakes"
            );
            let mut tls = Tls::new(psk, &header.id, &header.handle, timestamp, hybrid, true)?;
            tls.input(&env.ciphertext)?;
            let reply = header.reply(tls.start()?);
            let binding = Binding {
                pairing,
                id: header.id,
                scope,
                hybrid,
            };
            let mac_key = export_flight_mac_key(&tls, &binding)?;
            // Record in the replay filter only after the PSK binder succeeded so
            // unauthenticated spoofed HELLOs cannot block a legitimate channel ID.
            self.seen_hellos
                .insert(slot, timestamp.saturating_add(MAX_CLOCK_SKEW_SECS));
            self.evict_pending(pairing, transport);
            self.next_order = self.next_order.wrapping_add(1);
            let order = self.next_order;
            self.active.insert(
                slot,
                Active {
                    stream: Stream {
                        binding,
                        tls,
                        mac_key,
                        seq: 0,
                        awaiting_finished: true,
                        authenticated: now,
                        touched: now,
                    },
                    transport,
                    order,
                    hello: Some(Cached {
                        digest,
                        reply: reply.clone(),
                    }),
                    reply: None,
                    pending: None,
                    ahead: None,
                },
            );
            return Ok(Arrival::Reply(reply));
        }

        let HeaderKind::Data { seq } = header.kind else {
            unreachable!()
        };
        let a = self.active.get_mut(&slot).context("unknown TLS channel")?;
        // Authenticate the outer flight MAC in constant time before buffering
        // ahead flights, removing channel state, or feeding bytes into OpenSSL.
        let tls_bytes = open_flight(&a.stream.mac_key, DIR_CLIENT, a.stream.binding.hybrid, env)?;
        if a.pending.is_none() && a.stream.seq.checked_add(1) == Some(seq) {
            a.ahead.get_or_insert_with(|| env.clone());
            return Ok(Arrival::Duplicate);
        }
        if seq < a.stream.seq {
            return Ok(Arrival::Duplicate);
        }
        ensure!(seq == a.stream.seq, "TLS sequence gap");
        let mut a = self.active.remove(&slot).unwrap();
        let opening = a.stream.awaiting_finished;
        let hybrid = a.stream.binding.hybrid;
        let inner = a.stream.receive_at(tls_bytes, now)?;
        ensure!(
            message_type(&inner.payload) == inner.msg_type,
            "unexpected payload"
        );
        if let InnerPayload::CancelRequest(cancel) = &inner.payload {
            let p = a.pending.context("nothing to cancel")?;
            ensure!(
                inner.request_id == p.request
                    && cancel.target_request_id == p.request
                    && inner.req_digest.as_deref() == Some(&p.digest[..])
                    && inner.reply_handle.is_none(),
                "wrong cancellation"
            );
            return Ok(Arrival::Request {
                inner: Box::new(inner),
                hybrid,
            });
        }
        ensure!(
            a.pending.is_none()
                && inner.reply_handle == Some(header.handle)
                && inner.req_digest.is_none(),
            "invalid channel request"
        );
        a.pending = Some(Pending {
            header,
            digest,
            expected: expected_response(&inner.payload)?,
            expires: inner.expires_at,
            request: inner.request_id,
        });
        a.stream.seq = a.stream.seq.checked_add(1).context("sequence exhausted")?;
        // Only a fully authenticated first request may evict an idle stream.
        if opening {
            self.evict_live(pairing, now.unix)?;
        }
        let ahead = a.ahead.take();
        self.active.insert(slot, a);
        if let Some(cancel) = ahead {
            // No application dispatch until the following record has
            // authenticated as a cancellation for this exact request.
            return self.receive_at(&cancel, psk, transport, now);
        }
        Ok(Arrival::Request {
            inner: Box::new(inner),
            hybrid,
        })
    }

    /// Release an unanswered pending request and its channel slot without
    /// replying. No-op if the request was already answered or removed.
    pub fn discard(&mut self, digest: [u8; 64]) -> bool {
        let Some(slot) = self
            .active
            .iter()
            .find(|(_, a)| a.pending.as_ref().is_some_and(|p| p.digest == digest))
            .map(|(k, _)| *k)
        else {
            return false;
        };
        self.active.remove(&slot).is_some()
    }

    pub fn respond(&mut self, digest: [u8; 64], payload: InnerPayload) -> Result<PasshkeyEnvelope> {
        let slot = self
            .active
            .iter()
            .find(|(_, a)| a.pending.as_ref().is_some_and(|p| p.digest == digest))
            .map(|(k, _)| *k)
            .context("request no longer active")?;
        let mut a = self.active.remove(&slot).unwrap();
        let p = a.pending.take().unwrap();
        let now = Stamp::now();
        ensure!(
            now.unix <= p.expires && a.stream.live_at(now),
            "request expired"
        );
        p.check(&payload)?;
        let bytes = a.stream.send(&InnerEnvelope {
            msg_type: p.expected,
            pairing_id: slot.0,
            msg_id: random_bytes()?,
            request_id: p.request,
            created_at: now.unix,
            expires_at: p.expires,
            reply_handle: None,
            req_digest: Some(digest.to_vec()),
            payload,
        })?;
        let reply = p
            .header
            .sealed_reply(&a.stream.mac_key, a.stream.binding.hybrid, bytes);
        a.stream.touched = Stamp::now();
        a.reply = Some((
            p.expires,
            Cached {
                digest,
                reply: reply.clone(),
            },
        ));
        self.active.insert(slot, a);
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::KeySyncPayload;
    use std::time::Instant;

    fn open() -> Result<(Server, Client, PairingPsk)> {
        let psk = PairingPsk::from_bytes(random_bytes()?);
        let mut server = Server::default();
        let mut client = ClientPool::default().checkout([1; 16], &psk)?;
        let (hello, _) = client.handshake(None)?.unwrap();
        let Arrival::Reply(reply) = server.receive(&hello, &psk, ChannelTransport::Ble)? else {
            panic!("missing server flight");
        };
        assert!(client.handshake(Some(&reply))?.is_none());
        Ok((server, client, psk))
    }

    #[test]
    fn invalid_authenticated_ahead_flight_prevents_dispatch() -> Result<()> {
        let (mut server, mut client, psk) = open()?;
        let (request, _) = client.request(
            [2; 16],
            unix_now() + 600,
            InnerPayload::KeySyncRequest { page: 0 },
        )?;
        let mut header = Header::parse(&request)?;
        header.kind = HeaderKind::Data { seq: 1 };
        let active = &server.active[&([1; 16], header.id)];
        let ahead =
            header.sealed_packet([1; 16], &active.stream.mac_key, DIR_CLIENT, false, vec![0]);
        assert!(matches!(
            server.receive(&ahead, &psk, ChannelTransport::Ble)?,
            Arrival::Duplicate
        ));
        assert!(
            server
                .receive(&request, &psk, ChannelTransport::Ble)
                .is_err()
        );
        assert!(server.active.is_empty());
        Ok(())
    }

    #[test]
    fn authenticated_corrupt_reply_is_fatal_while_bad_mac_preserves_client() -> Result<()> {
        let (mut server, mut client, psk) = open()?;
        let (request, _) = client.request(
            [2; 16],
            unix_now() + 60,
            InnerPayload::KeySyncRequest { page: 0 },
        )?;
        assert!(matches!(
            server.receive(&request, &psk, ChannelTransport::Relay)?,
            Arrival::Request { hybrid: false, .. }
        ));
        let payload = InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?);
        let reply = server.respond(request.digest_sha512(), payload.clone())?;

        // Bad MAC is rejected pre-TLS and leaves the client waiting.
        let mut bad_mac = reply.clone();
        bad_mac.ciphertext = vec![0xaa; 33];
        let err = client.response(&bad_mac).unwrap_err();
        assert!(err.is_rejected_flight());
        assert!(is_rejected_flight(
            &anyhow::Error::from(err).context("wrap")
        ));

        // Valid MAC over invalid TLS payload is fatal and transitions client to Failed.
        let header = Header::parse(&request)?;
        let mac_key = server.active[&([1; 16], header.id)].stream.mac_key.clone();
        let bad_tls = header.sealed_reply(&mac_key, false, vec![0x17, 0x03, 0x03, 0x00, 0x01, 0]);
        let err = client.response(&bad_tls).unwrap_err();
        assert!(!err.is_rejected_flight());
        assert!(!client.response(&reply).unwrap_err().is_rejected_flight());
        Ok(())
    }

    #[test]
    fn data_reply_outlives_hello_but_not_request() -> Result<()> {
        let (mut server, mut client, psk) = open()?;
        let (request, _) = client.request(
            [2; 16],
            unix_now() + 600,
            InnerPayload::KeySyncRequest { page: 0 },
        )?;
        assert!(matches!(
            server.receive(&request, &psk, ChannelTransport::Ble)?,
            Arrival::Request { .. }
        ));
        let payload = InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?);
        let reply = server.respond(request.digest_sha512(), payload.clone())?;
        let slot = ([1; 16], Header::parse(&request)?.id);
        let active = server.active.get_mut(&slot).unwrap();
        active.stream.authenticated.mono -= HANDSHAKE_TTL;
        active.stream.touched.mono -= HANDSHAKE_TTL;
        assert!(matches!(
            server.receive(&request, &psk, ChannelTransport::Ble)?,
            Arrival::Reply(r) if r == reply
        ));
        assert!(server.active[&slot].hello.is_none());
        assert_eq!(client.response(&reply)?, payload);

        server
            .active
            .get_mut(&slot)
            .unwrap()
            .reply
            .as_mut()
            .unwrap()
            .0 = unix_now() - 1;
        assert!(matches!(
            server.receive(&request, &psk, ChannelTransport::Ble)?,
            Arrival::Duplicate
        ));
        Ok(())
    }

    #[test]
    fn deadlines_expire_across_wall_clock_suspend_and_hello_freshness_enforced() -> Result<()> {
        let psk = PairingPsk::from_bytes(random_bytes()?);
        let mut server = Server::default();
        let mut client = ClientPool::default().checkout([1; 16], &psk)?;
        let (hello, _) = client.handshake(None)?.unwrap();
        let HeaderKind::Hello { timestamp, .. } = Header::parse(&hello)?.kind else {
            unreachable!()
        };
        let mono = Instant::now();

        // Outside ±MAX_CLOCK_SKEW_SECS rejected before touching OpenSSL or seen_hellos.
        assert!(
            server
                .receive_at(
                    &hello,
                    &psk,
                    ChannelTransport::Ble,
                    Stamp::at(mono, timestamp + MAX_CLOCK_SKEW_SECS + 1),
                )
                .is_err()
        );
        assert!(
            server
                .receive_at(
                    &hello,
                    &psk,
                    ChannelTransport::Ble,
                    Stamp::at(mono, timestamp - MAX_CLOCK_SKEW_SECS - 1),
                )
                .is_err()
        );
        assert!(server.seen_hellos.is_empty());

        // Accepted inside window; exact retransmit works while pending.
        let Arrival::Reply(reply) = server.receive_at(
            &hello,
            &psk,
            ChannelTransport::Ble,
            Stamp::at(mono, timestamp),
        )?
        else {
            panic!("expected reply");
        };
        assert!(matches!(
            server.receive_at(
                &hello,
                &psk,
                ChannelTransport::Relay,
                Stamp::at(mono, timestamp + 10),
            )?,
            Arrival::Reply(r) if r == reply
        ));

        // Simulated suspend: mono stays constant, wall clock advances past HANDSHAKE_TTL (45 s).
        server.retain_at(Stamp::at(mono, timestamp + HANDSHAKE_TTL.as_secs()), |_| {
            true
        });
        assert!(server.active.is_empty());
        // Still within ±60 s, so replay filter must reject replayed HELLO!
        assert!(
            server
                .receive_at(
                    &hello,
                    &psk,
                    ChannelTransport::Ble,
                    Stamp::at(mono, timestamp + 50),
                )
                .is_err()
        );
        // Past timestamp + 60 s, seen_hellos is pruned and freshness rejects it.
        server.retain_at(Stamp::at(mono, timestamp + MAX_CLOCK_SKEW_SECS + 1), |_| {
            true
        });
        assert!(server.seen_hellos.is_empty());

        // Live channel expires on IDLE and MAX_AUTH_AGE when only wall clock advances.
        let (mut server, mut client, psk) = open()?;
        let (req, _) = client.request(
            [9; 16],
            unix_now() + 60,
            InnerPayload::KeySyncRequest { page: 0 },
        )?;
        assert!(matches!(
            server.receive(&req, &psk, ChannelTransport::Ble)?,
            Arrival::Request { .. }
        ));
        server.respond(
            req.digest_sha512(),
            InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?),
        )?;
        let slot = ([1; 16], Header::parse(&req)?.id);
        let base = server.active[&slot].stream.touched;
        server.retain_at(Stamp::at(base.mono, base.unix + IDLE.as_secs()), |_| true);
        assert!(server.active.is_empty());

        let (mut server, mut client, psk) = open()?;
        let (req, _) = client.request(
            [10; 16],
            unix_now() + 60,
            InnerPayload::KeySyncRequest { page: 0 },
        )?;
        server.receive(&req, &psk, ChannelTransport::Ble)?;
        server.respond(
            req.digest_sha512(),
            InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?),
        )?;
        let slot = ([1; 16], Header::parse(&req)?.id);
        let auth = server.active[&slot].stream.authenticated;
        let later_unix = auth.unix + MAX_AUTH_AGE.as_secs();
        server.active.get_mut(&slot).unwrap().stream.touched = Stamp::at(auth.mono, later_unix);
        server.retain_at(Stamp::at(auth.mono, later_unix), |_| true);
        assert!(server.active.is_empty());
        Ok(())
    }

    #[test]
    fn live_eviction_prefers_same_pairing_and_no_unexpired_reply() -> Result<()> {
        let mut server = Server::default();
        let psk_a = PairingPsk::from_bytes([0x11; 48]);
        let psk_b = PairingPsk::from_bytes([0x22; 48]);
        let open_idle = |server: &mut Server,
                         pairing: Id,
                         psk: &PairingPsk,
                         n: u8,
                         reply_ttl: u64|
         -> Result<(PasshkeyEnvelope, Id)> {
            let mut c = ClientPool::default().checkout(pairing, psk)?;
            let (h, _) = c.handshake(None)?.unwrap();
            let Arrival::Reply(r) = server.receive(&h, psk, ChannelTransport::Ble)? else {
                panic!()
            };
            c.handshake(Some(&r))?;
            let (req, _) = c.request(
                [n; 16],
                unix_now() + reply_ttl,
                InnerPayload::KeySyncRequest { page: 0 },
            )?;
            server.receive(&req, psk, ChannelTransport::Ble)?;
            server.respond(
                req.digest_sha512(),
                InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?),
            )?;
            Ok((req.clone(), Header::parse(&req)?.id))
        };

        // Fill pairing A to MAX_LIVE_PER_PAIRING; make slot 0 have an unexpired reply
        // and slot 5 (newer!) have no cached reply.
        let mut ids = Vec::new();
        for i in 0..MAX_LIVE_PER_PAIRING as u8 {
            let (_, id) = open_idle(&mut server, [1; 16], &psk_a, i + 1, 300)?;
            ids.push(id);
        }
        server.active.get_mut(&([1; 16], ids[5])).unwrap().reply = None;
        let (_, b_id) = open_idle(&mut server, [2; 16], &psk_b, 1, 300)?;

        // Opening one more channel on A must evict ids[5] (no reply), not ids[0] or B.
        let _ = open_idle(&mut server, [1; 16], &psk_a, 99, 300)?;
        assert!(!server.active.contains_key(&([1; 16], ids[5])));
        assert!(server.active.contains_key(&([1; 16], ids[0])));
        assert!(server.active.contains_key(&([2; 16], b_id)));
        Ok(())
    }

    #[test]
    fn check_payload_size_matches_worst_case_inner_envelope() {
        let small = InnerPayload::KeySyncRequest { page: 0 };
        assert!(check_payload_size(&small).is_ok());

        let base = InnerEnvelope {
            msg_type: MsgType::SignResponse,
            pairing_id: [0xff; 16],
            msg_id: [0xff; 16],
            request_id: [0xff; 16],
            created_at: u64::MAX,
            expires_at: u64::MAX,
            reply_handle: None,
            req_digest: Some(vec![0xff; 64]),
            payload: InnerPayload::SignResponse(crate::types::SignResponsePayload::Denied {
                reason: String::new(),
            }),
        };
        let overhead = serde_json::to_vec(&base).unwrap().len();
        let exact = InnerPayload::SignResponse(crate::types::SignResponsePayload::Denied {
            reason: "a".repeat(MAX_BODY - overhead),
        });
        assert!(check_payload_size(&exact).is_ok());
        let over = InnerPayload::SignResponse(crate::types::SignResponsePayload::Denied {
            reason: "a".repeat(MAX_BODY - overhead + 1),
        });
        assert!(check_payload_size(&over).is_err());
    }
}
