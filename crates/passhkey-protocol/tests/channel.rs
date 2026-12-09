use anyhow::Result;
use passhkey_protocol::{
    channel::{
        Arrival, ChannelTransport, Client, ClientPool, MAX_LIVE_PER_PAIRING,
        MAX_PENDING_PER_PAIRING_TRANSPORT, MAX_PENDING_PER_TRANSPORT, ResponseError, Server,
        is_handshake, is_rejected_flight,
    },
    envelope::PasshkeyEnvelope,
    pairing::PairingPsk,
    types::{InnerPayload, KeySyncPayload},
    unix_now,
};

struct Pair {
    psk: PairingPsk,
    pool: ClientPool,
    server: Server,
}
impl Pair {
    fn new() -> Result<Self> {
        Ok(Self {
            psk: PairingPsk::from_bytes(passhkey_crypto::random_bytes()?),
            pool: ClientPool::default(),
            server: Server::default(),
        })
    }
    fn receive(&mut self, packet: &PasshkeyEnvelope) -> Result<Arrival> {
        self.server
            .receive(packet, &self.psk, ChannelTransport::Ble)
    }
    fn open(&mut self) -> Result<(Client, usize)> {
        let mut c = self.pool.checkout([42; 16], &self.psk)?;
        let mut reply = None;
        let mut bytes = 0;
        while let Some((p, handle)) = c.handshake(reply.as_ref())? {
            assert_eq!(bytes, 0, "more than one handshake round trip");
            let wire = p.to_bytes();
            let p = PasshkeyEnvelope::from_bytes(&wire)?;
            let Arrival::Reply(r) = self.receive(&p)? else {
                panic!()
            };
            assert_eq!(r.header.route_handle, handle);
            assert!(matches!(self.receive(&p)?, Arrival::Reply(dup) if dup == r));
            bytes += wire.len() + r.to_bytes().len();
            reply = Some(PasshkeyEnvelope::from_bytes(&r.to_bytes())?);
        }
        Ok((c, bytes))
    }
}

#[test]
fn psk_cold_warm_restart_and_duplicate_delivery() -> Result<()> {
    let mut pair = Pair::new()?;
    let (mut client, full) = pair.open()?;
    assert!(full < 1000);
    let (req, _) = client.request(
        [7; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    let Arrival::Request { inner, hybrid } = pair.receive(&req)? else {
        panic!()
    };
    assert!(!hybrid);
    assert_eq!(inner.request_id, [7; 16]);
    assert!(matches!(pair.receive(&req)?, Arrival::Duplicate));
    let payload = InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?);
    let resp = pair.server.respond(req.digest_sha512(), payload.clone())?;
    assert!(matches!(pair.receive(&req)?, Arrival::Reply(dup) if dup == resp));
    assert_eq!(client.response(&resp)?, payload);
    pair.pool.checkin(client);
    let (mut warm, n) = pair.open()?;
    assert_eq!(n, 0);
    let (next, _) = warm.request(
        [8; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 1 },
    )?;
    assert!(matches!(pair.receive(&next)?, Arrival::Request { .. }));
    assert!(warm.response(&resp).unwrap_err().is_rejected_flight());
    // Client Finished is sent in the first DATA flight, never another RTT.
    assert_eq!(req.to_bytes().len() - next.to_bytes().len(), 80);
    pair.server = Server::default();
    pair.pool = ClientPool::default();
    assert!(pair.receive(&next).is_err());
    let (mut fresh, cold) = pair.open()?;
    assert_eq!(cold, full);
    let (again, _) = fresh.request(
        [9; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    assert!(matches!(pair.receive(&again)?, Arrival::Request { .. }));
    println!(
        "PSK framed cold sync={} warm={} hello exchange={full}",
        full + req.to_bytes().len() + resp.to_bytes().len(),
        next.to_bytes().len() + resp.to_bytes().len()
    );
    Ok(())
}

#[test]
fn cancellation_overtaking_request_suppresses_dispatch() -> Result<()> {
    let mut pair = Pair::new()?;
    let (mut client, _) = pair.open()?;
    let (request, _) = client.request(
        [7; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    let cancel = client.cancel("disconnected".into())?;
    let (channel, seq) = passhkey_protocol::channel::data_route(&request).unwrap();
    assert_eq!(
        passhkey_protocol::channel::data_route(&cancel),
        Some((channel, seq + 1))
    );
    assert!(matches!(pair.receive(&cancel)?, Arrival::Duplicate));
    let Arrival::Request { inner, .. } = pair.receive(&request)? else {
        panic!()
    };
    assert!(matches!(inner.payload, InnerPayload::CancelRequest(_)));
    assert!(pair.receive(&request).is_err());
    Ok(())
}

#[test]
fn wrong_psk_and_revocation_have_no_fallback() -> Result<()> {
    let mut pair = Pair::new()?;
    let mut c = pair.pool.checkout([42; 16], &pair.psk)?;
    let (hello, _) = c.handshake(None)?.unwrap();
    let nonce = &hello.header.encapsulation[1..17];
    assert!(hello.ciphertext.windows(16).any(|v| v == nonce));
    assert!(!hello.ciphertext.windows(16).any(|v| v == [42; 16]));
    let wrong = PairingPsk::from_bytes([7; 48]);
    assert!(
        pair.server
            .receive(&hello, &wrong, ChannelTransport::Ble)
            .is_err()
    );
    let Arrival::Reply(reply) = pair.receive(&hello)? else {
        panic!()
    };
    assert!(
        pair.server
            .receive(&hello, &wrong, ChannelTransport::Ble)
            .is_err()
    );
    assert!(c.handshake(Some(&reply))?.is_none());
    let (req, _) = c.request(
        [1; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    pair.server.retain(|_| false);
    assert!(pair.receive(&req).is_err());
    // The same server rejects replaying an evicted/revoked ClientHello within the freshness window.
    assert!(pair.receive(&hello).is_err());
    // After a full restart, replaying a valid ClientHello elicits a fresh server ephemeral key.
    let mut restarted = Server::default();
    let Arrival::Reply(fresh) = restarted.receive(&hello, &pair.psk, ChannelTransport::Ble)? else {
        panic!()
    };
    assert_ne!(fresh.ciphertext, reply.ciphertext);
    assert!(
        restarted
            .receive(&req, &pair.psk, ChannelTransport::Ble)
            .is_err()
    );
    Ok(())
}

#[test]
fn changing_the_psk_invalidates_cached_channels_even_for_the_same_route() -> Result<()> {
    let mut pair = Pair::new()?;
    let (mut c, _) = pair.open()?;
    let (request, _) = c.request(
        [2; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    assert!(matches!(pair.receive(&request)?, Arrival::Request { .. }));
    let reply = pair.server.respond(
        request.digest_sha512(),
        InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?),
    )?;
    c.response(&reply)?;
    pair.pool.checkin(c);
    pair.psk = PairingPsk::from_bytes([3; 48]);
    assert!(
        pair.receive(&request).is_err(),
        "cached ciphertext from old PSK"
    );
    let (_, bytes) = pair.open()?;
    assert!(bytes > 0, "old idle channel was reused");
    assert!(
        pair.pool
            .checkout([42; 16], &PairingPsk::from_bytes([0; 48]))
            .is_err()
    );
    Ok(())
}

#[test]
fn first_data_requires_the_correct_finished() -> Result<()> {
    let mut pair = Pair::new()?;
    let (mut client, _) = pair.open()?;
    let (mut request, _) = client.request(
        [1; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    request.ciphertext.drain(..80);
    assert!(pair.receive(&request).is_err());
    Ok(())
}

#[test]
fn corruption_and_cancel() -> Result<()> {
    let mut pair = Pair::new()?;
    let (mut c, _) = pair.open()?;
    let (request, _) = c.request(
        [5; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 1 },
    )?;
    assert!(matches!(pair.receive(&request)?, Arrival::Request { .. }));
    let cancel = c.cancel("test".into())?;
    let Arrival::Request { inner, .. } = pair.receive(&cancel)? else {
        panic!()
    };
    assert!(matches!(inner.payload, InnerPayload::CancelRequest(_)));
    let (mut c, _) = pair.open()?;
    let (mut request, _) = c.request(
        [6; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 1 },
    )?;
    *request.ciphertext.last_mut().unwrap() ^= 1;
    assert!(pair.receive(&request).is_err());
    Ok(())
}

#[test]
fn hello_flood_evicts_oldest_pending_without_locking_out_new_or_live_channels() -> Result<()> {
    let mut pair = Pair::new()?;

    // Establish an already-authenticated live channel first.
    let (mut live, _) = pair.open()?;
    let (req0, _) = live.request(
        [1; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    assert!(matches!(pair.receive(&req0)?, Arrival::Request { .. }));
    let resp0 = pair.server.respond(
        req0.digest_sha512(),
        InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?),
    )?;
    live.response(&resp0)?;

    // Flood 24 incomplete HELLO handshakes (exceeding MAX_PENDING = 16).
    let mut first_hello_client = pair.pool.checkout([42; 16], &pair.psk)?;
    let (first_hello, _) = first_hello_client.handshake(None)?.unwrap();
    let Arrival::Reply(first_reply) = pair.receive(&first_hello)? else {
        panic!("expected handshake reply");
    };
    assert!(first_hello_client.handshake(Some(&first_reply))?.is_none());

    for _ in 0..23 {
        let mut c = pair.pool.checkout([42; 16], &pair.psk)?;
        let (hello, _) = c.handshake(None)?.unwrap();
        assert!(matches!(pair.receive(&hello)?, Arrival::Reply(_)));
    }

    // The oldest incomplete handshake was evicted so new handshakes are never locked out.
    let (evicted_req, _) = first_hello_client.request(
        [2; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    assert!(pair.receive(&evicted_req).is_err());

    // An invalid-PSK HELLO must fail before evicting a pending valid handshake.
    let (mut fresh_pending, _) = pair.open()?;
    let wrong_psk = PairingPsk::from_bytes([9; 48]);
    let mut bad_client = ClientPool::default().checkout([42; 16], &wrong_psk)?;
    let (bad_hello, _) = bad_client.handshake(None)?.unwrap();
    assert!(pair.receive(&bad_hello).is_err());

    // The fresh pending channel must still complete normally.
    let (fresh_req, _) = fresh_pending.request(
        [3; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    assert!(matches!(pair.receive(&fresh_req)?, Arrival::Request { .. }));
    let fresh_resp = pair.server.respond(
        fresh_req.digest_sha512(),
        InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?),
    )?;
    fresh_pending.response(&fresh_resp)?;

    // The pre-existing authenticated live channel must remain intact.
    let (req1, _) = live.request(
        [4; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 1 },
    )?;
    assert!(matches!(pair.receive(&req1)?, Arrival::Request { .. }));
    let resp1 = pair.server.respond(
        req1.digest_sha512(),
        InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 1)?),
    )?;
    live.response(&resp1)?;
    Ok(())
}

#[test]
fn spoofed_ahead_and_in_flight_data_cannot_poison_or_teardown_channel() -> Result<()> {
    let mut pair = Pair::new()?;
    let (mut client, _) = pair.open()?;
    let (request, _) = client.request(
        [10; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;

    // (a) Spoofed DATA at seq + 1 (ahead) must be rejected and cannot discard the real request.
    let mut spoofed_ahead = request.clone();
    spoofed_ahead.header.encapsulation[33..41].copy_from_slice(&1u64.to_le_bytes());
    *spoofed_ahead.ciphertext.last_mut().unwrap() ^= 0xff;
    assert!(pair.receive(&spoofed_ahead).is_err());

    // Spoofed DATA at seq == 0 must be rejected without tearing down the channel.
    let mut spoofed_seq0 = request.clone();
    *spoofed_seq0.ciphertext.last_mut().unwrap() ^= 0x55;
    assert!(pair.receive(&spoofed_seq0).is_err());

    // The real request at seq == 0 must still authenticate cleanly.
    let Arrival::Request { inner, .. } = pair.receive(&request)? else {
        panic!("expected authenticated request");
    };
    assert_eq!(inner.request_id, [10; 16]);

    // (b) Spoofed DATA at seq == 1 while request is pending must NOT tear down the live channel.
    let mut spoofed_pending = request.clone();
    spoofed_pending.header.encapsulation[33..41].copy_from_slice(&1u64.to_le_bytes());
    spoofed_pending.ciphertext[0] ^= 0x42;
    assert!(pair.receive(&spoofed_pending).is_err());

    // The live channel must still be able to respond.
    let expected = InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?);
    let reply = pair
        .server
        .respond(request.digest_sha512(), expected.clone())?;
    assert_eq!(client.response(&reply)?, expected);

    // (c) Legitimate out-of-order cancellation still works even after a spoofed ahead packet.
    let (req2, _) = client.request(
        [11; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 1 },
    )?;
    let cancel2 = client.cancel("aborted".into())?;

    let mut bogus_cancel = cancel2.clone();
    bogus_cancel.ciphertext[0] ^= 0x80;
    assert!(pair.receive(&bogus_cancel).is_err());

    assert!(matches!(pair.receive(&cancel2)?, Arrival::Duplicate));
    let Arrival::Request {
        inner: cancelled, ..
    } = pair.receive(&req2)?
    else {
        panic!("expected cancellation");
    };
    assert!(matches!(cancelled.payload, InnerPayload::CancelRequest(_)));
    Ok(())
}

#[test]
fn client_response_rejects_bad_flights_without_poisoning_or_blocking_cancel() -> Result<()> {
    let mut pair = Pair::new()?;
    let (mut client, _) = pair.open()?;
    let (req, _) = client.request(
        [20; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    assert!(matches!(pair.receive(&req)?, Arrival::Request { .. }));
    let expected = InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?);
    let reply = pair.server.respond(req.digest_sha512(), expected.clone())?;

    let mut wrong_handle = reply.clone();
    wrong_handle.header.route_handle[0] ^= 1;
    let mut truncated = reply.clone();
    truncated.ciphertext.truncate(16);
    let mut garbage = reply.clone();
    garbage.ciphertext = vec![0xaa; 33];
    let mut bad_mac = reply.clone();
    *bad_mac.ciphertext.last_mut().unwrap() ^= 1;

    for bogus in [&wrong_handle, &truncated, &garbage, &bad_mac] {
        let err = client.response(bogus).unwrap_err();
        assert!(matches!(err, ResponseError::RejectedFlight(_)));
        assert!(err.is_rejected_flight());
        let wrapped = anyhow::Error::from(err).context("transport");
        assert!(is_rejected_flight(&wrapped));
    }
    assert_eq!(client.response(&reply)?, expected);

    // Rejected flights also leave `cancel()` usable on a still-pending request.
    let (req2, handle2) = client.request(
        [21; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    assert!(matches!(pair.receive(&req2)?, Arrival::Request { .. }));
    let mut spoof = req2.clone();
    spoof.header.route_handle = handle2;
    spoof.ciphertext = vec![0x55; 33];
    assert!(client.response(&spoof).unwrap_err().is_rejected_flight());
    let cancel = client.cancel("still works".into())?;
    let Arrival::Request { inner, .. } = pair.receive(&cancel)? else {
        panic!("expected cancel");
    };
    assert!(matches!(inner.payload, InnerPayload::CancelRequest(_)));
    Ok(())
}

#[test]
fn hello_binds_handle_timestamp_and_mode_and_blocks_evicted_replay() -> Result<()> {
    let mut pair = Pair::new()?;
    let mut client = pair.pool.checkout([42; 16], &pair.psk)?;
    let (hello, _) = client.handshake(None)?.unwrap();

    let mut flipped_handle = hello.clone();
    flipped_handle.header.encapsulation[17] ^= 1;
    assert!(pair.receive(&flipped_handle).is_err());

    let mut flipped_ts = hello.clone();
    flipped_ts.header.encapsulation[33] ^= 1;
    assert!(pair.receive(&flipped_ts).is_err());

    let mut flipped_kind = hello.clone();
    flipped_kind.header.encapsulation[0] = 2; // HELLO -> HELLO_IMPORT
    assert!(pair.receive(&flipped_kind).is_err());

    // Failed binder checks must not poison `seen_hellos` for the genuine HELLO.
    let Arrival::Reply(reply) = pair.receive(&hello)? else {
        panic!("expected handshake reply");
    };
    // Exact duplicate retransmit of an active pending HELLO returns the cached reply.
    assert!(matches!(pair.receive(&hello)?, Arrival::Reply(dup) if dup == reply));

    // Also test flipping HELLO_IMPORT -> HELLO.
    let mut import_client = Client::new_import([42; 16], &pair.psk)?;
    let (import_hello, _) = import_client.handshake(None)?.unwrap();
    let mut downgraded = import_hello.clone();
    downgraded.header.encapsulation[0] = 1;
    assert!(pair.receive(&downgraded).is_err());
    assert!(matches!(pair.receive(&import_hello)?, Arrival::Reply(_)));

    // Evict `hello` by cycling past MAX_PENDING_PER_PAIRING_TRANSPORT; replay is rejected.
    for _ in 0..MAX_PENDING_PER_PAIRING_TRANSPORT {
        let mut c = pair.pool.checkout([42; 16], &pair.psk)?;
        let (h, _) = c.handshake(None)?.unwrap();
        assert!(matches!(pair.receive(&h)?, Arrival::Reply(_)));
    }
    assert!(
        pair.receive(&hello).is_err(),
        "evicted HELLO must not replay"
    );
    Ok(())
}

#[test]
fn pending_handshake_quotas_isolate_pairings_and_transports() -> Result<()> {
    let mut server = Server::default();
    let psk_a = PairingPsk::from_bytes([0x11; 48]);
    let psk_b = PairingPsk::from_bytes([0x22; 48]);
    let id_a = [0x0a; 16];
    let id_b = [0x0b; 16];

    let start_pending =
        |server: &mut Server, id: [u8; 16], psk: &PairingPsk, transport: ChannelTransport| {
            let mut c = ClientPool::default().checkout(id, psk)?;
            let (hello, _) = c.handshake(None)?.unwrap();
            let Arrival::Reply(reply) = server.receive(&hello, psk, transport)? else {
                anyhow::bail!("expected reply");
            };
            assert!(c.handshake(Some(&reply))?.is_none());
            Ok::<_, anyhow::Error>(c)
        };

    let mut b_relay = start_pending(&mut server, id_b, &psk_b, ChannelTransport::Relay)?;
    let a_ble = start_pending(&mut server, id_a, &psk_a, ChannelTransport::Ble)?;
    let b_ble = start_pending(&mut server, id_b, &psk_b, ChannelTransport::Ble)?;

    // Pairing A flooding Relay must not evict B on Relay or A/B on BLE.
    for _ in 0..(MAX_PENDING_PER_PAIRING_TRANSPORT * 3) {
        let _ = start_pending(&mut server, id_a, &psk_a, ChannelTransport::Relay)?;
    }
    let (req, _) = b_relay.request(
        [1; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    assert!(matches!(
        server.receive(&req, &psk_b, ChannelTransport::Relay)?,
        Arrival::Request { .. }
    ));

    // Many distinct pairings flooding Relay must not evict BLE pending handshakes.
    for i in 0..(MAX_PENDING_PER_TRANSPORT + 4) {
        let id = [0x80 + i as u8; 16];
        let psk = PairingPsk::from_bytes([0x80 + i as u8; 48]);
        let _ = start_pending(&mut server, id, &psk, ChannelTransport::Relay)?;
    }
    for (mut client, psk, n) in [(a_ble, &psk_a, 2u8), (b_ble, &psk_b, 3u8)] {
        let (req, _) = client.request(
            [n; 16],
            unix_now() + 60,
            InnerPayload::KeySyncRequest { page: 0 },
        )?;
        assert!(matches!(
            server.receive(&req, psk, ChannelTransport::Ble)?,
            Arrival::Request { .. }
        ));
    }
    Ok(())
}

#[test]
fn server_discard_and_per_pairing_max_live_isolation() -> Result<()> {
    let mut server = Server::default();
    let psk_a = PairingPsk::from_bytes([0x31; 48]);
    let psk_b = PairingPsk::from_bytes([0x32; 48]);
    let id_a = [0xa1; 16];
    let id_b = [0xb2; 16];

    let open_pending_req =
        |server: &mut Server, id: [u8; 16], psk: &PairingPsk, n: u8| -> Result<PasshkeyEnvelope> {
            let mut c = ClientPool::default().checkout(id, psk)?;
            let (hello, _) = c.handshake(None)?.unwrap();
            let Arrival::Reply(reply) = server.receive(&hello, psk, ChannelTransport::Ble)? else {
                anyhow::bail!("expected reply");
            };
            assert!(c.handshake(Some(&reply))?.is_none());
            let (req, _) = c.request(
                [n; 16],
                unix_now() + 60,
                InnerPayload::KeySyncRequest { page: 0 },
            )?;
            let Arrival::Request { .. } = server.receive(&req, psk, ChannelTransport::Ble)? else {
                anyhow::bail!("expected request");
            };
            Ok(req)
        };

    let mut reqs = Vec::new();
    for i in 0..MAX_LIVE_PER_PAIRING {
        reqs.push(open_pending_req(&mut server, id_a, &psk_a, i as u8 + 1)?);
    }

    // 17th live channel for pairing A fails with "phone busy".
    let err = open_pending_req(&mut server, id_a, &psk_a, 99).unwrap_err();
    assert!(err.to_string().contains("phone busy"), "{err}");

    // Pairing B is unaffected by pairing A's full quota.
    let req_b = open_pending_req(&mut server, id_b, &psk_b, 1)?;
    let reply_b = server.respond(
        req_b.digest_sha512(),
        InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?),
    )?;
    // Discarding an unknown or already-responded digest returns false and keeps the cached reply.
    assert!(!server.discard([0xee; 64]));
    assert!(!server.discard(req_b.digest_sha512()));
    assert!(matches!(
        server.receive(&req_b, &psk_b, ChannelTransport::Ble)?,
        Arrival::Reply(cached) if cached == reply_b
    ));

    // Discarding one of pairing A's pending requests frees the slot for a new channel.
    assert!(server.discard(reqs[0].digest_sha512()));
    assert!(!server.discard(reqs[0].digest_sha512()));
    assert!(
        server
            .respond(
                reqs[0].digest_sha512(),
                InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?),
            )
            .is_err()
    );
    let _ = open_pending_req(&mut server, id_a, &psk_a, 100)?;
    Ok(())
}

#[test]
fn hybrid_import_channels_use_hello_import_and_are_never_pooled() -> Result<()> {
    let mut pair = Pair::new()?;
    let (mut normal, _) = pair.open()?;
    assert!(!normal.is_hybrid());
    let (req, _) = normal.request(
        [1; 16],
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    assert!(matches!(
        pair.receive(&req)?,
        Arrival::Request { hybrid: false, .. }
    ));
    let resp = pair.server.respond(
        req.digest_sha512(),
        InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?),
    )?;
    normal.response(&resp)?;
    pair.pool.checkin(normal);

    for (idx, mut import) in [
        pair.pool.checkout_fresh_import([42; 16], &pair.psk)?,
        Client::new_import([42; 16], &pair.psk)?,
    ]
    .into_iter()
    .enumerate()
    {
        assert!(import.is_hybrid());
        let (hello, _) = import
            .handshake(None)?
            .expect("import channel must be fresh");
        assert!(is_handshake(&hello));
        assert_eq!(hello.header.encapsulation[0], 2);
        // SecP384r1MLKEM1024 ClientHello is far larger than P-384-only.
        assert!(hello.ciphertext.len() > 1500);
        let Arrival::Reply(reply) = pair.receive(&hello)? else {
            panic!("expected handshake reply");
        };
        assert!(import.handshake(Some(&reply))?.is_none());
        let (ireq, _) = import.request(
            [10 + idx as u8; 16],
            unix_now() + 60,
            InnerPayload::KeySyncRequest { page: 0 },
        )?;
        assert!(matches!(
            pair.receive(&ireq)?,
            Arrival::Request { hybrid: true, .. }
        ));
        let iresp = pair.server.respond(
            ireq.digest_sha512(),
            InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?),
        )?;
        import.response(&iresp)?;
        pair.pool.checkin(import);
    }

    // The idle non-import channel is still in the pool, and no import channel was pooled.
    let mut reused = pair.pool.checkout([42; 16], &pair.psk)?;
    assert!(!reused.is_hybrid());
    assert!(reused.handshake(None)?.is_none());
    let mut next = pair.pool.checkout([42; 16], &pair.psk)?;
    assert!(!next.is_hybrid());
    assert!(next.handshake(None)?.is_some());
    Ok(())
}
