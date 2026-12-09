use anyhow::{Result, bail};
use passhkey_crypto::identity::DeviceIdentityKeyPair;
use passhkey_crypto::keys::{
    BiometricAuthPolicy, HardwareSecurityLevel, ProtectionTier, SoftwareKeyPair, SshKeyAlgorithm,
};
use passhkey_protocol::channel::{
    Arrival, ChannelTransport, Client, ClientPool, Server, is_handshake, is_rejected_flight,
};
use passhkey_protocol::codec::{LeReader, LeWriter};
use passhkey_protocol::envelope::{EnvelopeKind, PasshkeyEnvelope};
use passhkey_protocol::pairing::{
    AgentPairHello, DesktopPairing, MAX_ATTESTATION_CERT_B64_BYTES, MAX_ATTESTATION_CHAIN_CERTS,
    MAX_ATTESTATION_CHAIN_TOTAL_BYTES, MAX_DEVICE_NAME_CHARS, MAX_PAIRING_FUTURE_EXPIRES_SECS,
    PairFlight, PairingPsk, PairingQrUri, PhonePairing, RelayOffer, identity_fingerprint,
};
use passhkey_protocol::request_state::{
    CancelArrivalAction, RequestLifecycle, RequestTracker, SignArrivalAction,
};
use passhkey_protocol::types::{
    InnerEnvelope, InnerPayload, KeySyncPayload, PublicKeySummary, SignRequestPayload,
    SignResponsePayload, UnverifiedDesktopContext,
};
use passhkey_protocol::unix_now;
use passhkey_protocol::wake::{Credentials, DEFAULT_WAKE_URL, service_id};

const PAIRING_NOW: u64 = 1_800_000_000;
const TLS_PAIRING_ID: [u8; 16] = [0x55; 16];

struct TlsPair {
    pairing_id: [u8; 16],
    desktop_psk: PairingPsk,
    phone_psk: PairingPsk,
    pool: ClientPool,
    server: Server,
}

impl TlsPair {
    fn new() -> Self {
        let psk = PairingPsk::from_bytes([0x12; 48]);
        Self::paired(TLS_PAIRING_ID, psk.clone(), psk)
    }

    fn paired(pairing_id: [u8; 16], desktop_psk: PairingPsk, phone_psk: PairingPsk) -> Self {
        Self {
            pairing_id,
            desktop_psk,
            phone_psk,
            pool: ClientPool::default(),
            server: Server::default(),
        }
    }

    fn connect(&mut self) -> Result<Client> {
        let client = self.pool.checkout(self.pairing_id, &self.desktop_psk)?;
        self.finish_connect(client)
    }

    fn connect_import(&mut self) -> Result<Client> {
        let client = self
            .pool
            .checkout_fresh_import(self.pairing_id, &self.desktop_psk)?;
        self.finish_connect(client)
    }

    fn finish_connect(&mut self, mut client: Client) -> Result<Client> {
        if let Some((packet, handle)) = client.handshake(None)? {
            assert_eq!(packet.header.kind, EnvelopeKind::Operational);
            assert!(is_handshake(&packet));
            let Arrival::Reply(response) = self.receive(&wire_roundtrip(&packet)?)? else {
                bail!("expected handshake reply");
            };
            assert_eq!(response.header.kind, EnvelopeKind::Operational);
            assert_eq!(response.header.route_handle, handle);
            assert!(
                client
                    .handshake(Some(&wire_roundtrip(&response)?))?
                    .is_none(),
                "cold TLS needs exactly one handshake exchange"
            );
        }
        Ok(client)
    }

    fn receive(&mut self, env: &PasshkeyEnvelope) -> Result<Arrival> {
        self.server
            .receive(env, &self.phone_psk, ChannelTransport::Ble)
    }

    fn receive_request(&mut self, env: &PasshkeyEnvelope) -> Result<InnerEnvelope> {
        match self.receive(env)? {
            Arrival::Request { inner, .. } => Ok(*inner),
            _ => bail!("expected an authenticated request"),
        }
    }
}

fn wire_roundtrip(env: &PasshkeyEnvelope) -> Result<PasshkeyEnvelope> {
    Ok(PasshkeyEnvelope::from_bytes(&env.to_bytes())?)
}

fn sign_request(key: &SoftwareKeyPair) -> Result<SignRequestPayload> {
    Ok(SignRequestPayload {
        key_blob: key.public_key()?.to_ssh_blob(),
        ssh_data: b"dummy-tbs".to_vec(),
        flags: 0,
        session_bind: None,
        forwarding_binds: Vec::new(),
        desktop_hostname: "atlas".into(),
        unverified_context: UnverifiedDesktopContext {
            peer_process_name: Some("ssh".into()),
            peer_pid: Some(4242),
            target_host: Some("prod.example.com".into()),
        },
    })
}

#[test]
fn vector_little_endian_canonical_codec() {
    let mut w = LeWriter::new();
    w.write_u16(0x0102);
    w.write_u32(0x11223344);
    w.write_u64(0x0102030405060708);
    w.write_str("atlas");
    w.write_opt_bytes(None);
    w.write_opt_bytes(Some(b"ok"));

    let encoded = w.into_bytes();
    assert_eq!(
        hex::encode(&encoded),
        "02014433221108070605040302010500000061746c61730001020000006f6b"
    );

    let mut r = LeReader::new(&encoded);
    assert_eq!(r.read_u16().unwrap(), 0x0102);
    assert_eq!(r.read_u32().unwrap(), 0x11223344);
    assert_eq!(r.read_u64().unwrap(), 0x0102030405060708);
    assert_eq!(r.read_str().unwrap(), "atlas");
    assert_eq!(r.read_opt_bytes().unwrap(), None);
    assert_eq!(r.read_opt_bytes().unwrap(), Some(b"ok".to_vec()));
    r.ensure_eof().unwrap();
}

#[test]
#[cfg(feature = "bluetooth")]
fn vector_ble_chunking_out_of_order_and_min_mtu() {
    use passhkey_protocol::ble;

    let payload: Vec<u8> = (0..7500u32).map(|i| (i % 251) as u8).collect();

    // Test at minimum BLE 4.0 ATT payload (20 bytes) and BLE 5 default (240 bytes).
    for mtu in [20usize, ble::DEFAULT_BLE_CHUNK_SIZE] {
        let frames = ble::chunk_message(0xdead_beef, &payload, mtu).unwrap();
        assert!(frames.len() > 1);
        assert!(frames.iter().all(|f| f.len() <= mtu));

        let mut reasm = ble::BleReassembler::new();
        let mut reordered: Vec<&Vec<u8>> = frames.iter().rev().collect();
        reordered.insert(1, &frames[0]);

        let mut output = None;
        for f in reordered {
            if let Some(done) = reasm.push_frame(f).unwrap() {
                assert!(output.is_none());
                output = Some(done);
            }
        }
        let (tid, assembled) = output.expect("reassembled");
        assert_eq!(tid, 0xdead_beef);
        assert_eq!(assembled, payload);
    }
}

fn test_invite() -> RelayOffer {
    RelayOffer::new([9; 32], [5; 32]).unwrap()
}

fn pairing_fixture(
    remote: Option<RelayOffer>,
) -> Result<(DeviceIdentityKeyPair, DeviceIdentityKeyPair, PairingQrUri)> {
    let agent = DeviceIdentityKeyPair::from_seeds([0x01; 32], [0x02; 48])?;
    let phone = DeviceIdentityKeyPair::from_seeds([0x04; 32], [0x05; 48])?;
    let qr = PairingQrUri::new(
        agent.public_key()?.sha256_hash(),
        PAIRING_NOW + 300,
        "atlas".into(),
        remote,
    )?;
    Ok((agent, phone, qr))
}

fn pair_flight_roundtrip(flight: &PairFlight) -> Result<PairFlight> {
    PairFlight::from_ble_bytes(&flight.to_ble_bytes())
}

fn pairing_at_finished(
    agent: &DeviceIdentityKeyPair,
    qr: &PairingQrUri,
) -> Result<(DesktopPairing, PhonePairing, PairFlight)> {
    pairing_at_finished_with(agent, qr, true)
}

fn pairing_at_finished_with(
    agent: &DeviceIdentityKeyPair,
    qr: &PairingQrUri,
    skip_attestation: bool,
) -> Result<(DesktopPairing, PhonePairing, PairFlight)> {
    let (mut desktop, hello) = DesktopPairing::start(qr, agent, skip_attestation)?;
    let (phone, server) = PhonePairing::start(&hello, qr, PAIRING_NOW)?;
    let finished = desktop.continue_handshake(&server, PAIRING_NOW)?;
    Ok((desktop, phone, finished))
}

#[test]
fn vector_tls_pairing_confirmation_and_exact_retries() -> Result<()> {
    let now = PAIRING_NOW;
    let (agent, phone_id, qr) = pairing_fixture(Some(test_invite()))?;
    let decoded_qr = PairingQrUri::from_uri(&qr.to_uri()?)?;
    assert_eq!(decoded_qr, qr);
    let (mut desktop, hello) = DesktopPairing::start(&decoded_qr, &agent, false)?;
    let hello = AgentPairHello::from_ble_bytes(&hello.to_ble_bytes())?;
    hello.verify_against_qr(&decoded_qr, now)?;
    assert_eq!(hello.channel_id, qr.channel_id);
    let mut redirected = decoded_qr.clone();
    redirected.remote.as_mut().unwrap().broker = service_id(DEFAULT_WAKE_URL);
    assert!(hello.verify_against_qr(&redirected, now).is_err());
    let mut wrong_key = decoded_qr.clone();
    wrong_key.remote.as_mut().unwrap().target.key[0] ^= 1;
    assert!(hello.verify_against_qr(&wrong_key, now).is_err());
    let (mut phone, server) = PhonePairing::start(&hello, &decoded_qr, now)?;
    let server = pair_flight_roundtrip(&server)?;
    let finished = desktop.continue_handshake(&server, now)?;
    assert_eq!(desktop.continue_handshake(&server, now)?, finished);

    #[cfg(feature = "bluetooth")]
    {
        use passhkey_protocol::ble;
        let tagged =
            ble::tag_ble_message(ble::BleWireKind::PairingContinue, &finished.to_ble_bytes());
        assert_eq!(tagged[0], 3);
        let mut reassembler = ble::BleReassembler::new();
        let mut reassembled = None;
        for frame in ble::chunk_message(17, &tagged, 20)? {
            if let Some((id, body)) = reassembler.push_frame(&frame)? {
                assert_eq!(id, 17);
                assert!(reassembled.replace(body).is_none());
            }
        }
        let wire = reassembled.expect("reassembled PairingContinue at minimum ATT MTU");
        let (kind, body) = ble::untag_ble_message(&wire)?;
        assert_eq!(kind, ble::BleWireKind::PairingContinue);
        assert_eq!(PairFlight::from_ble_bytes(body)?, finished);
    }
    let finished = pair_flight_roundtrip(&finished)?;

    let phone_pk = phone_id.public_key()?;
    assert!(!phone.skip_attestation());
    let phone_challenge = phone.verify_finished(&finished, &phone_pk, now)?;
    assert_eq!(
        phone.verify_finished(&finished, &phone_pk, now)?,
        phone_challenge
    );
    assert_eq!(phone.attestation_challenge(&phone_pk)?, phone_challenge);
    assert_eq!(desktop.attestation_challenge(&phone_pk)?, phone_challenge);

    let key_summary = ed25519_summary()?;
    let keys = vec![key_summary];
    let wake = Credentials::issue(
        &phone_id,
        &hello.agent_id_pk,
        qr.remote.as_ref().unwrap(),
        0,
        now,
    )?;
    let chain = vec!["MIIB".to_string(), "MIIC".to_string()];
    let phone_out = phone.acknowledge(
        &finished,
        &phone_id,
        "Pixel 9".into(),
        chain.clone(),
        Some(wake.clone()),
        keys.clone(),
        now,
    )?;
    let retry_out = phone.acknowledge(
        &finished,
        &phone_id,
        "Pixel 9".into(),
        chain.clone(),
        Some(wake.clone()),
        keys.clone(),
        now,
    )?;
    let ack = phone_out.ack;
    let phone_pairing_id = phone_out.pairing_id;
    let phone_hash = phone_out.transcript;
    let phone_psk = phone_out.psk;
    let phone_wake = phone_out.wake.expect("phone routed wake");
    for flight in [&server, &finished, &ack] {
        assert_eq!(flight.channel_id, qr.channel_id);
    }
    assert_eq!(retry_out.ack, ack);
    assert_eq!(
        (retry_out.pairing_id, retry_out.transcript, retry_out.psk),
        (phone_pairing_id, phone_hash, phone_psk.clone())
    );
    assert_eq!(retry_out.wake.as_ref(), Some(&phone_wake));

    let ack = pair_flight_roundtrip(&ack)?;
    let desktop_out = desktop.verify_ack(&ack, now)?;
    let payload = desktop_out.payload;
    let agent_pairing_id = desktop_out.pairing_id;
    let agent_hash = desktop_out.transcript;
    let agent_psk = desktop_out.psk;
    let desktop_wake = desktop_out.wake.expect("desktop routed wake");
    assert_eq!(desktop_out.attestation_challenge, phone_challenge);
    assert_eq!(desktop_wake.bearer.phone_bearer(), phone_wake.bearer);
    assert_eq!(
        (agent_pairing_id, agent_hash),
        (phone_pairing_id, phone_hash)
    );
    assert_eq!(agent_psk, phone_psk);
    assert_eq!(payload.phone_id_pk, phone_pk);
    assert_eq!(payload.phone_name, "Pixel 9");
    assert_eq!(payload.attestation_chain, chain);
    assert_eq!(payload.keys, keys);
    assert!(payload.wake.is_some());
    let retry_desktop = desktop.verify_ack(&ack, now)?;
    assert_eq!(retry_desktop.payload.keys, keys);
    assert_eq!(
        (
            retry_desktop.pairing_id,
            retry_desktop.transcript,
            retry_desktop.psk
        ),
        (agent_pairing_id, agent_hash, agent_psk.clone())
    );
    assert_eq!(retry_desktop.wake.as_ref(), Some(&desktop_wake));

    let complete = wire_roundtrip(&desktop.complete(now)?)?;
    assert_eq!(complete.header.kind, EnvelopeKind::PairComplete);
    assert_eq!(complete.header.route_handle, phone_pairing_id);
    assert_eq!(
        complete.header.encapsulation.as_slice(),
        qr.channel_id.as_slice()
    );
    let opened = phone.open_complete(&complete, now)?;
    assert_eq!(opened.pairing_id, phone_pairing_id);
    assert_eq!(
        opened.pair_transcript_hash.as_slice(),
        phone_hash.as_slice()
    );
    assert_eq!(opened.desktop_hostname, "atlas");
    assert_eq!(phone.open_complete(&complete, now)?, opened);

    // A competing, fresh TLS handshake for the same QR and ACK contents must
    // not inherit the original confirmation, exporter-derived PSK, or relay bearer.
    let (mut fresh_desktop, mut fresh_phone, fresh_finished) =
        pairing_at_finished_with(&agent, &qr, false)?;
    let fresh_challenge = fresh_phone.verify_finished(&fresh_finished, &phone_pk, now)?;
    assert_ne!(fresh_challenge, phone_challenge);
    let fresh_out = fresh_phone.acknowledge(
        &fresh_finished,
        &phone_id,
        "Pixel 9".into(),
        chain,
        Some(wake),
        keys,
        now,
    )?;
    let fresh_desktop_out = fresh_desktop.verify_ack(&fresh_out.ack, now)?;
    assert_ne!(fresh_out.transcript, phone_hash);
    assert_ne!(fresh_out.psk, phone_psk);
    assert_ne!(fresh_desktop_out.wake.unwrap().bearer, desktop_wake.bearer);
    assert_ne!(fresh_out.wake.unwrap().bearer, phone_wake.bearer);
    assert!(fresh_phone.open_complete(&complete, now).is_err());

    // Use the independently derived PSKs for an operation immediately after pairing.
    let mut pair = TlsPair::paired(agent_pairing_id, agent_psk, phone_psk);
    let mut client = pair.connect()?;
    let request = InnerPayload::KeySyncRequest { page: 0 };
    let expires = unix_now() + 60;
    let (cold, _) = client.request([1; 16], expires, request.clone())?;
    assert!(
        !is_handshake(&cold),
        "the first DATA packet is not a standalone handshake"
    );
    assert_eq!(
        pair.receive_request(&wire_roundtrip(&cold)?)?.payload,
        request
    );
    let payload = InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?);
    let reply = pair.server.respond(cold.digest_sha512(), payload.clone())?;
    assert_eq!(client.response(&wire_roundtrip(&reply)?)?, payload);
    pair.pool.checkin(client);

    let mut client = pair.pool.checkout(agent_pairing_id, &pair.desktop_psk)?;
    assert!(client.handshake(None)?.is_none());
    let (warm, _) = client.request([2; 16], expires, request.clone())?;
    assert!(
        cold.ciphertext.len() > warm.ciphertext.len(),
        "cold DATA includes the TLS Finished flight"
    );
    assert_eq!(
        pair.receive_request(&wire_roundtrip(&warm)?)?.payload,
        request
    );
    Ok(())
}

#[test]
fn vector_tls_pairing_rejects_invalid_invitation_and_server_flight() -> Result<()> {
    let now = PAIRING_NOW;
    let (agent, _, qr) = pairing_fixture(None)?;
    let (mut desktop, hello) = DesktopPairing::start(&qr, &agent, true)?;

    let mut wrong_pin = qr.clone();
    wrong_pin.agent_pk_hash[0] ^= 1;
    assert!(PhonePairing::start(&hello, &wrong_pin, now).is_err());
    assert!(PhonePairing::start(&hello, &qr, qr.expires_at).is_err());
    assert!(PhonePairing::start(&hello, &qr, qr.expires_at + 1).is_err());

    let mut modified_hello = hello.clone();
    *modified_hello.client_hello.last_mut().unwrap() ^= 1;
    assert!(modified_hello.verify_against_qr(&qr, now).is_err());

    let mut flipped_skip = hello.clone();
    flipped_skip.skip_attestation = !flipped_skip.skip_attestation;
    assert!(flipped_skip.verify_against_qr(&qr, now).is_err());

    let mut wrong_token = qr.clone();
    wrong_token.seed[0] ^= 1;
    let (mut desktop_for_wrong_token, hello_for_wrong_token) =
        DesktopPairing::start(&qr, &agent, true)?;
    if let Ok((_, server)) = PhonePairing::start(&hello_for_wrong_token, &wrong_token, now) {
        assert!(
            desktop_for_wrong_token
                .continue_handshake(&server, now)
                .is_err()
        );
    }

    let (_, mut tampered_server) = PhonePairing::start(&hello, &qr, now)?;
    *tampered_server.bytes.last_mut().unwrap() ^= 1;
    assert!(desktop.continue_handshake(&tampered_server, now).is_err());
    Ok(())
}

#[test]
fn vector_tls_pairing_rejects_tampered_finished_ack_and_complete() -> Result<()> {
    let now = PAIRING_NOW;
    let (agent, phone_id, qr) = pairing_fixture(None)?;
    let phone_pk = phone_id.public_key()?;
    let (_, mut phone, finished) = pairing_at_finished(&agent, &qr)?;
    let mut invalid = finished.clone();
    *invalid.bytes.last_mut().unwrap() ^= 1;
    assert!(is_rejected_flight(
        &phone.verify_finished(&invalid, &phone_pk, now).unwrap_err()
    ));
    invalid.bytes.truncate(invalid.bytes.len() - 32);
    assert!(is_rejected_flight(
        &phone.verify_finished(&invalid, &phone_pk, now).unwrap_err()
    ));
    phone.verify_finished(&finished, &phone_pk, now)?;
    phone.acknowledge(
        &finished,
        &phone_id,
        "phone".into(),
        vec![],
        None,
        vec![],
        now,
    )?;

    for cached in [false, true] {
        let (mut desktop, mut phone, finished) = pairing_at_finished(&agent, &qr)?;
        phone.verify_finished(&finished, &phone_pk, now)?;
        let mut ack = phone
            .acknowledge(
                &finished,
                &phone_id,
                "phone".into(),
                vec![],
                None,
                vec![],
                now,
            )?
            .ack;
        let mut untagged = ack.clone();
        untagged.bytes.truncate(untagged.bytes.len() - 32);
        assert!(is_rejected_flight(
            &desktop.verify_ack(&untagged, now).unwrap_err()
        ));
        if cached {
            desktop.verify_ack(&ack, now)?;
            // Same channel ID but different bytes are not an exact ACK retry.
        }
        *ack.bytes.last_mut().unwrap() ^= 1;
        assert!(is_rejected_flight(
            &desktop.verify_ack(&ack, now).unwrap_err()
        ));
        *ack.bytes.last_mut().unwrap() ^= 1;
        desktop.verify_ack(&ack, now)?;
    }

    for expire in [false, true] {
        let (mut desktop, mut phone, finished) = pairing_at_finished(&agent, &qr)?;
        phone.verify_finished(&finished, &phone_pk, now)?;
        let ack = phone
            .acknowledge(
                &finished,
                &phone_id,
                "phone".into(),
                vec![],
                None,
                vec![],
                now,
            )?
            .ack;
        desktop.verify_ack(&ack, now)?;
        let mut complete = desktop.complete(now)?;
        if expire {
            assert!(phone.open_complete(&complete, qr.expires_at + 1).is_err());
        } else {
            let mut untagged = complete.clone();
            untagged.ciphertext.truncate(untagged.ciphertext.len() - 32);
            assert!(phone.open_complete(&untagged, now).is_err());
            *complete.ciphertext.last_mut().unwrap() ^= 1;
            assert!(phone.open_complete(&complete, now).is_err());
            *complete.ciphertext.last_mut().unwrap() ^= 1;
            phone.open_complete(&complete, now)?;
        }
    }
    Ok(())
}

#[test]
fn vector_tls_pairing_rejects_mismatched_relay_grants() -> Result<()> {
    let now = PAIRING_NOW;
    let (agent, phone_id, qr) = pairing_fixture(Some(test_invite()))?;
    let mut wrong_invite = qr.remote.clone().unwrap();
    wrong_invite.target.channel[0] ^= 1;
    let wrong_grant = Credentials::issue(&phone_id, &agent.public_key()?, &wrong_invite, 0, now)?;
    let phone_pk = phone_id.public_key()?;
    for wake in [Some(wrong_grant), None] {
        let (mut desktop, mut phone, finished) = pairing_at_finished(&agent, &qr)?;
        phone.verify_finished(&finished, &phone_pk, now)?;
        if let Ok(out) = phone.acknowledge(
            &finished,
            &phone_id,
            "phone".into(),
            vec![],
            wake,
            vec![],
            now,
        ) {
            assert!(desktop.verify_ack(&out.ack, now).is_err());
        }
    }
    Ok(())
}

#[test]
fn vector_tls_sign_request_response_binding_and_ble() -> Result<()> {
    let mut pair = TlsPair::new();

    for (counter, algorithm) in [
        (1u128, SshKeyAlgorithm::MlDsa44Ed25519),
        (2, SshKeyAlgorithm::MlDsa87P384),
    ] {
        let mut client = pair.connect()?;
        let ssh_key = SoftwareKeyPair::generate(algorithm)?;
        let payload = sign_request(&ssh_key)?;
        let req_id = counter.to_le_bytes();
        let expires = unix_now() + 60;
        let (request, reply_handle) =
            client.request(req_id, expires, InnerPayload::SignRequest(payload.clone()))?;
        let request_wire = request.to_bytes();
        let request = PasshkeyEnvelope::from_bytes(&request_wire)?;
        let digest = request.digest_sha512();
        assert_eq!(request.header.kind, EnvelopeKind::Operational);
        assert_eq!(request.header.route_handle, TLS_PAIRING_ID);

        assert_eq!(request.header.version, 1);
        for version in [0u16, 2, 3] {
            let mut invalid = request.clone();
            invalid.header.version = version;
            assert!(PasshkeyEnvelope::from_bytes(&invalid.to_bytes()).is_err());
            assert!(pair.receive(&invalid).is_err());
        }
        let mut wrong_kind = request.clone();
        wrong_kind.header.kind = EnvelopeKind::PairComplete;
        assert!(pair.receive(&wrong_kind).is_err());
        let inner = pair.receive_request(&request)?;
        assert_eq!(inner.pairing_id, TLS_PAIRING_ID);
        assert_eq!(inner.request_id, req_id);
        assert_eq!(inner.expires_at, expires);
        assert_eq!(inner.reply_handle, Some(reply_handle));
        assert!(inner.req_digest.is_none());
        let InnerPayload::SignRequest(opened) = inner.payload else {
            bail!("expected a sign request");
        };
        assert_eq!(opened, payload);
        assert!(matches!(pair.receive(&request)?, Arrival::Duplicate));

        // The request ID, message ID, timestamps, and operation stay inside TLS.
        let header = request.header.to_bytes();
        for id in [req_id, inner.msg_id] {
            assert!(!header.windows(id.len()).any(|w| w == id));
        }
        assert!(!header.windows(8).any(|w| w == expires.to_le_bytes()));
        for forbidden in ["sign_request", "key_sync", "cancel", "prod.example.com"] {
            assert!(
                !request_wire
                    .windows(forbidden.len())
                    .any(|w| w == forbidden.as_bytes())
            );
        }

        // The digest binds the routed header and the encrypted TLS record.
        let mut modified = request.clone();
        modified.ciphertext[0] ^= 1;
        let wrong_digest = modified.digest_sha512();
        assert_ne!(wrong_digest, digest);
        modified = request.clone();
        modified.header.route_handle[0] ^= 1;
        assert_ne!(modified.digest_sha512(), digest);

        let sig = ssh_key.sign_ssh(&opened.ssh_data)?;
        let approval = InnerPayload::SignResponse(SignResponsePayload::Approved {
            ssh_signature_blob: sig.clone(),
        });
        assert!(pair.server.respond(wrong_digest, approval.clone()).is_err());
        let reply = pair.server.respond(digest, approval.clone())?;
        assert_eq!(reply.header.kind, EnvelopeKind::Operational);
        assert_eq!(reply.header.route_handle, reply_handle);
        assert!(matches!(pair.receive(&request)?, Arrival::Reply(replay) if replay == reply));

        #[cfg(feature = "bluetooth")]
        let reply = pq_reply_over_min_mtu(&reply, algorithm)?;
        assert_eq!(client.response(&wire_roundtrip(&reply)?)?, approval);
        ssh_key
            .public_key()?
            .verify_ssh_signature(&payload.ssh_data, &sig)?;
        pair.pool.checkin(client);
    }
    Ok(())
}

#[cfg(feature = "bluetooth")]
fn pq_reply_over_min_mtu(
    env: &PasshkeyEnvelope,
    algorithm: SshKeyAlgorithm,
) -> Result<PasshkeyEnvelope> {
    use passhkey_protocol::ble;

    let tagged = ble::tag_ble_message(ble::BleWireKind::EncryptedBlob, &env.to_bytes());
    let frames = ble::chunk_message(0x1234_5678, &tagged, 20)?;
    // Real PQ approvals still span hundreds of frames, even with smaller TLS buckets.
    let minimum_frames = if algorithm == SshKeyAlgorithm::MlDsa87P384 {
        500
    } else {
        250
    };
    assert!(frames.len() > minimum_frames);
    assert!(frames.iter().all(|f| f.len() <= 20));
    let mut reassembler = ble::BleReassembler::new();
    let mut output = None;
    for frame in frames {
        if let Some((id, body)) = reassembler.push_frame(&frame)? {
            assert_eq!(id, 0x1234_5678);
            assert!(output.replace(body).is_none());
        }
    }
    let full = output.expect("reassembled PQ SignResponse at MTU 23");
    let (kind, body) = ble::untag_ble_message(&full)?;
    assert_eq!(kind, ble::BleWireKind::EncryptedBlob);
    let decoded = PasshkeyEnvelope::from_bytes(body)?;
    assert_eq!(&decoded, env);
    Ok(decoded)
}

#[test]
fn vector_tls_cancel_binds_outstanding_sign() -> Result<()> {
    let mut pair = TlsPair::new();
    let mut client = pair.connect()?;
    let req_id = [0x77; 16];
    let key = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519)?;
    let (request, _) = client.request(
        req_id,
        unix_now() + 60,
        InnerPayload::SignRequest(sign_request(&key)?),
    )?;
    let sign = pair.receive_request(&request)?;
    let mut tracker = RequestTracker::new();
    assert_eq!(
        tracker.on_sign_request(
            sign.pairing_id,
            sign.request_id,
            sign.expires_at,
            unix_now()
        ),
        SignArrivalAction::ShowPrompt
    );
    let cancel = client.cancel("client disconnected".into())?;
    assert_eq!(cancel.header.kind, EnvelopeKind::Operational);
    let inner = pair.receive_request(&wire_roundtrip(&cancel)?)?;
    assert_eq!(inner.pairing_id, sign.pairing_id);
    assert_eq!(inner.request_id, sign.request_id);
    assert_ne!(inner.msg_id, sign.msg_id);
    assert_eq!(
        inner.req_digest.as_deref(),
        Some(request.digest_sha512().as_slice())
    );
    assert!(inner.reply_handle.is_none());
    let InnerPayload::CancelRequest(cancel) = inner.payload else {
        bail!("expected cancellation");
    };
    assert_eq!(cancel.target_request_id, req_id);
    assert_eq!(cancel.reason, "client disconnected");
    assert_eq!(
        tracker.on_cancel_request(inner.pairing_id, cancel.target_request_id),
        CancelArrivalAction::DismissActivePrompt
    );
    assert!(
        pair.server
            .respond(
                request.digest_sha512(),
                InnerPayload::SignResponse(SignResponsePayload::Denied {
                    reason: "too late".into()
                }),
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn vector_request_tracker_cancel_state_machine() {
    let pairing_id = TLS_PAIRING_ID;
    let req_id = [0x77; 16];
    let now = 1_800_000_000u64;
    let expires = now + 60;

    let mut tracker = RequestTracker::new();
    assert_eq!(
        tracker.on_sign_request(pairing_id, req_id, expires, now),
        SignArrivalAction::ShowPrompt
    );
    assert_eq!(
        tracker.on_sign_request(pairing_id, req_id, expires, now),
        SignArrivalAction::IgnoreDuplicate
    );
    assert_eq!(
        tracker.on_cancel_request(pairing_id, req_id),
        CancelArrivalAction::DismissActivePrompt
    );
    assert_eq!(tracker.state(pairing_id, &req_id), None);

    // Preemptive cancel before a delayed sign prevents opening a prompt.
    let mut tracker2 = RequestTracker::new();
    assert_eq!(
        tracker2.on_cancel_request(pairing_id, req_id),
        CancelArrivalAction::RecordedPreemptiveCancel
    );
    assert_eq!(
        tracker2.on_sign_request(pairing_id, req_id, expires, now),
        SignArrivalAction::IgnoreDuplicate
    );

    // Cancel during biometric authorization blocks completion, and at most one
    // request may be Authorizing at a time.
    let mut tracker3 = RequestTracker::new();
    let req_id_2 = [0x78u8; 16];
    assert_eq!(
        tracker3.on_sign_request(pairing_id, req_id, expires, now),
        SignArrivalAction::ShowPrompt
    );
    assert_eq!(
        tracker3.on_sign_request(pairing_id, req_id_2, expires, now),
        SignArrivalAction::ShowPrompt
    );
    assert!(tracker3.begin_authorizing(pairing_id, req_id, now));
    assert!(
        !tracker3.begin_authorizing(pairing_id, req_id_2, now),
        "only one request may be in Authorizing state at a time"
    );
    assert_eq!(
        tracker3.state(pairing_id, &req_id),
        Some(RequestLifecycle::Authorizing)
    );
    assert_eq!(
        tracker3.on_cancel_request(pairing_id, req_id),
        CancelArrivalAction::DismissActivePrompt
    );
    assert!(!tracker3.complete_authorizing(pairing_id, req_id));
    assert!(tracker3.begin_authorizing(pairing_id, req_id_2, now));

    let mut queued = RequestTracker::new();
    queued.on_sign_request(pairing_id, req_id, expires, now);
    queued.on_sign_request(pairing_id, req_id_2, expires + 1, now);
    assert!(queued.begin_authorizing(pairing_id, req_id, now));
    assert!(!queued.begin_authorizing(pairing_id, req_id_2, expires));
    assert!(queued.begin_authorizing(pairing_id, req_id_2, expires + 1));
    assert!(!queued.complete_authorizing(pairing_id, req_id));
    assert!(queued.seen(pairing_id, req_id));

    // Pairing isolation: desktop B cannot dismiss desktop A's request with the
    // same counter, and both watermarks survive restart.
    let pairing_b = [0xeeu8; 16];
    let mut tracker4 = RequestTracker::new();
    assert_eq!(
        tracker4.on_sign_request(pairing_id, req_id, expires, now),
        SignArrivalAction::ShowPrompt
    );
    assert_eq!(
        tracker4.on_cancel_request(pairing_b, req_id),
        CancelArrivalAction::RecordedPreemptiveCancel
    );
    assert_eq!(
        tracker4.state(pairing_id, &req_id),
        Some(RequestLifecycle::Pending)
    );
    assert!(tracker4.finish_request(pairing_id, req_id));
    let mut restarted = RequestTracker::restore(&tracker4.high_water_marks());
    for pair in [pairing_id, pairing_b] {
        assert_eq!(
            restarted.on_sign_request(pair, req_id, expires, now + 5),
            SignArrivalAction::IgnoreDuplicate
        );
    }

    assert_eq!(
        restarted.on_sign_request(pairing_id, [0x99u8; 16], now + 99_999, now),
        SignArrivalAction::RejectLimitExceeded
    );
}

#[test]
#[cfg(feature = "bluetooth")]
fn vector_ble_bounds_eviction() {
    use passhkey_protocol::ble;
    use std::time::{Duration, Instant};

    // Reject oversized total chunk count (prevents pre-auth metadata OOM).
    let mut reasm = ble::BleReassembler::new();
    let mut bad_frame = LeWriter::new();
    bad_frame.write_u32(1);
    bad_frame.write_u16(0);
    bad_frame.write_u16(ble::MAX_BLE_CHUNKS + 1);
    bad_frame.write_u8(0xaa);
    assert!(reasm.push_frame(bad_frame.as_slice()).is_err());

    let t0 = Instant::now();
    let mut partial_frame = LeWriter::new();
    partial_frame.write_u32(2);
    partial_frame.write_u16(0);
    partial_frame.write_u16(2);
    partial_frame.write_raw(b"part1");
    assert!(
        reasm
            .push_frame_at(partial_frame.as_slice(), t0)
            .unwrap()
            .is_none()
    );
    assert_eq!(reasm.in_flight_count(), 1);
    reasm.evict_stale(t0 + ble::BLE_TRANSFER_TTL + Duration::from_secs(1));
    assert_eq!(reasm.in_flight_count(), 0);
}

#[test]
fn compact_qr_roundtrips_ble_and_both_broker_encodings() -> Result<()> {
    let default = service_id(DEFAULT_WAKE_URL);
    for (remote, len) in [
        (None, 144),
        (Some(RelayOffer::new(default, [5; 32])?), 192),
        (Some(test_invite()), 240),
    ] {
        let qr = PairingQrUri::new([2; 32], PAIRING_NOW + 300, "atlas-01".into(), remote)?;
        let uri = qr.to_uri()?;
        assert_eq!(uri.len(), len);
        let payload = uri
            .strip_prefix(passhkey_protocol::pairing::PAIRING_QR_PREFIX)
            .unwrap();
        assert!(
            payload
                .chars()
                .all(|c| "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ$*+-./:".contains(c))
        );
        assert_eq!(PairingQrUri::from_uri(&uri)?, qr);
    }
    Ok(())
}

#[test]
fn import_replay_is_blocked_after_restart() {
    let mut tracker = RequestTracker::new();
    let (pair, request) = ([1; 16], [3; 16]);
    assert!(tracker.consume_import(pair, request, 160, 100));
    assert!(!tracker.consume_import(pair, request, 160, 101));
    let mut restored = RequestTracker::restore(&tracker.high_water_marks());
    assert!(!restored.consume_import(pair, request, 160, 104));
    assert!(restored.consume_import([4; 16], request, 160, 104));
}

#[test]
fn vector_tls_key_sync_request_response_roundtrip() -> Result<()> {
    let mut pair = TlsPair::new();
    let mut client = pair.connect()?;
    let req_id = [0xbb; 16];
    let (req, reply_handle) = client.request(
        req_id,
        unix_now() + 20,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    let req = wire_roundtrip(&req)?;
    let inner = pair.receive_request(&req)?;
    assert_eq!(inner.payload, InnerPayload::KeySyncRequest { page: 0 });
    assert_eq!(inner.reply_handle, Some(reply_handle));
    assert_eq!(inner.request_id, req_id);

    let summary = ed25519_summary()?;
    let page = KeySyncPayload::for_page(std::slice::from_ref(&summary), 7, 0)?;
    let resp = pair
        .server
        .respond(req.digest_sha512(), InnerPayload::KeySyncResponse(page))?;
    assert_eq!(resp.header.route_handle, reply_handle);
    let InnerPayload::KeySyncResponse(opened) = client.response(&wire_roundtrip(&resp)?)? else {
        bail!("expected a key sync response");
    };
    let mut pages = passhkey_protocol::key_sync::KeySyncPages::default();
    let snapshot = pages.push(opened)?.unwrap();
    assert_eq!(snapshot.revision, 7);
    assert_eq!(snapshot.keys, vec![summary]);
    pair.pool.checkin(client);
    Ok(())
}

fn ed25519_summary() -> Result<PublicKeySummary> {
    let pk = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519)?.public_key()?;
    Ok(PublicKeySummary {
        certificates: Vec::new(),
        key_id: "k1".into(),
        label: "phone-key".into(),
        algorithm: SshKeyAlgorithm::Ed25519,
        ssh_public_key_blob: pk.to_ssh_blob(),
        fingerprint_sha256: pk.fingerprint_sha256(),
        protection_tier: ProtectionTier::HardwareSealedSoftwareKey,
        security_level: HardwareSecurityLevel::StrongBox,
        auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
        invalidate_on_biometric_enrollment: false,
    })
}

#[test]
fn vector_tls_import_and_certificate_roundtrip() -> Result<()> {
    use passhkey_crypto::openssh::UserCertificate;
    use passhkey_protocol::types::{KeyImportReply, KeyImportRequest};
    use ssh_key::{Algorithm, PrivateKey, certificate::Builder, rand_core::UnwrapErr};

    let mut pair = TlsPair::new();
    let mut summary = ed25519_summary()?;
    let mut rng = UnwrapErr(getrandom::SysRng);
    let ca = PrivateKey::random(&mut rng, Algorithm::Ed25519)?;
    let subject = ssh_key::PublicKey::from_bytes(&summary.ssh_public_key_blob)?;
    let now = unix_now();
    let mut builder = Builder::new(vec![1; 32], subject.key_data().clone(), now, now + 60)?;
    builder.valid_principal("alice")?;
    let certificate = UserCertificate::parse(&builder.sign(&ca)?.to_openssh()?)?;

    let import = KeyImportRequest::InstallWrapped {
        grant: [0x12; 16],
        wrapper: vec![0xab; 128],
    };
    let replace = KeyImportRequest::ReplaceCertificate {
        certificate: certificate.clone(),
    };
    let installed = KeyImportReply::Stored {
        key: summary.clone(),
    };
    summary.certificates.push(certificate);
    let updated = KeyImportReply::Stored { key: summary };

    for (i, (request, reply, expect_hybrid)) in
        [(import, installed, true), (replace, updated, false)]
            .into_iter()
            .enumerate()
    {
        let mut client = if expect_hybrid {
            pair.connect_import()?
        } else {
            pair.connect()?
        };
        let payload = InnerPayload::KeyImportRequest(request);
        let req_id = (i as u128 + 1).to_le_bytes();
        let (req, handle) = client.request(req_id, now + 60, payload.clone())?;
        let Arrival::Request { inner, hybrid } = pair.receive(&wire_roundtrip(&req)?)? else {
            bail!("expected an authenticated request");
        };
        assert_eq!(hybrid, expect_hybrid);
        assert_eq!(inner.request_id, req_id);
        assert_eq!(inner.reply_handle, Some(handle));
        assert_eq!(inner.payload, payload);

        let payload = InnerPayload::KeyImportReply(reply);
        let response = pair.server.respond(req.digest_sha512(), payload.clone())?;
        assert_eq!(client.response(&wire_roundtrip(&response)?)?, payload);
        pair.pool.checkin(client);
    }
    Ok(())
}

#[test]
fn vector_tls_wrong_psk_and_tampered_request() -> Result<()> {
    let mut pair = TlsPair::new();
    let wrong_psk = PairingPsk::from_bytes([0x99; 48]);
    let mut client = pair.pool.checkout(pair.pairing_id, &wrong_psk)?;
    let (hello, _) = client.handshake(None)?.expect("cold TLS hello");
    match pair.receive(&wire_roundtrip(&hello)?) {
        Err(_) => {} // The server may reject the PSK binder directly.
        Ok(Arrival::Reply(alert)) => {
            assert!(
                client.handshake(Some(&alert)).is_err(),
                "wrong PSK accepted"
            );
        }
        Ok(_) => bail!("wrong PSK must not dispatch an operation"),
    }

    let mut client = pair.connect()?;
    let key = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519)?;
    let (mut req, _) = client.request(
        [0x71; 16],
        unix_now() + 60,
        InnerPayload::SignRequest(sign_request(&key)?),
    )?;
    *req.ciphertext.last_mut().unwrap() ^= 1;
    assert!(
        pair.receive(&req).is_err(),
        "tampered TLS record must fail authentication"
    );
    Ok(())
}

#[test]
fn vector_tls_wrong_reply_handle_and_stale_response() -> Result<()> {
    let mut pair = TlsPair::new();
    let key = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519)?;
    let payload = InnerPayload::SignRequest(sign_request(&key)?);
    let denied = InnerPayload::SignResponse(SignResponsePayload::Denied {
        reason: "user denied".into(),
    });
    let expires = unix_now() + 60;

    let mut client = pair.connect()?;
    let (first, _) = client.request([0x71; 16], expires, payload.clone())?;
    pair.receive_request(&first)?;
    let first_reply = pair.server.respond(first.digest_sha512(), denied.clone())?;
    assert_eq!(client.response(&first_reply)?, denied);
    pair.pool.checkin(client);

    let mut client = pair.connect()?;
    let (second, _) = client.request([0x72; 16], expires, payload.clone())?;
    pair.receive_request(&second)?;
    let second_reply = pair
        .server
        .respond(second.digest_sha512(), denied.clone())?;
    assert!(
        client
            .response(&first_reply)
            .unwrap_err()
            .is_rejected_flight(),
        "stale reply on warm stream must be rejected before TLS"
    );
    assert_eq!(
        client.response(&second_reply)?,
        denied,
        "pre-TLS rejected reply must not poison the waiting client"
    );

    let mut client = pair.connect()?;
    let (third, _) = client.request([0x73; 16], expires, payload)?;
    pair.receive_request(&third)?;
    let mut third_reply = pair.server.respond(third.digest_sha512(), denied.clone())?;
    third_reply.header.route_handle[0] ^= 1;
    assert!(
        client
            .response(&third_reply)
            .unwrap_err()
            .is_rejected_flight(),
        "incorrect reply route"
    );
    third_reply.header.route_handle[0] ^= 1;
    assert_eq!(client.response(&third_reply)?, denied);
    Ok(())
}

#[test]
fn vector_tls_padding_for_small_operations() -> Result<()> {
    let mut pair = TlsPair::new();
    let mut client = pair.connect()?;
    let key = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519)?;
    let request = InnerPayload::SignRequest(sign_request(&key)?);
    let expires = unix_now() + 60;
    let (sign, _) = client.request([1; 16], expires, request.clone())?;
    pair.receive_request(&sign)?;
    let approved = InnerPayload::SignResponse(SignResponsePayload::Approved {
        ssh_signature_blob: key.sign_ssh(b"dummy-tbs")?,
    });
    let approval = pair
        .server
        .respond(sign.digest_sha512(), approved.clone())?;
    assert_eq!(client.response(&approval)?, approved);

    let (sync, _) = client.request([2; 16], expires, InnerPayload::KeySyncRequest { page: 0 })?;
    pair.receive_request(&sync)?;
    let page = InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?);
    let sync_reply = pair.server.respond(sync.digest_sha512(), page.clone())?;
    assert_eq!(client.response(&sync_reply)?, page);

    let (sign_again, _) = client.request([3; 16], expires, request.clone())?;
    pair.receive_request(&sign_again)?;
    let denied = InnerPayload::SignResponse(SignResponsePayload::Denied {
        reason: "user denied".into(),
    });
    let denial = pair
        .server
        .respond(sign_again.digest_sha512(), denied.clone())?;
    assert_eq!(client.response(&denial)?, denied);

    let (sign_again, _) = client.request([4; 16], expires, request)?;
    pair.receive_request(&sign_again)?;
    let cancel = client.cancel("client disconnected".into())?;
    pair.receive_request(&cancel)?;
    // Small messages share a TLS bucket; large PQ payloads need not have
    // the same wire length.
    // The first (cold) sign request carries Finished in addition to padded DATA.
    for packet in [&approval, &sync, &sync_reply, &denial, &cancel] {
        assert_eq!(packet.ciphertext.len(), sign_again.ciphertext.len());
    }
    Ok(())
}

#[test]
fn vector_tls_sign_request_and_response_expiry() -> Result<()> {
    use std::time::{Duration, Instant};

    let mut pair = TlsPair::new();
    let key = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519)?;
    let payload = InnerPayload::SignRequest(sign_request(&key)?);

    let mut client = pair.connect()?;
    let (req, _) = client.request([0x71; 16], unix_now() - 1, payload.clone())?;
    assert!(
        pair.receive(&req).is_err(),
        "expired TLS request must fail closed"
    );

    let mut client = pair.connect()?;
    let expires = unix_now() + 1;
    let (req, _) = client.request([0x72; 16], expires, payload)?;
    pair.receive_request(&req)?;
    let response = pair.server.respond(
        req.digest_sha512(),
        InnerPayload::SignResponse(SignResponsePayload::Denied {
            reason: "user denied".into(),
        }),
    )?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while unix_now() <= expires {
        assert!(Instant::now() < deadline, "wall clock did not reach expiry");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        client.response(&response).is_err(),
        "expired TLS response must fail closed"
    );
    Ok(())
}

#[test]
fn vector_tls_pending_sign_does_not_survive_server_restart() -> Result<()> {
    let mut pair = TlsPair::new();
    let mut client = pair.connect()?;
    let key = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519)?;
    let (req, _) = client.request(
        [0x71; 16],
        unix_now() + 60,
        InnerPayload::SignRequest(sign_request(&key)?),
    )?;
    pair.receive_request(&req)?;

    pair.server = Server::default();
    assert!(pair.receive(&req).is_err());
    assert!(
        pair.server
            .respond(
                req.digest_sha512(),
                InnerPayload::SignResponse(SignResponsePayload::Denied {
                    reason: "not persisted".into()
                }),
            )
            .is_err()
    );

    // The long-lived PSK still authenticates a fresh channel, not the old request.
    let mut client = pair.connect()?;
    let (fresh, _) = client.request(
        [0x72; 16],
        unix_now() + 60,
        InnerPayload::SignRequest(sign_request(&key)?),
    )?;
    assert_eq!(pair.receive_request(&fresh)?.request_id, [0x72; 16]);
    Ok(())
}

#[test]
#[cfg(feature = "bluetooth")]
fn vector_ble_max_message_at_min_mtu_and_no_eviction_on_oversized_frame() {
    use passhkey_protocol::ble;

    let payload: Vec<u8> = (0..ble::MAX_BLE_MESSAGE_SIZE)
        .map(|i| (i % 251) as u8)
        .collect();
    let frames = ble::chunk_message(0x0102_0304, &payload, 20).unwrap();
    assert_eq!(frames.len(), 5462);
    assert!(frames.len() <= ble::MAX_BLE_CHUNKS as usize);
    let mut reasm = ble::BleReassembler::new();
    let mut out = None;
    for frame in &frames {
        if let Some(done) = reasm.push_frame(frame).unwrap() {
            assert!(out.replace(done).is_none());
        }
    }
    let (tid, assembled) = out.expect("reassembled 64 KiB at ATT MTU 23");
    assert_eq!(tid, 0x0102_0304);
    assert_eq!(assembled, payload);

    // Fill all concurrent transfer slots; an impossibly large frame must fail without evicting any.
    let mut reasm = ble::BleReassembler::new();
    for i in 0..ble::MAX_CONCURRENT_TRANSFERS as u32 {
        let mut w = LeWriter::new();
        w.write_u32(100 + i);
        w.write_u16(0);
        w.write_u16(2);
        w.write_raw(b"first");
        assert!(reasm.push_frame(w.as_slice()).unwrap().is_none());
    }
    let mut impossible = LeWriter::new();
    impossible.write_u32(999);
    impossible.write_u16(0);
    impossible.write_u16(2);
    impossible.write_raw(&vec![0xaa; ble::MAX_BLE_MESSAGE_SIZE]);
    assert!(reasm.push_frame(impossible.as_slice()).is_err());

    // The oldest in-flight transfer (100) must still complete.
    let mut tail = LeWriter::new();
    tail.write_u32(100);
    tail.write_u16(1);
    tail.write_u16(2);
    tail.write_raw(b"-second");
    assert_eq!(
        reasm.push_frame(tail.as_slice()).unwrap(),
        Some((100, b"first-second".to_vec()))
    );
}

#[test]
fn vector_compact_pair_ack() -> Result<()> {
    let now = PAIRING_NOW;
    let (agent, phone_id, qr) = pairing_fixture(None)?;
    let phone_pk = phone_id.public_key()?;
    let make_keys = |alg: SshKeyAlgorithm, count: usize| -> Result<Vec<PublicKeySummary>> {
        (0..count)
            .map(|i| {
                let pk = SoftwareKeyPair::generate(alg)?.public_key()?;
                Ok(PublicKeySummary {
                    certificates: Vec::new(),
                    key_id: format!("key-{i}"),
                    label: format!("Work Key {i}"),
                    algorithm: alg,
                    ssh_public_key_blob: pk.to_ssh_blob(),
                    fingerprint_sha256: pk.fingerprint_sha256(),
                    protection_tier: ProtectionTier::HardwareSealedSoftwareKey,
                    security_level: HardwareSecurityLevel::StrongBox,
                    auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
                    invalidate_on_biometric_enrollment: false,
                })
            })
            .collect()
    };

    // 25 distinct Ed25519 keys fit inline within the pairing ACK budget.
    let (mut desktop, mut phone, finished) = pairing_at_finished(&agent, &qr)?;
    phone.verify_finished(&finished, &phone_pk, now)?;
    let ed_keys = make_keys(SshKeyAlgorithm::Ed25519, 25)?;
    let phone_out = phone.acknowledge(
        &finished,
        &phone_id,
        "Pixel 9".into(),
        vec![],
        None,
        ed_keys,
        now,
    )?;
    let ack_wire_len = phone_out.ack.to_ble_bytes().len();
    assert!(
        ack_wire_len < 16_384,
        "25-key TLS pairing ACK binary size {ack_wire_len} should be < 16 KiB"
    );
    let desktop_out = desktop.verify_ack(&pair_flight_roundtrip(&phone_out.ack)?, now)?;
    assert_eq!(desktop_out.payload.keys.len(), 25);
    assert_eq!(desktop_out.payload.key_count, 25);
    assert_eq!(
        (
            desktop_out.pairing_id,
            desktop_out.transcript,
            desktop_out.psk
        ),
        (phone_out.pairing_id, phone_out.transcript, phone_out.psk)
    );

    // 25 distinct incompressible PQ keys are deferred to paged key sync.
    let (mut desktop, mut phone, finished) = pairing_at_finished(&agent, &qr)?;
    phone.verify_finished(&finished, &phone_pk, now)?;
    let pq_keys = make_keys(SshKeyAlgorithm::MlDsa44Ed25519, 25)?;
    let pq_out = phone.acknowledge(
        &finished,
        &phone_id,
        "Pixel 9".into(),
        vec![],
        None,
        pq_keys,
        now,
    )?;
    let pq_opened = desktop.verify_ack(&pair_flight_roundtrip(&pq_out.ack)?, now)?;
    assert!(pq_opened.payload.keys.is_empty());
    assert_eq!(pq_opened.payload.key_count, 25);
    Ok(())
}

#[test]
fn vector_tls_key_sync_ttl_limits() -> Result<()> {
    use passhkey_protocol::request_state::{
        MAX_ACCEPTED_FUTURE_EXPIRES_SECS, MAX_ACCEPTED_REQUEST_TTL_SECS,
    };

    let mut pair = TlsPair::new();
    let mut client = pair.connect()?;
    // A max-TTL request with moderate clock skew is still accepted.
    let (req, _) = client.request(
        [0xb9; 16],
        unix_now() + MAX_ACCEPTED_REQUEST_TTL_SECS + 30,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    pair.receive_request(&req)?;

    let mut client = pair.connect()?;
    let expires = unix_now() + MAX_ACCEPTED_FUTURE_EXPIRES_SECS + 30;
    // An unbounded TTL must be rejected; either endpoint can enforce the bound.
    if let Ok((req, _)) = client.request(
        [0xbb; 16],
        expires,
        InnerPayload::KeySyncRequest { page: 0 },
    ) {
        assert!(pair.receive(&req).is_err(), "excessive TTL accepted by TLS");
    }
    Ok(())
}

#[test]
fn vector_request_tracker_key_sync_replay_and_per_pairing_isolation() {
    use passhkey_protocol::request_state::{
        KeySyncArrivalAction, MAX_ACCEPTED_FUTURE_EXPIRES_SECS, MAX_ACTIVE_REQUESTS_PER_PAIRING,
    };

    let pairing_a = [0x11; 16];
    let pairing_b = [0x22; 16];
    let now = 1_800_000_000u64;

    let mut tracker = RequestTracker::new();
    let ks_id = [0x01; 16];
    assert_eq!(
        tracker.on_key_sync_request(pairing_a, ks_id, now + 60, now),
        KeySyncArrivalAction::Process
    );
    assert_eq!(
        tracker.on_key_sync_request(pairing_a, ks_id, now + 60, now),
        KeySyncArrivalAction::IgnoreDuplicate
    );
    assert_eq!(
        tracker.on_key_sync_request(pairing_b, ks_id, now + 60, now),
        KeySyncArrivalAction::Process
    );
    assert_eq!(
        tracker.on_key_sync_request(
            pairing_a,
            [0x02; 16],
            now + MAX_ACCEPTED_FUTURE_EXPIRES_SECS + 1,
            now
        ),
        KeySyncArrivalAction::RejectLimitExceeded
    );

    // Pairing A exhausting its per-pairing active quota cannot DoS Pairing B.
    let mut tracker = RequestTracker::new();
    for i in 0..MAX_ACTIVE_REQUESTS_PER_PAIRING {
        let id = (i as u128 + 1).to_le_bytes();
        assert_eq!(
            tracker.on_sign_request(pairing_a, id, now + 60, now),
            SignArrivalAction::ShowPrompt
        );
    }
    assert_eq!(
        tracker.on_sign_request(pairing_a, [0xfe; 16], now + 60, now),
        SignArrivalAction::RejectLimitExceeded
    );
    assert_eq!(
        tracker.on_sign_request(pairing_b, [0x01; 16], now + 60, now),
        SignArrivalAction::ShowPrompt
    );

    // Completed requests consume no live slots, even across operations.
    let mut tracker = RequestTracker::new();
    for n in 1u128..=1024 {
        let id = n.to_le_bytes();
        if n % 2 == 0 {
            assert!(tracker.record_rejected_sign_request(pairing_a, id));
        } else {
            assert_eq!(
                tracker.on_cancel_request(pairing_a, id),
                CancelArrivalAction::RecordedPreemptiveCancel
            );
        }
        assert!(!tracker.consume_import(pairing_a, id, now + 60, now));
    }
    assert_eq!(tracker.high_water_marks()[&pairing_a], 1024);
    assert_eq!(
        tracker.on_sign_request(pairing_a, 1025u128.to_le_bytes(), now + 60, now),
        SignArrivalAction::ShowPrompt
    );
    assert_eq!(
        tracker.on_sign_request(pairing_b, 1u128.to_le_bytes(), now + 60, now),
        SignArrivalAction::ShowPrompt
    );
    assert_eq!(
        tracker.on_cancel_request(pairing_b, 1u128.to_le_bytes()),
        CancelArrivalAction::DismissActivePrompt
    );
}

#[test]
fn desktop_pairing_reset_recovers_from_rogue_flight_and_rejects_after_commit() -> Result<()> {
    let now = PAIRING_NOW;
    let (agent, phone_id, qr) = pairing_fixture(None)?;
    let phone_pk = phone_id.public_key()?;
    let (mut desktop, initial_hello) = DesktopPairing::start(&qr, &agent, true)?;

    // A rogue peripheral sends garbage for this channel_id, poisoning the first attempt.
    let rogue = PairFlight {
        channel_id: qr.channel_id,
        bytes: vec![0x16, 0x03, 0x03, 0x00, 0x04, 0xff, 0xff, 0xff, 0xff],
    };
    assert!(desktop.continue_handshake(&rogue, now).is_err());

    // Even a valid server flight for the initial ClientHello cannot proceed until reset.
    let (_, server_for_old) = PhonePairing::start(&initial_hello, &qr, now)?;
    assert!(desktop.continue_handshake(&server_for_old, now).is_err());

    // Reset generates a fresh ClientHello + signature under the same scanned QR invitation.
    let fresh_hello = desktop.reset_attempt(&qr, &agent)?;
    assert_eq!(fresh_hello.channel_id, qr.channel_id);
    assert!(fresh_hello.skip_attestation);
    assert_ne!(fresh_hello.client_hello, initial_hello.client_hello);

    // Honest phone completes the pairing end-to-end on the reset attempt.
    let (mut phone, server) = PhonePairing::start(&fresh_hello, &qr, now)?;
    let finished = desktop.continue_handshake(&server, now)?;

    // Resetting after handshake commitment must be rejected.
    assert!(desktop.reset_attempt(&qr, &agent).is_err());

    // `acknowledge` must fail before `verify_finished` succeeds.
    assert!(
        phone
            .acknowledge(
                &finished,
                &phone_id,
                "Pixel 9".into(),
                vec![],
                None,
                vec![],
                now
            )
            .is_err()
    );
    phone.verify_finished(&finished, &phone_pk, now)?;

    let phone_out = phone.acknowledge(
        &finished,
        &phone_id,
        "Pixel 9".into(),
        vec![],
        None,
        vec![],
        now,
    )?;
    let desktop_out = desktop.verify_ack(&phone_out.ack, now)?;
    assert!(desktop_out.payload.attestation_chain.is_empty());
    assert_eq!(
        (
            desktop_out.pairing_id,
            desktop_out.transcript,
            desktop_out.psk
        ),
        (phone_out.pairing_id, phone_out.transcript, phone_out.psk)
    );
    let complete = desktop.complete(now)?;
    let opened = phone.open_complete(&complete, now)?;
    assert_eq!(opened.pairing_id, phone_out.pairing_id);
    Ok(())
}

#[test]
fn pairing_expiry_names_fingerprint_and_attestation_bounds() -> Result<()> {
    let now = PAIRING_NOW;
    let (agent, phone_id, mut qr) = pairing_fixture(None)?;
    let agent_pk = agent.public_key()?;
    let phone_pk = phone_id.public_key()?;

    // 128-bit grouped uppercase hex fingerprint and redacted Debug.
    let fp = qr.short_fingerprint();
    assert_eq!(fp, identity_fingerprint(&agent_pk));
    assert_eq!(fp.len(), 39);
    let groups: Vec<&str> = fp.split('-').collect();
    assert_eq!(groups.len(), 8);
    assert!(groups.iter().all(|g| g.len() == 4));
    assert_eq!(
        fp.replace('-', ""),
        hex::encode_upper(&qr.agent_pk_hash[..16])
    );
    assert_eq!(format!("{qr:?}"), "PairingQrUri(REDACTED)");

    // Expiry bounds: now < expires_at <= now + 360.
    for (expires_at, ok) in [
        (now, false),
        (now - 1, false),
        (now + 1, true),
        (now + MAX_PAIRING_FUTURE_EXPIRES_SECS, true),
        (now + MAX_PAIRING_FUTURE_EXPIRES_SECS + 1, false),
        (u64::MAX, false),
    ] {
        qr.expires_at = expires_at;
        assert_eq!(qr.check_expiry(now).is_ok(), ok, "expires_at={expires_at}");
        let (_, hello) = DesktopPairing::start(&qr, &agent, true)?;
        assert_eq!(
            hello.verify_against_qr(&qr, now).is_ok(),
            ok,
            "verify expires_at={expires_at}"
        );
    }
    qr.expires_at = now + 300;

    // Device name caps: 64 chars (even 4-byte UTF-8 = 256 bytes) accepted, 65 rejected.
    qr.hostname = "🦀".repeat(MAX_DEVICE_NAME_CHARS);
    assert_eq!(qr.hostname.len(), 256);
    assert!(DesktopPairing::start(&qr, &agent, true).is_ok());
    assert!(qr.to_uri().is_ok());
    qr.hostname = "a".repeat(MAX_DEVICE_NAME_CHARS + 1);
    assert!(DesktopPairing::start(&qr, &agent, true).is_err());
    assert!(qr.to_uri().is_err());
    qr.hostname = "atlas".into();

    let (_, mut phone, finished) = pairing_at_finished_with(&agent, &qr, true)?;
    phone.verify_finished(&finished, &phone_pk, now)?;
    assert!(
        phone
            .acknowledge(
                &finished,
                &phone_id,
                "p".repeat(MAX_DEVICE_NAME_CHARS + 1),
                vec![],
                None,
                vec![],
                now,
            )
            .is_err()
    );
    // skip_attestation = true rejects non-empty chain.
    assert!(
        phone
            .acknowledge(
                &finished,
                &phone_id,
                "Pixel".into(),
                vec!["MIIB".into()],
                None,
                vec![],
                now,
            )
            .is_err()
    );
    assert!(
        phone
            .acknowledge(
                &finished,
                &phone_id,
                "🦀".repeat(MAX_DEVICE_NAME_CHARS),
                vec![],
                None,
                vec![],
                now,
            )
            .is_ok()
    );

    // skip_attestation = false requires non-empty valid bounded STANDARD base64 chain.
    let (_, mut phone, finished) = pairing_at_finished_with(&agent, &qr, false)?;
    phone.verify_finished(&finished, &phone_pk, now)?;
    let too_many = vec!["MIIB".to_string(); MAX_ATTESTATION_CHAIN_CERTS + 1];
    let too_big_cert = vec!["A".repeat(MAX_ATTESTATION_CERT_B64_BYTES + 4)];
    let too_big_total = vec!["A".repeat(MAX_ATTESTATION_CERT_B64_BYTES); 3];
    assert!(
        too_big_total.iter().map(String::len).sum::<usize>() > MAX_ATTESTATION_CHAIN_TOTAL_BYTES
    );
    for bad_chain in [
        vec![],
        vec!["".into()],
        vec!["not!base64".into()],
        too_many,
        too_big_cert,
        too_big_total,
    ] {
        assert!(
            phone
                .acknowledge(
                    &finished,
                    &phone_id,
                    "Pixel".into(),
                    bad_chain,
                    None,
                    vec![],
                    now,
                )
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn pairing_qr_uri_rejects_oversized_payload() {
    let huge = format!(
        "{}{}",
        passhkey_protocol::pairing::PAIRING_QR_PREFIX,
        "A".repeat(8193)
    );
    assert!(PairingQrUri::from_uri(&huge).is_err());
}
