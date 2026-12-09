//! Release-mode CPU and wire-size baseline. Both peers run locally with ephemeral keys.
//! No network, user data, biometric prompt, disk I/O or Android Keystore in these timings.
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use anyhow::{Result, bail, ensure};
use passhkey_crypto::identity::DeviceIdentityKeyPair;
use passhkey_crypto::keys::{
    BiometricAuthPolicy, HardwareSecurityLevel, ProtectionTier, SoftwareKeyPair, SshKeyAlgorithm,
};
use passhkey_crypto::random_bytes;
use passhkey_crypto::ssh_request::{
    ParsedSignPayload, SessionBindProof, parse_sign_payload, verify_session_bind,
};
use passhkey_crypto::ssh_wire::SshWriter;
use passhkey_protocol::ble::{BleWireKind, chunk_message, tag_ble_message};
use passhkey_protocol::channel::{Arrival, ChannelTransport, ClientPool, Server, is_handshake};
use passhkey_protocol::envelope::PasshkeyEnvelope;
use passhkey_protocol::pairing::{
    AgentPairHello, DesktopPairing, PairFlight, PairingQrUri, PhonePairing,
};
use passhkey_protocol::types::{
    InnerPayload, KeySyncPayload, PublicKeySummary, SignRequestPayload, SignResponsePayload,
    UnverifiedDesktopContext,
};
use passhkey_protocol::unix_now;
use passhkey_protocol::wake::{Credentials, Invite, Target};

const WARMUPS: usize = 5;
const SAMPLES: usize = 51;

#[derive(Default)]
struct Timings(BTreeMap<&'static str, Vec<Duration>>);

impl Timings {
    fn mark(&mut self, label: &'static str, start: Instant) -> Instant {
        self.0.entry(label).or_default().push(start.elapsed());
        Instant::now()
    }
}

fn main() -> Result<()> {
    for i in 0..WARMUPS {
        workflow(&mut Timings::default(), i == 0)?;
    }
    let mut samples = Timings::default();
    for _ in 0..SAMPLES {
        workflow(&mut samples, false)?;
    }
    println!("operation,n,p50_ms,p95_ms");
    for (name, mut times) in samples.0 {
        assert_eq!(times.len(), SAMPLES);
        times.sort_unstable();
        let ms = |pct: usize| times[(pct * SAMPLES - 1) / 100].as_secs_f64() * 1000.;
        println!("{name},{SAMPLES},{:.3},{:.3}", ms(50), ms(95));
    }
    Ok(())
}

fn workflow(t: &mut Timings, print_sizes: bool) -> Result<()> {
    let now = unix_now();
    let agent = DeviceIdentityKeyPair::generate()?;
    let start = Instant::now();
    let phone = DeviceIdentityKeyPair::generate()?;
    let phone_pk = phone.public_key()?;
    let start = t.mark("setup.phone.identity_and_public_key", start);
    let key = SoftwareKeyPair::generate(SshKeyAlgorithm::MlDsa44Ed25519)?;
    let public = key.public_key()?;
    t.mark("setup.phone.software_hybrid_key", start);
    let summary = PublicKeySummary {
        certificates: vec![],
        key_id: "1".into(),
        label: "bench".into(),
        algorithm: key.algorithm(),
        ssh_public_key_blob: public.to_ssh_blob(),
        fingerprint_sha256: public.fingerprint_sha256(),
        protection_tier: ProtectionTier::SoftwareOnly,
        security_level: HardwareSecurityLevel::Software,
        auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
        invalidate_on_biometric_enrollment: false,
    };

    let start = Instant::now();
    let qr = PairingQrUri::new(
        agent.public_key()?.sha256_hash(),
        now + 300,
        "desktop".into(),
        None,
    )?;
    let uri = qr.to_uri()?;
    let start = t.mark("pair.desktop.qr_invite", start);
    let (mut desktop, hello) = DesktopPairing::start(&qr, &agent, true)?;
    let hello_wire = hello.to_ble_bytes();
    let start = t.mark("pair.desktop.hello", start);

    let decoded_qr = PairingQrUri::from_uri(&uri)?;
    let hello_received = AgentPairHello::from_ble_bytes(&hello_wire)?;
    let (mut phone_pair, server_flight) = PhonePairing::start(&hello_received, &decoded_qr, now)?;
    let pair_server_wire = server_flight.to_ble_bytes();
    let start = t.mark("pair.phone.verify_hello_and_reply", start);

    let finished =
        desktop.continue_handshake(&PairFlight::from_ble_bytes(&pair_server_wire)?, now)?;
    let pair_finished_wire = finished.to_ble_bytes();
    let start = t.mark("pair.desktop.finish_handshake", start);

    let finished_received = PairFlight::from_ble_bytes(&pair_finished_wire)?;
    phone_pair.verify_finished(&finished_received, &phone_pk, now)?;
    let phone_accepted = phone_pair.acknowledge(
        &finished_received,
        &phone,
        "phone".into(),
        vec![],
        None,
        vec![summary.clone()],
        now,
    )?;
    let ack = phone_accepted.ack;
    let pairing = phone_accepted.pairing_id;
    let hash = phone_accepted.transcript;
    let phone_psk = phone_accepted.psk;
    let ack_wire = ack.to_ble_bytes();
    let start = t.mark("pair.phone.open_finished_and_ack", start);

    let desktop_accepted = desktop.verify_ack(&PairFlight::from_ble_bytes(&ack_wire)?, now)?;
    let accepted = desktop_accepted.payload;
    let desktop_psk = desktop_accepted.psk;
    t.mark("pair.desktop.verify_ack", start);
    assert_eq!(
        (desktop_accepted.pairing_id, desktop_accepted.transcript),
        (pairing, hash)
    );
    assert_eq!(desktop_psk, phone_psk);
    assert_eq!(accepted.phone_id_pk, phone_pk);

    // Durable commits and desktop user confirmation are outside this in-memory benchmark.
    let start = Instant::now();
    let complete = desktop.complete(now)?;
    let complete_tls_len = complete.ciphertext.len();
    let complete = complete.to_bytes();
    let start = t.mark("pair.desktop.complete", start);
    let completed = phone_pair.open_complete(&PasshkeyEnvelope::from_bytes(&complete)?, now)?;
    t.mark("pair.phone.open_complete", start);
    assert_eq!(completed.pairing_id, pairing);
    assert_eq!(accepted.keys.len(), 1);
    assert_eq!(accepted.keys[0].ssh_public_key_blob, public.to_ssh_blob());

    // Optional relay-only work, not part of the BLE handshake above.
    let invite = Invite {
        broker: random_bytes()?,
        target: Target {
            channel: random_bytes()?,
            key: random_bytes()?,
        },
    };
    let start = Instant::now();
    let credentials = Credentials::issue(&phone, &hello.agent_id_pk, &invite, 0, now)?;
    let start = t.mark("relay.phone.issue_grant", start);
    std::hint::black_box(credentials.wake(&phone_pk, &agent, true, now)?);
    t.mark("relay.desktop.sign_wake", start);

    let request = userauth(&public.to_ssh_blob(), key.algorithm())?;
    let pool = ClientPool::default();
    let mut server = Server::default();
    let start = Instant::now();
    let mut client = pool.checkout(pairing, &desktop_psk)?;
    let start = t.mark("tls.desktop.checkout_cold", start);
    let (tls_hello, handle) = client.handshake(None)?.expect("cold TLS hello");
    ensure!(is_handshake(&tls_hello));
    let tls_hello_wire = tls_hello.to_bytes();
    let Arrival::Reply(response) = server.receive(
        &PasshkeyEnvelope::from_bytes(&tls_hello_wire)?,
        &phone_psk,
        ChannelTransport::Ble,
    )?
    else {
        bail!("expected TLS handshake reply");
    };
    ensure!(response.header.route_handle == handle);
    let tls_reply_wire = response.to_bytes();
    ensure!(
        client
            .handshake(Some(&PasshkeyEnvelope::from_bytes(&tls_reply_wire)?))?
            .is_none(),
        "cold TLS needs exactly one handshake exchange"
    );
    let start = t.mark("tls.cold.handshake_roundtrip", start);

    let (req, handle) = client.request(
        1_u128.to_le_bytes(),
        unix_now() + 60,
        InnerPayload::SignRequest(request.clone()),
    )?;
    ensure!(!is_handshake(&req)); // Finished rides inside the first DATA packet.
    let req_wire = req.to_bytes();
    t.mark("ssh.desktop.tls_request_with_finished", start);

    let start = Instant::now();
    let incoming = PasshkeyEnvelope::from_bytes(&req_wire)?;
    let Arrival::Request { inner, .. } =
        server.receive(&incoming, &phone_psk, ChannelTransport::Ble)?
    else {
        bail!("expected TLS application request");
    };
    let req_digest = incoming.digest_sha512();
    let InnerPayload::SignRequest(payload) = inner.payload else {
        bail!("expected sign request");
    };
    let ParsedSignPayload::UserAuth(auth) = parse_sign_payload(&payload.ssh_data)? else {
        bail!("expected userauth");
    };
    verify_session_bind(
        payload.session_bind.as_ref().unwrap(),
        &auth.session_id,
        auth.hostbound_server_key_blob.as_deref(),
    )?;
    t.mark("ssh.phone.before_prompt_open_and_bind", start);

    // A software baseline, not a substitute for the two hardware operations on Android.
    let start = Instant::now();
    let sig = key.sign_ssh(&payload.ssh_data)?;
    public.verify_ssh_signature(&payload.ssh_data, &sig)?;
    let start = t.mark("ssh.phone.software_sign_and_check", start);
    let response = server.respond(
        req_digest,
        InnerPayload::SignResponse(SignResponsePayload::Approved {
            ssh_signature_blob: sig,
        }),
    )?;
    ensure!(response.header.route_handle == handle);
    let resp_wire = response.to_bytes();
    t.mark("ssh.phone.tls_response", start);

    let start = Instant::now();
    let InnerPayload::SignResponse(SignResponsePayload::Approved {
        ssh_signature_blob, ..
    }) = client.response(&PasshkeyEnvelope::from_bytes(&resp_wire)?)?
    else {
        bail!("expected approval");
    };
    public.verify_ssh_signature(&request.ssh_data, &ssh_signature_blob)?;
    pool.checkin(client);
    let start = t.mark("ssh.desktop.open_and_check", start);

    let mut client = pool.checkout(pairing, &desktop_psk)?;
    ensure!(
        client.handshake(None)?.is_none(),
        "expected a warm TLS stream"
    );
    let start = t.mark("tls.desktop.checkout_warm", start);
    let (sync, sync_handle) = client.request(
        2_u128.to_le_bytes(),
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    let sync_wire = sync.to_bytes();
    let incoming = PasshkeyEnvelope::from_bytes(&sync_wire)?;
    let Arrival::Request { inner, .. } =
        server.receive(&incoming, &phone_psk, ChannelTransport::Ble)?
    else {
        bail!("expected key sync request");
    };
    let InnerPayload::KeySyncRequest { page } = inner.payload else {
        bail!("expected key sync payload");
    };
    let response = server.respond(
        incoming.digest_sha512(),
        InnerPayload::KeySyncResponse(KeySyncPayload::for_page(
            std::slice::from_ref(&summary),
            1,
            page,
        )?),
    )?;
    ensure!(response.header.route_handle == sync_handle);
    let sync_reply_wire = response.to_bytes();
    let InnerPayload::KeySyncResponse(page) =
        client.response(&PasshkeyEnvelope::from_bytes(&sync_reply_wire)?)?
    else {
        bail!("expected key sync response");
    };
    let mut pages = passhkey_protocol::key_sync::KeySyncPages::default();
    ensure!(pages.push(page)?.map(|s| s.keys).as_ref() == Some(&accepted.keys));
    pool.checkin(client);
    t.mark("tls.warm.key_sync_roundtrip", start);

    // Cancellation is a separate operation on an unanswered sign request.
    let mut client = pool.checkout(pairing, &desktop_psk)?;
    ensure!(client.handshake(None)?.is_none());
    let (unanswered, _) = client.request(
        3_u128.to_le_bytes(),
        unix_now() + 60,
        InnerPayload::SignRequest(request),
    )?;
    ensure!(matches!(
        server.receive(&unanswered, &phone_psk, ChannelTransport::Ble)?,
        Arrival::Request { .. }
    ));
    let start = Instant::now();
    let cancel_wire = client.cancel("client disconnected".into())?.to_bytes();
    let start = t.mark("ssh.desktop.tls_cancel", start);
    let Arrival::Request { inner, .. } = server.receive(
        &PasshkeyEnvelope::from_bytes(&cancel_wire)?,
        &phone_psk,
        ChannelTransport::Ble,
    )?
    else {
        bail!("expected authenticated cancellation");
    };
    let InnerPayload::CancelRequest(cancel) = inner.payload else {
        bail!("expected cancellation payload");
    };
    ensure!(cancel.target_request_id == 3_u128.to_le_bytes());
    t.mark("ssh.phone.open_cancel", start);

    if print_sizes {
        println!("# BLE pairing URI: {} characters", uri.len());
        println!(
            "# TLS pairing bytes: client_hello={}, server_flight={}, client_finished={}, ack={}, complete={}",
            hello.client_hello.len(),
            server_flight.bytes.len(),
            finished.bytes.len(),
            ack.bytes.len(),
            complete_tls_len,
        );
        println!("message,tagged_bytes,frames_mtu247,frames_mtu517");
        use BleWireKind::{EncryptedBlob, PairingContinue, PairingHello};
        for (name, kind, wire) in [
            ("pair_hello", PairingHello, hello_wire),
            ("pair_server", EncryptedBlob, pair_server_wire),
            ("pair_finished", PairingContinue, pair_finished_wire),
            ("pair_ack", EncryptedBlob, ack_wire),
            ("pair_complete", EncryptedBlob, complete),
            ("tls_client_hello", EncryptedBlob, tls_hello_wire),
            ("tls_server_hello", EncryptedBlob, tls_reply_wire),
            ("request_with_finished", EncryptedBlob, req_wire),
            ("response", EncryptedBlob, resp_wire),
            ("sync", EncryptedBlob, sync_wire),
            ("sync_reply", EncryptedBlob, sync_reply_wire),
            ("cancel", EncryptedBlob, cancel_wire),
        ] {
            let tagged = tag_ble_message(kind, &wire);
            println!(
                "{name},{},{},{}",
                tagged.len(),
                chunk_message(1, &tagged, 244)?.len(),
                chunk_message(
                    1,
                    &tagged,
                    if matches!(name, "ack" | "tls_server_hello" | "response" | "sync_reply") {
                        495
                    } else {
                        509
                    }
                )?
                .len()
            );
        }
    }
    Ok(())
}

fn userauth(blob: &[u8], algorithm: SshKeyAlgorithm) -> Result<SignRequestPayload> {
    let host = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519)?;
    let host_key_blob = host.public_key()?.to_ssh_blob();
    let session_id = random_bytes::<32>()?.to_vec();
    let mut data = SshWriter::new();
    data.write_bytes(&session_id);
    data.write_u8(50);
    data.write_str("bench");
    data.write_str("ssh-connection");
    data.write_str("publickey-hostbound-v00@openssh.com");
    data.write_bool(true);
    data.write_str(algorithm.ssh_name());
    data.write_bytes(blob);
    data.write_bytes(&host_key_blob);
    Ok(SignRequestPayload {
        key_blob: blob.to_vec(),
        ssh_data: data.into_bytes(),
        flags: 0,
        session_bind: Some(SessionBindProof {
            host_key_blob,
            signature_blob: host.sign_ssh(&session_id)?,
            session_id,
            is_forwarding_reported: false,
        }),
        forwarding_binds: vec![],
        desktop_hostname: "desktop".into(),
        unverified_context: UnverifiedDesktopContext {
            peer_process_name: Some("ssh".into()),
            peer_pid: Some(1234),
            target_host: Some("server.example".into()),
        },
    })
}
