use super::*;
use passhkey_crypto::{
    keys::{BiometricAuthPolicy, ProtectionTier, SoftwareKeyPair},
    ssh_wire::SshWriter,
};
use passhkey_protocol::{
    types::SignRequestPayload,
    wake::{Invite, Target},
};

pub(super) fn config() -> AndroidConfig {
    AndroidConfig {
        project_id: "sample-project".into(),
        app_id: "1:123:android:abc012".into(),
        sender_id: "123".into(),
        api_key: format!("AIza{}", "X".repeat(35)),
    }
}

fn setup_signing(
    shared: &SharedState,
    pairing_id: [u8; 16],
    agent_id: &DeviceIdentityKeyPair,
) -> anyhow::Result<(SignRequestPayload, SoftwareKeyPair)> {
    let now = unix_now();
    let user_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519)?;
    let user_pk = user_kp.public_key()?;
    let summary = PublicKeySummary {
        certificates: Vec::new(),
        key_id: "k1".into(),
        label: "primary".into(),
        algorithm: SshKeyAlgorithm::Ed25519,
        ssh_public_key_blob: user_pk.to_ssh_blob(),
        fingerprint_sha256: user_pk.fingerprint_sha256(),
        protection_tier: ProtectionTier::HardwareSealedSoftwareKey,
        security_level: HardwareSecurityLevel::StrongBox,
        auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
        invalidate_on_biometric_enrollment: false,
    };

    let mut w = SshWriter::new();
    w.write_bytes(b"session-id-plain");
    w.write_u8(50);
    w.write_str("jmgao");
    w.write_str("ssh-connection");
    w.write_str("publickey");
    w.write_bool(true);
    w.write_str(user_pk.algorithm_name());
    w.write_bytes(&user_pk.to_ssh_blob());

    let invite = Invite {
        broker: Broker::new("https://relay.example/wake")?.id(),
        target: Target {
            channel: random_bytes()?,
            key: random_bytes()?,
        },
    };
    let mut s = shared.lock().unwrap();
    let epoch = s.persisted.next_grant_epoch;
    s.persisted.next_grant_epoch = epoch + 1;
    let credentials =
        Credentials::issue(&s.phone_id, &agent_id.public_key()?, &invite, epoch, now)?;
    s.persisted.settings.allow_unverified_public_key = true;
    s.persisted.settings.ble_server_enabled = true;
    s.persisted.settings.remote_setup_complete = true;
    s.persisted.settings.remote_enabled = true;
    s.persisted.settings.wake_url = "https://relay.example/wake".into();
    s.persisted.remote.firebase = Some(config());
    s.persisted.keys.push(StoredMobileKey {
        summary,
        sealed_seed_b64: None,
        authorized_key_line: String::new(),
    });
    s.persisted.paired_desktops.push(PersistedPairedDesktop {
        pairing_id,
        pair_transcript_hash: vec![0; 64],
        hostname: "atlas".into(),
        agent_id_pk: agent_id.public_key()?,
        wake: Some(credentials.for_phone(PhoneBearer::from_bytes([9; 32]))),
        last_used_at: None,
        psk: PairingPsk::from_bytes([0x55; 48]),
        invitation_id: [7; 16],
    });
    s.save().map_err(anyhow::Error::msg)?;
    Ok((
        SignRequestPayload {
            key_blob: user_pk.to_ssh_blob(),
            ssh_data: w.into_bytes(),
            flags: 0,
            session_bind: None,
            forwarding_binds: Vec::new(),
            desktop_hostname: "atlas".into(),
            unverified_context: Default::default(),
        },
        user_kp,
    ))
}

const STREAM: [u8; 16] = [0x33; 16];
fn relay() -> ingress::Source {
    ingress::Source::Relay(STREAM)
}

fn load(path: &std::path::Path) -> anyhow::Result<SharedState> {
    Ok(Arc::new(Mutex::new(MobileAppState::load_or_create(
        path.to_path_buf(),
    )?)))
}

fn test_path(label: &str) -> anyhow::Result<PathBuf> {
    Ok(default_mobile_state_path(&std::env::temp_dir().join(
        format!("passhkey-{label}-{}", hex::encode(random_bytes::<8>()?)),
    )))
}

fn receive(
    shared: &SharedState,
    env: &PasshkeyEnvelope,
    source: ingress::Source,
) -> anyhow::Result<ingress::Outcome> {
    ingress::process::<tauri::Wry>(None, shared, env, source).map_err(anyhow::Error::msg)
}

fn connect_with(
    pool: &channel::ClientPool,
    shared: &SharedState,
    pairing: [u8; 16],
    relay_path: bool,
    import: bool,
) -> anyhow::Result<channel::Client> {
    let mut client = {
        let state = shared.lock().unwrap();
        let snapshot = snapshot_pairing_for_envelope(&state.persisted, pairing, unix_now())
            .context("missing test pairing")?;
        if import {
            pool.checkout_fresh_import(pairing, snapshot.psk)?
        } else {
            pool.checkout(pairing, snapshot.psk)?
        }
    };
    let mut reply = None;
    while let Some((flight, handle)) = client.handshake(reply.as_ref())? {
        assert!(
            reply.is_none(),
            "a cold channel needs only one hello exchange"
        );
        let outcome = receive(
            shared,
            &flight,
            if relay_path {
                relay()
            } else {
                ingress::Source::Ble(None)
            },
        )?;
        assert!(!outcome.operational && outcome.view.is_none());
        let next = outcome.reply.context("missing handshake reply")?;
        assert_eq!(next.header.route_handle, handle);
        assert_eq!(next.header.kind, EnvelopeKind::Operational);
        reply = Some(next);
    }
    Ok(client)
}

fn connect(
    pool: &channel::ClientPool,
    shared: &SharedState,
    pairing: [u8; 16],
    relay_path: bool,
) -> anyhow::Result<channel::Client> {
    connect_with(pool, shared, pairing, relay_path, false)
}

fn request(
    client: &mut channel::Client,
    seq: u128,
    payload: InnerPayload,
) -> anyhow::Result<PasshkeyEnvelope> {
    client
        .request(seq.to_le_bytes(), unix_now() + 60, payload)
        .map(|(env, _)| env)
}

#[test]
fn retained_relay_approval_deduplicates_and_cannot_reauthorize_after_process_death()
-> anyhow::Result<()> {
    let path = test_path("resume")?;
    let shared = load(&path)?;
    let pairing = [0x11; 16];
    let agent = DeviceIdentityKeyPair::generate()?;
    let (sign, user_key) = setup_signing(&shared, pairing, &agent)?;
    let original_psk = shared.lock().unwrap().persisted.paired_desktops[0]
        .psk
        .clone();
    let pool = channel::ClientPool::default();
    let mut client = connect(&pool, &shared, pairing, true)?;
    let payload = InnerPayload::SignRequest(sign.clone());
    let env = request(&mut client, 1, payload.clone())?;
    let result = receive(&shared, &env, relay())?;
    assert!(result.operational && result.deferred && result.reply.is_none());
    let handle = result.view.context("expected approval")?.request_handle;
    for source in [relay(), ingress::Source::Ble(Some("alternate-path".into()))] {
        let relay_retry = matches!(source, ingress::Source::Relay(_));
        let duplicate = receive(&shared, &env, source)?;
        assert_eq!(duplicate.deferred, relay_retry);
        assert!(duplicate.view.is_none() && duplicate.reply.is_none() && !duplicate.operational);
    }
    let reply = {
        let mut st = shared.lock().unwrap();
        let desc = st.persisted.remote.sessions[&handle].clone();
        assert_eq!(desc.stream, STREAM);
        assert_eq!(desc.digest, env.digest_sha512());
        assert!(pending_matches(&st, &handle, &desc, unix_now())?);
        let mut different_stream = desc.clone();
        different_stream.stream = [0; 16];
        assert!(pending_matches(&st, &handle, &different_stream, unix_now()).is_err());
        let mut different_digest = desc.clone();
        different_digest.digest[0] ^= 1;
        assert!(pending_matches(&st, &handle, &different_digest, unix_now()).is_err());
        assert!(pending_matches(&st, &handle, &desc, desc.expires).is_err());
        st.persisted.settings.wake_url = "https://relay.example/other".into();
        assert!(pending_matches(&st, &handle, &desc, unix_now()).is_err());
        st.persisted.settings.wake_url = "https://relay.example/wake".into();
        let signature = STANDARD.encode(user_key.sign_ssh(&sign.ssh_data)?);
        assert!(
            st.approve_and_respond(&handle, None, Some(&signature), None)
                .is_err()
        );
        st.begin_sign_approval(&handle, unix_now())
            .map_err(anyhow::Error::msg)?;
        let (_, reply, _) = st
            .approve_and_respond(&handle, None, Some(&signature), None)
            .map_err(anyhow::Error::msg)?;
        assert_eq!(st.persisted.paired_desktops[0].psk, original_psk);
        reply
    };
    for source in [relay(), ingress::Source::Ble(None)] {
        let cached = receive(&shared, &env, source)?;
        assert!(cached.operational && !cached.deferred && cached.view.is_none());
        assert_eq!(cached.reply.as_ref(), Some(&reply));
    }
    let InnerPayload::SignResponse(SignResponsePayload::Approved { ssh_signature_blob }) =
        client.response(&reply)?
    else {
        anyhow::bail!("unexpected TLS sign response");
    };
    user_key
        .public_key()?
        .verify_ssh_signature(&sign.ssh_data, &ssh_signature_blob)?;
    pool.checkin(client);

    let mut client = connect(&pool, &shared, pairing, true)?;
    let pending = request(&mut client, 2, payload.clone())?;
    let pending_handle = receive(&shared, &pending, relay())?
        .view
        .context("missing second prompt")?
        .request_handle;

    // A new state has neither a TLS stream nor a live approval, even when
    // the notification and its original relay ciphertext are still around.
    let restarted = load(&path)?;
    {
        let mut st = restarted.lock().unwrap();
        assert!(st.persisted.remote.sessions.is_empty());
        assert!(st.begin_sign_approval(&pending_handle, unix_now()).is_err());
        assert!(st.deny_and_respond(&pending_handle).is_err());
        assert_eq!(st.persisted.request_counters[&pairing], 2);
        assert_eq!(st.persisted.paired_desktops[0].psk, original_psk);
    }
    assert!(receive(&restarted, &pending, relay()).is_err());
    let mut fresh = connect(&pool, &restarted, pairing, true)?;
    assert!(
        receive(
            &restarted,
            &request(&mut fresh, 2, payload.clone())?,
            relay()
        )?
        .view
        .is_none()
    );

    // The retained process can still cancel while biometrics is in flight.
    shared
        .lock()
        .unwrap()
        .begin_sign_approval(&pending_handle, unix_now())
        .map_err(anyhow::Error::msg)?;
    let cancel = client.cancel("interrupted".into())?;
    assert_eq!(
        receive(&shared, &cancel, relay())?.dismissed,
        std::slice::from_ref(&pending_handle)
    );
    assert!(
        shared
            .lock()
            .unwrap()
            .finish_sign_approval(&pending_handle, None, None)
            .is_err()
    );
    assert!(receive(&shared, &pending, relay()).is_err());

    let mut fresh = connect(&pool, &shared, pairing, true)?;
    let pending = request(&mut fresh, 3, payload)?;
    let handle = receive(&shared, &pending, relay())?
        .view
        .context("missing prompt before unpair")?
        .request_handle;
    let mut st = shared.lock().unwrap();
    st.requests.cancel_for_pairing(pairing);
    st.persisted.paired_desktops.clear();
    st.save().map_err(anyhow::Error::msg)?;
    assert!(st.deny_and_respond(&handle).is_err());
    assert!(
        st.respond_sign(
            pending.digest_sha512(),
            SignResponsePayload::Denied {
                reason: "unpaired".into()
            }
        )
        .is_err()
    );
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}

#[test]
fn sync_commits_replay_floor_and_failed_save_never_exposes_a_prompt() -> anyhow::Result<()> {
    let path = test_path("sync")?;
    let shared = load(&path)?;
    let pairing = [7; 16];
    let agent = DeviceIdentityKeyPair::generate()?;
    let (sign, _) = setup_signing(&shared, pairing, &agent)?;
    let sign = InnerPayload::SignRequest(sign);
    let pool = channel::ClientPool::default();
    let mut client = connect(&pool, &shared, pairing, false)?;
    let sync = request(&mut client, 3, InnerPayload::KeySyncRequest { page: 0 })?;
    let reply = receive(&shared, &sync, ingress::Source::Ble(None))?
        .reply
        .context("missing sync page")?;
    assert!(matches!(
        client.response(&reply)?,
        InnerPayload::KeySyncResponse(_)
    ));
    pool.checkin(client);

    let restarted = load(&path)?;
    assert_eq!(
        restarted.lock().unwrap().persisted.request_counters[&pairing],
        3
    );
    assert!(receive(&restarted, &sync, ingress::Source::Ble(None)).is_err());
    let new_pool = channel::ClientPool::default();
    let mut client = connect(&new_pool, &restarted, pairing, false)?;
    let replay = request(&mut client, 2, sign.clone())?;
    assert!(
        receive(&restarted, &replay, ingress::Source::Ble(None))?
            .view
            .is_none()
    );

    let mut client = connect(&new_pool, &restarted, pairing, false)?;
    let failed = request(&mut client, 4, sign.clone())?;
    let handle = request_manager::make_request_handle(pairing, 4u128.to_le_bytes());
    restarted.lock().unwrap().state_path = path.join("not-a-directory");
    assert!(receive(&restarted, &failed, relay()).is_err());
    {
        let mut st = restarted.lock().unwrap();
        assert!(!st.persisted.remote.sessions.contains_key(&handle));
        assert!(st.requests.peek_view_by_handle(&handle).is_none());
        assert!(st.requests.is_terminal(pairing, &4u128.to_le_bytes()));
        st.state_path = path.clone();
    }
    assert_eq!(
        load(&path)?.lock().unwrap().persisted.request_counters[&pairing],
        3
    );
    let mut client = connect(&new_pool, &restarted, pairing, false)?;
    let next = request(&mut client, 5, sign)?;
    let handle = receive(&restarted, &next, ingress::Source::Ble(None))?
        .view
        .context("missing new prompt")?
        .request_handle;
    let (_, denied) = restarted
        .lock()
        .unwrap()
        .deny_and_respond(&handle)
        .map_err(anyhow::Error::msg)?;
    assert!(
        matches!(client.response(&denied)?, InnerPayload::SignResponse(SignResponsePayload::Denied { reason }) if reason == SignResponsePayload::USER_DENIED)
    );
    assert_eq!(
        load(&path)?.lock().unwrap().persisted.request_counters[&pairing],
        5
    );
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}

#[test]
fn tls_cancel_that_overtakes_request_consumes_counter_without_a_prompt() -> anyhow::Result<()> {
    let path = test_path("early-cancel")?;
    let shared = load(&path)?;
    let pairing = [0x28; 16];
    let agent = DeviceIdentityKeyPair::generate()?;
    let (sign, _) = setup_signing(&shared, pairing, &agent)?;
    let pool = channel::ClientPool::default();
    let mut client = connect(&pool, &shared, pairing, true)?;
    let sign = request(&mut client, 7, InnerPayload::SignRequest(sign))?;
    let cancel = client.cancel("lost interest".into())?;
    let early = receive(&shared, &cancel, relay())?;
    assert!(!early.operational && !early.deferred && early.view.is_none());
    assert!(shared.lock().unwrap().persisted.request_counters.is_empty());
    let joined = receive(&shared, &sign, ingress::Source::Ble(None))?;
    assert!(joined.operational && joined.view.is_none() && joined.reply.is_none());
    assert_eq!(
        load(&path)?.lock().unwrap().persisted.request_counters[&pairing],
        7
    );
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}

#[test]
fn disabling_relay_cancels_retained_approvals_but_preserves_ble() -> anyhow::Result<()> {
    let path = test_path("remote-off")?;
    let shared = load(&path)?;
    let pairing = [1; 16];
    let agent = DeviceIdentityKeyPair::generate()?;
    let (sign, _) = setup_signing(&shared, pairing, &agent)?;
    let sign = InnerPayload::SignRequest(sign);
    let pool = channel::ClientPool::default();
    let mut one = connect(&pool, &shared, pairing, true)?;
    let mut two = connect(&pool, &shared, pairing, false)?;
    let mut three = connect(&pool, &shared, pairing, true)?;
    let first = request(&mut one, 1, sign.clone())?;
    let cold = receive(&shared, &first, relay())?
        .view
        .context("background prompt")?
        .request_handle;
    let third = request(&mut three, 3, sign.clone())?;
    let warm = receive(&shared, &third, relay())?
        .view
        .context("relay prompt")?
        .request_handle;
    let second = request(&mut two, 2, sign)?;
    let local = receive(&shared, &second, ingress::Source::Ble(None))?
        .view
        .context("reordered BLE prompt")?
        .request_handle;
    let duplicate = receive(&shared, &second, relay())?;
    assert!(duplicate.deferred && duplicate.view.is_none() && duplicate.reply.is_none());
    {
        let mut s = shared.lock().unwrap();
        s.requests
            .begin_authorizing(&warm, &[pairing], unix_now())?;
        s.state_path = path.join("not-a-directory");
        assert!(setup::commit(&mut s, None).is_err());
        assert!(setup::enabled(&s.persisted));
        assert_eq!(s.persisted.remote.sessions.len(), 2);
        assert!(s.requests.authorizing(&warm).is_some());

        s.state_path = path.clone();
        let (settings, mut cancelled) = setup::commit(&mut s, None)?;
        cancelled.signs.sort();
        assert_eq!(cancelled.signs, [cold, warm.clone()]);
        assert!(!settings.remote_enabled);
        assert!(s.requests.authorizing(&warm).is_none());
        assert!(s.requests.pending_by_handle(&local, unix_now()).is_some());
        assert!(s.persisted.remote.sessions.is_empty());
        let (_, denied) = s.deny_and_respond(&local).map_err(anyhow::Error::msg)?;
        assert!(matches!(
            two.response(&denied)?,
            InnerPayload::SignResponse(SignResponsePayload::Denied { .. })
        ));
    }
    assert!(receive(&shared, &first, relay()).is_err());
    assert!(receive(&shared, &third, relay()).is_err());
    assert!(
        load(&path)?
            .lock()
            .unwrap()
            .persisted
            .remote
            .sessions
            .is_empty()
    );
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}

#[test]
fn disabling_ble_revokes_only_ble_work_after_a_successful_save() -> anyhow::Result<()> {
    let path = test_path("ble-off")?;
    let shared = load(&path)?;
    let pairing = [1; 16];
    let (sign, _) = setup_signing(&shared, pairing, &DeviceIdentityKeyPair::generate()?)?;
    let pool = channel::ClientPool::default();
    let mut local = connect(&pool, &shared, pairing, false)?;
    let mut remote = connect(&pool, &shared, pairing, true)?;
    let first = request(&mut local, 1, InnerPayload::SignRequest(sign.clone()))?;
    let handle = receive(&shared, &first, ingress::Source::Ble(None))?
        .view
        .context("BLE prompt")?
        .request_handle;
    let second = request(&mut remote, 2, InnerPayload::SignRequest(sign))?;
    let other = receive(&shared, &second, relay())?
        .view
        .context("relay prompt")?
        .request_handle;
    let now = unix_now();
    {
        let mut s = shared.lock().unwrap();
        s.begin_sign_approval(&handle, now)
            .map_err(anyhow::Error::msg)?;
        let cert = 3u128.to_le_bytes();
        let prepare = 4u128.to_le_bytes();
        for (id, kind) in [
            (cert, request_manager::PendingImportKind::Certificate),
            (prepare, request_manager::PendingImportKind::PrivateKey),
        ] {
            assert!(
                s.requests
                    .tracker
                    .consume_import(pairing, id, now + 60, now)
            );
            s.requests.register_pending_import(
                pairing,
                id,
                [id[0]; 64],
                ArrivalTransport::BluetoothLe,
                kind,
                now + 60,
                None,
            );
        }
        let prepare_handle = request_manager::make_request_handle(pairing, prepare);
        s.requests
            .retain_wrapping_grant(
                &prepare_handle,
                "wrapped".into(),
                vec![1, 2, 3],
                false,
                now + 60,
            )
            .map_err(anyhow::Error::msg)?;
        s.requests.finish_pending_import(pairing, prepare);
        let disable = |s: &mut MobileAppState| {
            s.commit_policy(|next, _| {
                next.settings.ble_server_enabled = false;
                Ok(())
            })
        };
        s.state_path = path.join("not-a-directory");
        assert!(disable(&mut s).is_err());
        assert!(s.requests.authorizing(&handle).is_some());
        assert!(s.requests.import_claim_valid(pairing, &cert));
        assert_eq!(
            s.requests
                .clone()
                .begin_wrapped_install(pairing, "wrapped", now)
                .map_err(anyhow::Error::msg)?,
            (prepare_handle, vec![1, 2, 3], false)
        );
        s.state_path = path.clone();
        assert_eq!(
            disable(&mut s).map_err(anyhow::Error::msg)?.signs,
            std::slice::from_ref(&handle)
        );
        assert!(!s.requests.import_claim_valid(pairing, &cert));
        assert!(
            s.requests
                .begin_wrapped_install(pairing, "wrapped", now)
                .is_err()
        );
        assert!(s.finish_sign_approval(&handle, None, None).is_err());
        assert!(s.begin_sign_approval(&handle, now).is_err());
        assert!(s.deny_and_respond(&handle).is_err());
        assert!(s.deny_and_respond(&other).is_ok());
    }
    assert!(receive(&shared, &first, ingress::Source::Ble(None)).is_err());
    assert!(connect(&channel::ClientPool::default(), &shared, pairing, false).is_err());
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}

#[test]
fn certificate_changes_invalidate_only_dependent_sign_prompts() -> anyhow::Result<()> {
    use ssh_key::{PrivateKey, PublicKey, certificate::Builder, private::Ed25519Keypair};

    let path = test_path("sign-certificate")?;
    let shared = load(&path)?;
    let pairing = [8; 16];
    let agent = DeviceIdentityKeyPair::generate()?;
    let (mut sign, _) = setup_signing(&shared, pairing, &agent)?;
    let now = unix_now();
    let ca = PrivateKey::new(Ed25519Keypair::from_seed(&[1; 32]).into(), "")?;
    let subject = PublicKey::from_bytes(&sign.key_blob)?;
    let mut builder = Builder::new(vec![1; 32], subject.key_data().clone(), now, now + 30)?;
    builder.valid_principal("jmgao")?;
    let cert = passhkey_crypto::openssh::UserCertificate::parse(&builder.sign(&ca)?.to_openssh()?)?;
    let fingerprint = cert.details().fingerprint.clone();
    let mut w = SshWriter::new();
    w.write_bytes(b"certificate-session");
    w.write_u8(50);
    w.write_str("jmgao");
    w.write_str("ssh-connection");
    w.write_str("publickey");
    w.write_bool(true);
    w.write_str(cert.algorithm());
    w.write_bytes(cert.blob());
    shared.lock().unwrap().persisted.keys[0]
        .summary
        .certificates = vec![cert];

    let pool = channel::ClientPool::default();
    let prompt = |seq, sign| -> anyhow::Result<_> {
        let mut client = connect(&pool, &shared, pairing, true)?;
        let env = request(&mut client, seq, InnerPayload::SignRequest(sign))?;
        receive(&shared, &env, relay())?
            .view
            .context("missing prompt")
    };
    let raw = prompt(1, sign.clone())?;
    sign.ssh_data = w.into_bytes();
    let view = prompt(2, sign)?;
    let handle = &view.request_handle;
    let mut s = shared.lock().unwrap();
    assert_eq!(view.expires_at, now + 30);
    let mut expiring = s.requests.clone();
    expiring.begin_authorizing(handle, &[pairing], now)?;
    assert!(expiring.expire_stale_with_views(now + 29).signs.is_empty());
    expiring.begin_authorizing(&raw.request_handle, &[pairing], now + 30)?;
    assert!(expiring.authorizing(handle).is_none());
    let expired = expiring.expire_stale_with_views(now + 30);
    assert_eq!(expired.signs.len(), 1);
    assert_eq!(&expired.signs[0].view.request_handle, handle);

    let cert = s.persisted.keys[0].summary.certificates.pop().unwrap();
    assert!(s.begin_sign_approval(handle, now).is_err());
    s.persisted.keys[0].summary.certificates.push(cert);
    s.begin_sign_approval(handle, now)
        .map_err(anyhow::Error::msg)?;
    s.state_path = path.join("not-a-directory");
    assert!(s.remove_certificate("k1", &fingerprint).is_err());
    assert!(s.requests.authorizing(handle).is_some());
    assert!(s.persisted.remote.sessions.contains_key(handle));
    s.state_path = path.clone();
    let (dismissed, _) = s
        .remove_certificate("k1", &fingerprint)
        .map_err(anyhow::Error::msg)?;
    assert_eq!(dismissed, std::slice::from_ref(handle));
    assert!(!s.persisted.remote.sessions.contains_key(handle));
    assert!(s.requests.peek_view_by_handle(handle).is_none());
    assert_eq!(s.requests.cancel_for_key("k1").0, [raw.request_handle]);
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}

#[test]
fn background_certificate_is_deferred_once_but_private_import_is_rejected() -> anyhow::Result<()> {
    use passhkey_protocol::types::{KeyImportReply, KeyImportRequest};
    use ssh_key::{PrivateKey, certificate::Builder, private::Ed25519Keypair};

    let path = test_path("cert")?;
    let shared = load(&path)?;
    let pairing = [7; 16];
    let agent = DeviceIdentityKeyPair::generate()?;
    setup_signing(&shared, pairing, &agent)?;
    let now = unix_now();
    let ca = PrivateKey::new(Ed25519Keypair::from_seed(&[1; 32]).into(), "")?;
    let mut builder = Builder::new(
        vec![1; 32],
        ca.public_key().key_data().clone(),
        now,
        now + 60,
    )?;
    builder.valid_principal("alice")?;
    let certificate =
        passhkey_crypto::openssh::UserCertificate::parse(&builder.sign(&ca)?.to_openssh()?)?;
    let cert_payload =
        InnerPayload::KeyImportRequest(KeyImportRequest::ReplaceCertificate { certificate });
    let pool = channel::ClientPool::default();
    let mut cert_client = connect(&pool, &shared, pairing, true)?;
    let cert = request(&mut cert_client, 42, cert_payload.clone())?;
    let pending = receive(&shared, &cert, relay())?;
    assert!(pending.import.is_some() && pending.reply.is_none());
    let valid = || {
        shared
            .lock()
            .unwrap()
            .requests
            .import_claim_valid(pairing, &42u128.to_le_bytes())
    };
    assert!(valid());
    let duplicate = receive(&shared, &cert, relay())?;
    assert!(duplicate.deferred && duplicate.import.is_none() && duplicate.reply.is_none());

    let mut other = connect(&pool, &shared, pairing, true)?;
    let other_cert = request(&mut other, 43, cert_payload.clone())?;
    let other_job = receive(&shared, &other_cert, relay())?
        .import
        .context("missing second cert job")?;
    receive(
        &shared,
        &other.cancel("other request cancelled".into())?,
        relay(),
    )?;
    assert!(other_job().is_err());
    assert!(valid());
    receive(&shared, &cert_client.cancel("interrupted".into())?, relay())?;
    assert!(!valid());
    drop(pending);

    let mut private_client = connect_with(&pool, &shared, pairing, true, true)?;
    let private = request(
        &mut private_client,
        44,
        InnerPayload::KeyImportRequest(KeyImportRequest::PrepareImport {
            public_blob: ca.public_key().to_bytes()?,
            challenge: [1; 32],
            skip_attestation: false,
        }),
    )?;
    let rejected = receive(&shared, &private, relay())?;
    assert!(rejected.import.is_none());
    assert!(matches!(
        private_client.response(&rejected.reply.context("missing private import denial")?)?,
        InnerPayload::KeyImportReply(KeyImportReply::Rejected),
    ));
    assert!(
        !shared
            .lock()
            .unwrap()
            .requests
            .import_claim_valid(pairing, &44u128.to_le_bytes())
    );

    let mut cert_client = connect(&pool, &shared, pairing, true)?;
    let cert = request(&mut cert_client, 45, cert_payload.clone())?;
    let job = receive(&shared, &cert, relay())?
        .import
        .context("missing cert job")?;
    assert!(matches!(
        cert_client.response(&job()?)?,
        InnerPayload::KeyImportReply(KeyImportReply::Rejected)
    ));

    let restarted = load(&path)?;
    assert_eq!(
        restarted.lock().unwrap().persisted.request_counters[&pairing],
        45
    );
    assert!(receive(&restarted, &cert, relay()).is_err());
    let mut fresh = connect(&channel::ClientPool::default(), &restarted, pairing, true)?;
    let replay = receive(&restarted, &request(&mut fresh, 45, cert_payload)?, relay())?;
    assert!(replay.import.is_none() && replay.reply.is_none());
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}

#[test]
fn tls_pairing_retries_are_live_only_and_persist_psk_before_ack() -> anyhow::Result<()> {
    use passhkey_protocol::pairing::{DesktopPairing, RelayOffer};

    for uses_relay in [false, true] {
        let path = test_path("tls-pair")?;
        let shared = load(&path)?;
        let now = unix_now();
        let agent = DeviceIdentityKeyPair::generate()?;
        let wake_url = "https://relay.example/wake";
        let offer = uses_relay
            .then(|| RelayOffer::new(Broker::new(wake_url).unwrap().id(), [1; 32]))
            .transpose()?;
        let qr = PairingQrUri::new(
            agent.public_key()?.sha256_hash(),
            now + 120,
            "pairing-client".into(),
            offer,
        )?;
        let ble_guard = if uses_relay {
            None
        } else {
            shared.lock().unwrap().persisted.settings.ble_server_enabled = true;
            let guard = begin_ble_pairing_advertising(
                &shared,
                &qr,
                "phone".into(),
                |_| Ok(()),
                |_| {},
                || {},
            )
            .map_err(anyhow::Error::msg)?;
            assert!(
                begin_ble_pairing_advertising(
                    &shared,
                    &qr,
                    "phone".into(),
                    |_| Ok(()),
                    |_| {},
                    || {}
                )
                .is_err()
            );
            Some(guard)
        };
        let (mut desktop, hello) = DesktopPairing::start(&qr, &agent, true)?;
        let hello_bytes = hello.to_ble_bytes();
        let (mut phone, server) = {
            let mut s = shared.lock().unwrap();
            s.persisted.settings.wake_url = wake_url.into();
            s.persisted.settings.remote_setup_complete = uses_relay;
            s.persisted.settings.remote_enabled = uses_relay;
            s.persisted.remote.firebase = uses_relay.then(config);
            pairing_ack::LivePairing::start(&s.persisted, hello.clone(), &qr, now)?
        };
        assert_eq!(phone.repeat_hello(&hello_bytes, now)?, server);
        assert!(phone.repeat_hello(&hello_bytes, qr.expires_at).is_err());
        let (_, other_hello) = DesktopPairing::start(&qr, &agent, true)?;
        assert!(
            phone
                .repeat_hello(&other_hello.to_ble_bytes(), now)
                .is_err()
        );
        let finished = desktop.continue_handshake(&server, now)?;
        let (ack, pairing) = {
            let mut s = shared.lock().unwrap();
            // Cover both a missed expiry tick and a still-live invitation
            // superseded by the same desktop.
            let other = DeviceIdentityKeyPair::generate()?;
            s.persisted.pending_pairings.push(PersistedPendingPairing {
                pairing_id: [9; 16],
                pair_transcript_hash: vec![7; 64],
                hostname: "previous".into(),
                agent_id_pk: if uses_relay {
                    agent.public_key()?
                } else {
                    other.public_key()?
                },
                wake: None,
                expires_at: if uses_relay { now + 60 } else { now - 1 },
                psk: PairingPsk::from_bytes([8; 48]),
                invitation_id: [8; 16],
            });
            assert!(phone.prepare_ack(&s, &finished, &qr, now)?.is_none());
            let epoch_before = s.persisted.next_grant_epoch;
            s.state_path = path.join("not-a-directory");
            assert!(
                phone
                    .acknowledge(&mut s, &finished, &qr, "phone", vec![], now)
                    .is_err()
            );
            assert_eq!(s.persisted.pending_pairings[0].pairing_id, [9; 16]);
            assert_eq!(s.persisted.next_grant_epoch, epoch_before);
            assert!(phone.pairing_id().is_none());
            s.state_path = path.clone();
            let (ack, id, _) = phone.acknowledge(&mut s, &finished, &qr, "phone", vec![], now)?;
            assert_eq!(s.persisted.pending_pairings.len(), 1);
            assert_eq!(
                s.persisted.next_grant_epoch,
                epoch_before + u64::from(uses_relay)
            );
            let (retry_ack, retry_id, _) =
                phone.acknowledge(&mut s, &finished, &qr, "renamed", vec![], now)?;
            assert_eq!((retry_ack, retry_id), (ack.clone(), id));
            let mut changed = finished.clone();
            changed.bytes[0] ^= 1;
            assert!(
                phone
                    .acknowledge(&mut s, &changed, &qr, "phone", vec![], now)
                    .is_err()
            );
            assert!(
                phone
                    .acknowledge(&mut s, &finished, &qr, "phone", vec![], qr.expires_at)
                    .is_err()
            );
            (ack, id)
        };
        let accepted = desktop.verify_ack(&ack, now)?;
        let (payload, desktop_id, hash, desktop_psk) = (
            accepted.payload,
            accepted.pairing_id,
            accepted.transcript,
            accepted.psk,
        );
        assert_eq!(desktop_id, pairing);
        assert_eq!(payload.wake.is_some(), uses_relay);
        assert_eq!(accepted.wake.is_some(), uses_relay);
        let phone_pk = shared.lock().unwrap().phone_id.public_key()?;
        assert_eq!(payload.phone_id_pk, phone_pk);
        let complete = desktop.complete(now)?;
        assert_eq!(complete.header.kind, EnvelopeKind::PairComplete);
        assert!(receive(&shared, &complete, ingress::Source::Ble(None)).is_err());

        if let Some(mut guard) = ble_guard {
            // The phone UI has already returned a pending pairing and restored
            // rolling advertising; the GATT link can still deliver completion.
            shared.lock().unwrap().pending_qr.as_mut().unwrap().session = Some(phone);
            guard.keep_live = true;
            drop(guard);
            let mut s = shared.lock().unwrap();
            assert!(s.pending_qr.is_none());
            let (mut attempt, foreground) = s
                .take_ble_pairing(qr.channel_id)
                .context("missing live BLE TLS")?;
            assert!(!foreground);
            assert_eq!(attempt.qr.seed, [0; 32]);
            let phone = attempt.session.as_mut().unwrap();
            s.state_path = path.join("not-a-directory");
            assert!(phone.complete(&mut s, &complete, now).is_err());
            assert!(s.persisted.paired_desktops.is_empty());
            assert_eq!(s.persisted.pending_pairings[0].psk, desktop_psk);
            s.state_path = path.clone();
            phone.complete(&mut s, &complete, now)?;
            phone.complete(&mut s, &complete, now)?;
            let grace_end = now + pairing_ack::COMPLETED_BLE_PAIRING_GRACE_SECS;
            assert!(grace_end < qr.expires_at);
            assert!(phone.complete(&mut s, &complete, grace_end).is_err());
            s.return_ble_pairing(attempt, foreground);
            s.prune_ble_pairings(grace_end - 1);
            assert_eq!(s.retained_ble_pairings.len(), 1);
            s.prune_ble_pairings(grace_end);
            assert!(s.retained_ble_pairings.is_empty());
        } else {
            // Relay loses PairComplete and the TLS state with process death.
            // A fresh PSK-authenticated operation must heal the pending record.
            drop(phone);
        }
        drop(shared);
        let restarted = load(&path)?;
        {
            let s = restarted.lock().unwrap();
            if uses_relay {
                let pending = &s.persisted.pending_pairings[0];
                assert_eq!(pending.psk, desktop_psk);
                assert_eq!(pending.pair_transcript_hash, hash);
                assert!(s.persisted.paired_desktops.is_empty());
            }
            assert!(pairing_ack::LivePairing::start(&s.persisted, hello, &qr, now).is_err());
        }
        let data_path = || {
            if uses_relay {
                relay()
            } else {
                ingress::Source::Ble(None)
            }
        };
        let pool = channel::ClientPool::default();
        let mut wrong = *desktop_psk.as_bytes();
        wrong[0] ^= 1;
        let mut wrong_client = pool.checkout(pairing, &PairingPsk::from_bytes(wrong))?;
        let (wrong_hello, _) = wrong_client.handshake(None)?.context("missing TLS hello")?;
        assert!(receive(&restarted, &wrong_hello, data_path()).is_err());

        let mut client = pool.checkout(pairing, &desktop_psk)?;
        let (hello_flight, _) = client.handshake(None)?.context("missing TLS hello")?;
        let hello_reply = receive(&restarted, &hello_flight, data_path())?
            .reply
            .context("missing TLS response")?;
        assert!(client.handshake(Some(&hello_reply))?.is_none());
        if uses_relay {
            assert!(
                restarted
                    .lock()
                    .unwrap()
                    .persisted
                    .paired_desktops
                    .is_empty()
            );
        }
        let sync = request(&mut client, 1, InnerPayload::KeySyncRequest { page: 0 })?;
        let reply = receive(&restarted, &sync, data_path())?
            .reply
            .context("missing TLS sync response")?;
        assert!(matches!(
            client.response(&reply)?,
            InnerPayload::KeySyncResponse(_)
        ));

        let again = load(&path)?;
        let s = again.lock().unwrap();
        assert!(s.persisted.pending_pairings.is_empty());
        assert_eq!(s.persisted.paired_desktops[0].psk, desktop_psk);
        assert_eq!(s.persisted.paired_desktops[0].invitation_id, qr.channel_id);
        assert_eq!(s.persisted.request_counters[&pairing], 1);
        assert_eq!(
            s.persisted
                .activity
                .iter()
                .filter(|a| a.kind == ActivityKind::ClientPaired)
                .count(),
            1
        );
        std::fs::remove_dir_all(path.parent().unwrap())?;
    }
    Ok(())
}

#[test]
fn operational_ingress_rejects_wrong_version_or_kind() -> anyhow::Result<()> {
    let path = test_path("wrong-header")?;
    let shared = load(&path)?;
    let pairing = [4; 16];
    setup_signing(&shared, pairing, &DeviceIdentityKeyPair::generate()?)?;
    let pool = channel::ClientPool::default();
    let mut client = pool.checkout(pairing, &PairingPsk::from_bytes([0x55; 48]))?;
    let (mut env, _) = client.handshake(None)?.context("missing TLS hello")?;
    for (version, kind) in [
        (2, EnvelopeKind::Operational),
        (1, EnvelopeKind::PairComplete),
    ] {
        env.header.version = version;
        env.header.kind = kind;
        for source in [relay(), ingress::Source::Ble(None)] {
            let err = receive(&shared, &env, source)
                .err()
                .context("invalid envelope accepted")?;
            assert!(
                err.to_string()
                    .contains("requires an operational TLS envelope")
            );
        }
    }
    assert!(shared.lock().unwrap().persisted.request_counters.is_empty());
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}

#[test]
fn paired_phone_eligibility_binds_grants_to_desktop_identities() -> anyhow::Result<()> {
    let now = unix_now();
    let dir = std::env::temp_dir().join(format!(
        "passhkey-room-{}",
        hex::encode(random_bytes::<8>()?)
    ));
    let mut s = MobileAppState::load_or_create(default_mobile_state_path(&dir))?;
    let agent = DeviceIdentityKeyPair::generate()?;
    let other = DeviceIdentityKeyPair::generate()?;
    let invite = Invite {
        broker: Broker::new("https://relay.example")?.id(),
        target: Target {
            channel: random_bytes()?,
            key: random_bytes()?,
        },
    };
    let first = [1; 16];
    let second = [2; 16];
    let grant_a = Credentials::issue(&s.phone_id, &agent.public_key()?, &invite, 1, now)?;
    let grant_b = Credentials::issue(&s.phone_id, &other.public_key()?, &invite, 2, now)?;
    s.persisted.next_grant_epoch = 3;
    s.persisted.settings.remote_setup_complete = true;
    s.persisted.settings.remote_enabled = true;
    s.persisted.settings.wake_url = "https://relay.example".into();
    s.persisted.remote.firebase = Some(config());
    s.persisted.paired_desktops.push(PersistedPairedDesktop {
        pairing_id: first,
        pair_transcript_hash: vec![],
        hostname: "one".into(),
        agent_id_pk: agent.public_key()?,
        wake: Some(grant_a.clone().for_phone(PhoneBearer::from_bytes([9; 32]))),
        last_used_at: None,
        psk: PairingPsk::from_bytes([1; 48]),
        invitation_id: [7; 16],
    });
    s.persisted.pending_pairings.push(PersistedPendingPairing {
        pairing_id: second,
        pair_transcript_hash: vec![],
        hostname: "two".into(),
        agent_id_pk: other.public_key()?,
        wake: Some(grant_b.for_phone(PhoneBearer::from_bytes([8; 32]))),
        expires_at: now + 60,
        psk: PairingPsk::from_bytes([2; 48]),
        invitation_id: [7; 16],
    });
    let eligible = |s: &MobileAppState, at| {
        eligible_grants(&s.persisted, at)
            .map(|(pid, _, desktop)| (pid, desktop.clone()))
            .collect::<Vec<_>>()
    };
    let one = (first, agent.public_key()?);
    let two = (second, other.public_key()?);
    assert_eq!(eligible(&s, now), vec![one.clone(), two.clone()]);
    assert_eq!(eligible(&s, now + 59), vec![one.clone(), two.clone()]);
    assert_eq!(eligible(&s, now + 60), vec![one]);
    assert!(eligible(&s, grant_a.expires()).is_empty());
    s.persisted.settings.remote_enabled = false;
    assert!(eligible(&s, now).is_empty());
    s.persisted.settings.remote_enabled = true;
    s.persisted.paired_desktops.clear();
    assert_eq!(eligible(&s, now), vec![two]);
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn remote_sessions_are_not_serialized_into_keystore_sealed_state() -> anyhow::Result<()> {
    let path = test_path("sessions-skip")?;
    let shared = load(&path)?;
    let pairing = [0x44; 16];
    let agent = DeviceIdentityKeyPair::generate()?;
    let (sign, _) = setup_signing(&shared, pairing, &agent)?;
    let pool = channel::ClientPool::default();
    let mut client = connect(&pool, &shared, pairing, true)?;
    let base_bytes = std::fs::read(&path)?;

    let env = request(&mut client, 1, InnerPayload::SignRequest(sign))?;
    let outcome = receive(&shared, &env, relay())?;
    let handle = outcome.view.context("expected view")?.request_handle;
    assert!(shared.lock().unwrap().persisted.remote.sessions.contains_key(&handle));

    // Encoding with populated in-memory `remote.sessions` must produce the exact same
    // sealed state size as encoding with `remote.sessions` empty.
    let mut with_sessions = shared.lock().unwrap().persisted.clone();
    let mut without_sessions = with_sessions.clone();
    without_sessions.remote.clear_sessions();
    let p1 = path.with_file_name("with_sessions.bin");
    let p2 = path.with_file_name("without_sessions.bin");
    with_sessions.save_atomic(&p1)?;
    without_sessions.save_atomic(&p2)?;
    assert_eq!(std::fs::read(&p1)?.len(), std::fs::read(&p2)?.len());
    assert!(!base_bytes.is_empty());
    with_sessions.remote.clear_sessions();
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}

#[test]
fn disabling_relay_cancels_pending_relay_imports_and_preserves_ble_imports() -> anyhow::Result<()> {
    let path = test_path("relay-import-cancel")?;
    let shared = load(&path)?;
    let pairing = [0x51; 16];
    let agent = DeviceIdentityKeyPair::generate()?;
    setup_signing(&shared, pairing, &agent)?;
    let now = unix_now();
    {
        let mut s = shared.lock().unwrap();
        let mk_inner = |seq: u128| passhkey_protocol::types::InnerEnvelope {
            msg_type: MsgType::KeyImport,
            pairing_id: pairing,
            msg_id: seq.to_le_bytes(),
            request_id: seq.to_le_bytes(),
            created_at: now,
            expires_at: now + 60,
            reply_handle: None,
            req_digest: None,
            payload: InnerPayload::KeySyncRequest { page: 0 },
        };
        assert!(s.requests.consume_import(&mk_inner(1), now));
        s.requests.register_pending_import(
            pairing,
            1u128.to_le_bytes(),
            [1; 64],
            ArrivalTransport::Relay,
            request_manager::PendingImportKind::Certificate,
            now + 60,
            None,
        );
        assert!(s.requests.consume_import(&mk_inner(2), now));
        s.requests.register_pending_import(
            pairing,
            2u128.to_le_bytes(),
            [2; 64],
            ArrivalTransport::BluetoothLe,
            request_manager::PendingImportKind::Certificate,
            now + 60,
            None,
        );
        setup::commit(&mut s, None)?;
        assert!(!s.requests.import_claim_valid(pairing, &1u128.to_le_bytes()));
        assert!(s.requests.import_claim_valid(pairing, &2u128.to_le_bytes()));
    }
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}

#[test]
fn cancel_request_returns_dismissed_even_when_save_fails() -> anyhow::Result<()> {
    let path = test_path("cancel-save-err")?;
    let shared = load(&path)?;
    let pairing = [0x52; 16];
    let agent = DeviceIdentityKeyPair::generate()?;
    let (sign, _) = setup_signing(&shared, pairing, &agent)?;
    let pool = channel::ClientPool::default();
    let mut client = connect(&pool, &shared, pairing, true)?;
    let env = request(&mut client, 1, InnerPayload::SignRequest(sign))?;
    let handle = receive(&shared, &env, relay())?
        .view
        .context("expected approval")?
        .request_handle;

    let activity_before = shared.lock().unwrap().persisted.activity.len();
    shared.lock().unwrap().state_path = path.join("not-a-directory");
    let cancel = client.cancel("user cancelled".into())?;
    let outcome = receive(&shared, &cancel, relay())?;
    assert_eq!(outcome.dismissed, vec![handle]);
    assert_eq!(
        shared.lock().unwrap().persisted.activity.len(),
        activity_before
    );
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}

#[test]
fn only_a_replayable_approval_commits_first_use_trust() -> anyhow::Result<()> {
    use passhkey_crypto::ssh_request::SessionBindProof;

    let path = test_path("approval-pin")?;
    let shared = load(&path)?;
    let pairing = [0x55; 16];
    let agent = DeviceIdentityKeyPair::generate()?;
    let (mut sign, user) = setup_signing(&shared, pairing, &agent)?;
    let host = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519)?;
    let host_blob = host.public_key()?.to_ssh_blob();
    let session = b"first-use-session";
    let mut w = SshWriter::new();
    w.write_bytes(session);
    w.write_u8(50);
    w.write_str("jmgao");
    w.write_str("ssh-connection");
    w.write_str("publickey-hostbound-v00@openssh.com");
    w.write_bool(true);
    w.write_str(user.public_key()?.algorithm_name());
    w.write_bytes(&sign.key_blob);
    w.write_bytes(&host_blob);
    sign.ssh_data = w.into_bytes();
    sign.session_bind = Some(SessionBindProof {
        session_id: session.to_vec(),
        signature_blob: host.sign_ssh(session)?,
        host_key_blob: host_blob,
        is_forwarding_reported: false,
    });
    let signature = STANDARD.encode(user.sign_ssh(&sign.ssh_data)?);

    for seq in [1, 2] {
        let mut client = connect(&channel::ClientPool::default(), &shared, pairing, true)?;
        let env = request(&mut client, seq, InnerPayload::SignRequest(sign.clone()))?;
        let handle = receive(&shared, &env, relay())?
            .view
            .context("missing prompt")?
            .request_handle;
        let mut s = shared.lock().unwrap();
        s.begin_sign_approval(&handle, unix_now())
            .map_err(anyhow::Error::msg)?;
        if seq == 1 {
            s.channel.retain(|_| false);
        }
        let result = s.approve_and_respond(&handle, None, Some(&signature), Some("prod"));
        assert!(s.requests.peek_view_by_handle(&handle).is_none());
        let disk = MobileAppState::load_or_create(path.clone())?;
        if seq == 1 {
            assert!(result.unwrap_err().contains("no longer active"));
            assert!(s.requests.known_hosts().is_empty());
            assert!(disk.persisted.known_hosts.is_empty());
            assert_eq!(disk.persisted.activity[0].kind, ActivityKind::SignFailed);
        } else {
            let (_, reply, _) = result.map_err(anyhow::Error::msg)?;
            assert_eq!(disk.persisted.known_hosts[0].host, "prod");
            assert_eq!(disk.persisted.activity[0].kind, ActivityKind::SignApproved);
            drop(s);
            // No delivery acknowledgement, but a retry can already obtain the signature.
            assert_eq!(receive(&shared, &env, relay())?.reply, Some(reply));
        }
    }
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}

#[test]
fn failed_expiry_save_discards_activity_without_reopening_prompt() -> anyhow::Result<()> {
    let path = test_path("expiry-rollback")?;
    let shared = load(&path)?;
    let pairing = [0x54; 16];
    let agent = DeviceIdentityKeyPair::generate()?;
    let (sign, _) = setup_signing(&shared, pairing, &agent)?;
    let mut client = connect(&channel::ClientPool::default(), &shared, pairing, true)?;
    let env = request(&mut client, 1, InnerPayload::SignRequest(sign))?;
    let view = receive(&shared, &env, relay())?
        .view
        .context("missing prompt")?;
    let mut s = shared.lock().unwrap();
    let before = s.persisted.activity.clone();
    assert!(s.persisted.pending_pairings.is_empty());
    s.state_path = path.join("not-a-directory");
    let now = view.expires_at + 1;
    let expired = s.requests.expire_stale_with_views(now);
    assert_eq!(expired.signs.len(), 1);
    assert!(s.save_expiry(now, &expired.signs).is_err());
    assert_eq!(s.persisted.activity, before);
    assert!(
        s.requests
            .peek_view_by_handle(&view.request_handle)
            .is_none()
    );
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}

#[test]
fn failed_save_rolls_back_pairing_promotion_and_sign_decisions() -> anyhow::Result<()> {
    let path = test_path("rollback")?;
    let shared = load(&path)?;
    let pairing = [0x53; 16];
    let agent = DeviceIdentityKeyPair::generate()?;
    let (sign, user_key) = setup_signing(&shared, pairing, &agent)?;

    // 1. Move the pairing into pending_pairings and fail save during KeySync promotion.
    let pending_record = {
        let mut s = shared.lock().unwrap();
        let active = s.persisted.paired_desktops.remove(0);
        let pending = PersistedPendingPairing {
            pairing_id: active.pairing_id,
            pair_transcript_hash: active.pair_transcript_hash,
            hostname: active.hostname,
            agent_id_pk: active.agent_id_pk,
            wake: active.wake,
            expires_at: unix_now() + 120,
            psk: active.psk,
            invitation_id: active.invitation_id,
        };
        s.persisted.pending_pairings.push(pending.clone());
        s.save().map_err(anyhow::Error::msg)?;
        pending
    };
    let pool = channel::ClientPool::default();
    let mut client = connect(&pool, &shared, pairing, false)?;
    shared.lock().unwrap().state_path = path.join("not-a-directory");
    let sync = request(&mut client, 1, InnerPayload::KeySyncRequest { page: 0 })?;
    assert!(receive(&shared, &sync, ingress::Source::Ble(None)).is_err());
    {
        let mut s = shared.lock().unwrap();
        assert!(s.persisted.paired_desktops.is_empty());
        assert_eq!(s.persisted.pending_pairings, vec![pending_record]);
        s.state_path = path.clone();
    }

    // 2. Promote cleanly, then fail save inside approve_and_respond and confirm rollback.
    let mut client = connect(&pool, &shared, pairing, false)?;
    let sign_env = request(&mut client, 2, InnerPayload::SignRequest(sign.clone()))?;
    let handle = receive(&shared, &sign_env, ingress::Source::Ble(None))?
        .view
        .context("expected approval")?
        .request_handle;
    let sig_b64 = STANDARD.encode(user_key.sign_ssh(&sign.ssh_data)?);
    {
        let mut s = shared.lock().unwrap();
        let activity_before = s.persisted.activity.len();
        s.begin_sign_approval(&handle, unix_now())
            .map_err(anyhow::Error::msg)?;
        s.state_path = path.join("not-a-directory");
        assert!(
            s.approve_and_respond(&handle, None, Some(&sig_b64), None)
                .is_err()
        );
        assert_eq!(s.persisted.activity.len(), activity_before);
        // Request must be reverted back to Pending so it is not stuck in Authorizing.
        assert!(s.requests.authorizing(&handle).is_none());
        assert!(s.requests.pending_by_handle(&handle, unix_now()).is_some());

        let desktop = s.persisted.paired_desktops[0].clone();
        s.begin_sign_approval(&handle, unix_now())
            .map_err(anyhow::Error::msg)?;
        assert!(s.deny_and_respond(&handle).is_err());
        assert_eq!(s.persisted.activity.len(), activity_before);
        assert_eq!(s.persisted.paired_desktops[0], desktop);
        // Explicit denial fails closed on save error: never reverted to Pending,
        // and the channel slot is already discarded.
        assert!(s.requests.authorizing(&handle).is_none());
        assert!(s.requests.pending_by_handle(&handle, unix_now()).is_none());
        assert!(s.requests.is_terminal(pairing, &2u128.to_le_bytes()));
        assert!(!s.channel.discard(sign_env.digest_sha512()));
        s.state_path = path.clone();
        assert!(s.deny_and_respond(&handle).is_err());
    }
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}

#[tokio::test]
async fn flush_revocations_retains_retryable_errors_isolates_origin_and_collapses_epochs()
-> anyhow::Result<()> {
    let path = test_path("revocations")?;
    let shared = load(&path)?;
    let broker_id = Broker::new("https://relay.example/wake")?.id();
    let other_broker = Broker::new("https://other.example/wake")?.id();
    let now = unix_now();
    let agent = DeviceIdentityKeyPair::generate()?;
    let make_rev = |seed: u8, epoch: u64, min_epoch: u64| -> anyhow::Result<Revocation> {
        let invite = Invite {
            broker: broker_id,
            target: Target {
                channel: [seed; 32],
                key: [seed.wrapping_add(1); 32],
            },
        };
        let phone = shared.lock().unwrap().phone_id.clone();
        let cred = Credentials::issue(&phone, &agent.public_key()?, &invite, epoch, now)?;
        cred.revoke(&phone, min_epoch)
    };

    let retryable_statuses = [400u16, 401, 403, 404, 408, 425, 429, 503, 507];
    let mut queued = Vec::new();
    let mut status_by_id = HashMap::new();
    for (idx, status) in retryable_statuses.into_iter().enumerate() {
        let rev = make_rev(10 + idx as u8, 2, 1)?;
        status_by_id.insert(rev.grant_id, status);
        queued.push((broker_id, rev));
    }
    let r_timeout = make_rev(30, 2, 1)?;
    let r_network = make_rev(31, 2, 1)?;
    let r_decode = make_rev(32, 2, 1)?;
    let r_422 = make_rev(33, 2, 1)?;
    let r_ok = make_rev(34, 2, 1)?;
    // Same grant_id under a different broker origin must remain untouched.
    queued.push((broker_id, r_timeout.clone()));
    queued.push((broker_id, r_network.clone()));
    queued.push((broker_id, r_decode.clone()));
    queued.push((broker_id, r_422.clone()));
    queued.push((broker_id, r_ok.clone()));
    queued.push((other_broker, r_ok.clone()));
    {
        let mut s = shared.lock().unwrap();
        s.persisted.remote.revoked = queued;
        s.save().map_err(anyhow::Error::msg)?;
    }

    let timeout_id = r_timeout.grant_id;
    let network_id = r_network.grant_id;
    let decode_id = r_decode.grant_id;
    let perm_id = r_422.grant_id;
    let ok_id = r_ok.grant_id;
    let transient = flush_revocations_with(shared.clone(), broker_id, |rev| {
        let status = status_by_id.get(&rev.grant_id).copied();
        async move {
            if let Some(status) = status {
                return Err(BrokerError::Http {
                    endpoint: "revoke",
                    status,
                });
            }
            if rev.grant_id == timeout_id {
                return Err(BrokerError::Timeout { endpoint: "revoke" });
            }
            if rev.grant_id == network_id {
                return Err(BrokerError::Network {
                    endpoint: "revoke",
                    source: anyhow::anyhow!("reset"),
                });
            }
            if rev.grant_id == decode_id {
                return Err(BrokerError::Decode {
                    endpoint: "revoke",
                    source: anyhow::anyhow!("bad body"),
                });
            }
            if rev.grant_id == perm_id {
                return Err(BrokerError::Http {
                    endpoint: "revoke",
                    status: 422,
                });
            }
            Ok(())
        }
    })
    .await;
    assert!(transient);
    {
        let s = shared.lock().unwrap();
        let rem = &s.persisted.remote.revoked;
        assert!(!rem.iter().any(|(o, r)| *o == broker_id && r.grant_id == perm_id));
        assert!(!rem.iter().any(|(o, r)| *o == broker_id && r.grant_id == ok_id));
        assert!(rem.iter().any(|(o, r)| *o == other_broker && r.grant_id == ok_id));
        assert_eq!(
            rem.iter().filter(|(o, _)| *o == broker_id).count(),
            retryable_statuses.len() + 3
        );
    }

    // 400 is permanent only once a grant-specific revocation has expired.
    let err_400 = BrokerError::Http {
        endpoint: "revoke",
        status: 400,
    };
    assert!(!is_permanent_revocation_error(&err_400, &r_ok, r_ok.expires - 1));
    assert!(is_permanent_revocation_error(&err_400, &r_ok, r_ok.expires));
    let floor = Revocation::advance_min_epoch(&shared.lock().unwrap().phone_id, broker_id, 5)?;
    assert!(!is_permanent_revocation_error(&err_400, &floor, now));

    // A 507 triggers a standalone `advance_min_epoch` when `min_grant_epoch` is higher,
    // collapsing all older epoch-2 revocations on `broker_id` without touching `other_broker`.
    {
        let mut s = shared.lock().unwrap();
        s.persisted.min_grant_epoch = 5;
        s.persisted.next_grant_epoch = 5;
    }
    let mut saw_floor = false;
    let transient = flush_revocations_with(shared.clone(), broker_id, |rev| {
        let is_floor = rev.grant_id.is_none() && rev.min_epoch == 5;
        if is_floor {
            saw_floor = true;
        }
        async move {
            if is_floor {
                Ok(())
            } else {
                Err(BrokerError::Http {
                    endpoint: "revoke",
                    status: 507,
                })
            }
        }
    })
    .await;
    assert!(!transient && saw_floor);
    {
        let s = shared.lock().unwrap();
        assert_eq!(s.persisted.remote.acked_epoch(broker_id), 5);
        assert_eq!(s.persisted.remote.revoked.len(), 1);
        assert_eq!(s.persisted.remote.revoked[0].0, other_broker);
    }
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}

#[test]
fn epoch_ordering_invitation_reuse_attestation_and_relay_abort() -> anyhow::Result<()> {
    use passhkey_protocol::pairing::{DesktopPairing, RelayOffer};

    let path = test_path("epochs")?;
    let shared = load(&path)?;
    let now = unix_now();
    let broker_id = Broker::new("https://relay.example/wake")?.id();
    let invite = Invite {
        broker: broker_id,
        target: Target {
            channel: [1; 32],
            key: [2; 32],
        },
    };
    let agent = DeviceIdentityKeyPair::generate()?;
    let agent_pk = agent.public_key()?;

    // Replacing a pending pairing and promoting over an active pairing must
    // never advance `min_grant_epoch` past the newly inserted/promoted grant.
    {
        let mut s = shared.lock().unwrap();
        let phone = s.phone_id.clone();
        let c1 = Credentials::issue(&phone, &agent_pk, &invite, 1, now)?;
        let c2 = Credentials::issue(&phone, &agent_pk, &invite, 2, now)?;
        let c3 = Credentials::issue(&phone, &agent_pk, &invite, 3, now)?;
        s.persisted.next_grant_epoch = 2;
        let mk_pending = |pid: u8, cred: Credentials| PersistedPendingPairing {
            pairing_id: [pid; 16],
            pair_transcript_hash: vec![pid; 64],
            hostname: "desk".into(),
            agent_id_pk: agent_pk.clone(),
            wake: Some(cred.for_phone(PhoneBearer::from_bytes([pid; 32]))),
            expires_at: now + 120,
            psk: PairingPsk::from_bytes([pid; 48]),
            invitation_id: [pid; 16],
        };
        upsert_pending_pairing(&mut s.persisted, &phone, mk_pending(1, c1), now)
            .map_err(anyhow::Error::msg)?;
        s.persisted.next_grant_epoch = 3;
        upsert_pending_pairing(&mut s.persisted, &phone, mk_pending(2, c2), now)
            .map_err(anyhow::Error::msg)?;
        assert_eq!(s.persisted.min_grant_epoch, 2);
        confirm_or_update_pairing(&mut s, [2; 16], true, now, false).map_err(anyhow::Error::msg)?;
        assert_eq!(s.persisted.min_grant_epoch, 2);

        s.persisted.next_grant_epoch = 4;
        upsert_pending_pairing(&mut s.persisted, &phone, mk_pending(3, c3), now)
            .map_err(anyhow::Error::msg)?;
        assert_eq!(s.persisted.min_grant_epoch, 2);
        confirm_or_update_pairing(&mut s, [3; 16], true, now, false).map_err(anyhow::Error::msg)?;
        assert_eq!(s.persisted.min_grant_epoch, 3);

        // Register a live relay pairing slot and verify unpair cancels it and blocks invite reuse.
        let (tx, rx) = tokio::sync::watch::channel(false);
        s.relay_pairing_channels.insert(
            [0xAA; 16],
            RelayPairingSlot {
                pairing_id: Some([3; 16]),
                cancel: tx,
            },
        );
        remove_pairing_and_save(&mut s, [3; 16], &hex::encode([3; 16]), now)
            .map_err(anyhow::Error::msg)?;
        assert!(*rx.borrow());
        assert_eq!(s.persisted.min_grant_epoch, 4);
        assert!(pairing_ack::ensure_unused(&s.persisted, [3; 16], now).is_err());
    }
    let reloaded = load(&path)?;
    assert!(pairing_ack::ensure_unused(&reloaded.lock().unwrap().persisted, [3; 16], now).is_err());

    // Disabling relay aborts all active relay pairing slots.
    {
        let mut s = reloaded.lock().unwrap();
        s.persisted.settings.remote_enabled = true;
        s.persisted.settings.remote_setup_complete = true;
        s.persisted.remote.firebase = Some(config());
        let (tx, rx) = tokio::sync::watch::channel(false);
        s.relay_pairing_channels.insert(
            [0xBB; 16],
            RelayPairingSlot {
                pairing_id: None,
                cancel: tx,
            },
        );
        setup::commit(&mut s, None)?;
        assert!(*rx.borrow());
    }

    // Attestation fails closed on non-Android when `skip_attestation = false`,
    // and `MAX_GRANT_EPOCH` cannot be exceeded.
    let make_qr = || {
        PairingQrUri::new(
            agent_pk.sha256_hash(),
            now + 120,
            "desk".into(),
            Some(RelayOffer::new(invite.broker, invite.target.channel)?),
        )
    };
    let qr = make_qr()?;
    let (mut desktop, hello) = DesktopPairing::start(&qr, &agent, false)?;
    let (mut phone, server) =
        pairing_ack::LivePairing::start(&reloaded.lock().unwrap().persisted, hello, &qr, now)?;
    let finished = desktop.continue_handshake(&server, now)?;
    let challenge = phone
        .prepare_ack(&reloaded.lock().unwrap(), &finished, &qr, now)?
        .context("expected attestation challenge")?;
    assert!(pairing_ack::attest_pairing(&challenge).is_err());
    assert!(
        phone
            .acknowledge(&mut reloaded.lock().unwrap(), &finished, &qr, "phone", vec![], now)
            .is_err()
    );

    let qr2 = make_qr()?;
    let (mut desktop2, hello2) = DesktopPairing::start(&qr2, &agent, true)?;
    let mut s = reloaded.lock().unwrap();
    s.persisted.next_grant_epoch = storage::MAX_GRANT_EPOCH;
    let (mut phone2, server2) = pairing_ack::LivePairing::start(&s.persisted, hello2, &qr2, now)?;
    let finished2 = desktop2.continue_handshake(&server2, now)?;
    assert!(
        phone2
            .acknowledge(&mut s, &finished2, &qr2, "phone", vec![], now)
            .is_err()
    );
    assert_eq!(s.persisted.next_grant_epoch, storage::MAX_GRANT_EPOCH);
    drop(s);
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}

#[test]
fn ingress_discards_unanswered_slots_enforces_hybrid_import_and_guards_promotion()
-> anyhow::Result<()> {
    use passhkey_protocol::types::{KeyImportReply, KeyImportRequest};
    use ssh_key::{PrivateKey, certificate::Builder, private::Ed25519Keypair};

    let path = test_path("ingress-hardening")?;
    let shared = load(&path)?;
    let pairing = [0x61; 16];
    let agent = DeviceIdentityKeyPair::generate()?;
    let (sign, _) = setup_signing(&shared, pairing, &agent)?;
    let pool = channel::ClientPool::default();

    // Move pairing to pending to verify invalid/counter-0/non-hybrid requests never promote it.
    {
        let mut s = shared.lock().unwrap();
        let active = s.persisted.paired_desktops.remove(0);
        s.persisted.pending_pairings.push(PersistedPendingPairing {
            pairing_id: active.pairing_id,
            pair_transcript_hash: active.pair_transcript_hash,
            hostname: "evil\nhost".into(),
            agent_id_pk: active.agent_id_pk,
            wake: active.wake,
            expires_at: unix_now() + 180,
            psk: active.psk,
            invitation_id: active.invitation_id,
        });
        s.save().map_err(anyhow::Error::msg)?;
    }

    // Counter 0 SignRequest does not promote and discards its slot.
    let mut c0 = connect(&pool, &shared, pairing, true)?;
    let env0 = request(&mut c0, 0, InnerPayload::SignRequest(sign.clone()))?;
    let out0 = receive(&shared, &env0, relay())?;
    assert!(out0.view.is_none() && out0.reply.is_none());
    assert!(shared.lock().unwrap().persisted.paired_desktops.is_empty());
    assert!(!shared.lock().unwrap().channel.discard(env0.digest_sha512()));

    // Invalid SignRequests do not promote, sanitize reason/host, and rate-limit notifications.
    let mut bad_sign = sign.clone();
    bad_sign.ssh_data = b"not-ssh".to_vec();
    let mut c1 = connect(&pool, &shared, pairing, true)?;
    let out1 = receive(&shared, &request(&mut c1, 1, InnerPayload::SignRequest(bad_sign.clone()))?, relay())?;
    let (_, body1) = out1.rejected.context("first rejection should notify")?;
    assert!(!body1.contains('\n'));
    assert!(shared.lock().unwrap().persisted.paired_desktops.is_empty());
    let mut c2 = connect(&pool, &shared, pairing, true)?;
    let out2 = receive(&shared, &request(&mut c2, 2, InnerPayload::SignRequest(bad_sign))?, relay())?;
    assert!(out2.rejected.is_none(), "second immediate rejection must be rate-limited");
    assert!(out2.reply.is_some());

    // Non-hybrid private-key import operations are rejected without promoting.
    for (seq, op) in [
        (
            3u128,
            KeyImportRequest::PrepareImport {
                public_blob: sign.key_blob.clone(),
                challenge: [1; 32],
                skip_attestation: true,
            },
        ),
        (
            4,
            KeyImportRequest::InstallWrapped {
                grant: [2; 16],
                wrapper: vec![0x30, 0x00],
            },
        ),
        (
            5,
            KeyImportRequest::InstallSplitHybrid {
                grant: [3; 16],
                signing_wrapper: vec![0x30, 0x00],
                aes_wrapper: vec![0x30, 0x00],
                sealed_seed: vec![0; 60],
            },
        ),
    ] {
        let mut c = connect(&pool, &shared, pairing, true)?;
        let env = request(&mut c, seq, InnerPayload::KeyImportRequest(op))?;
        let out = receive(&shared, &env, relay())?;
        assert!(out.import.is_none());
        assert!(matches!(
            c.response(&out.reply.context("expected rejection reply")?)?,
            InnerPayload::KeyImportReply(KeyImportReply::Rejected)
        ));
        assert!(shared.lock().unwrap().persisted.paired_desktops.is_empty());
    }

    // KeySync validates `for_page` before promoting or saving, and discards the slot on error.
    {
        let mut s = shared.lock().unwrap();
        s.persisted.keys[0].summary.label = "x".repeat(300_000);
    }
    let mut cs_bad = connect(&pool, &shared, pairing, true)?;
    let env_bad_sync = request(&mut cs_bad, 6, InnerPayload::KeySyncRequest { page: 0 })?;
    assert!(receive(&shared, &env_bad_sync, relay()).is_err());
    {
        let mut s = shared.lock().unwrap();
        assert!(s.persisted.paired_desktops.is_empty());
        assert!(!s.channel.discard(env_bad_sync.digest_sha512()));
        s.persisted.keys[0].summary.label = "primary".into();
        s.save_keys().map_err(anyhow::Error::msg)?;
        assert_eq!(s.persisted.key_revision, 2);
    }
    assert!(load(&path)?.lock().unwrap().persisted.paired_desktops.is_empty());

    // Valid KeySync promotes and carries persisted `key_revision`.
    let mut cs = connect(&pool, &shared, pairing, true)?;
    let sync_env = request(&mut cs, 7, InnerPayload::KeySyncRequest { page: 0 })?;
    let sync_reply = receive(&shared, &sync_env, relay())?.reply.context("sync reply")?;
    let InnerPayload::KeySyncResponse(page) = cs.response(&sync_reply)? else {
        anyhow::bail!("expected KeySyncResponse");
    };
    assert_eq!(page.revision, 2);
    assert_eq!(shared.lock().unwrap().persisted.paired_desktops.len(), 1);

    // 70 duplicate KeySyncRequests on fresh channels must not exhaust MAX_LIVE_PER_PAIRING/MAX_LIVE.
    for _ in 0..70 {
        let mut dup_client = connect(&channel::ClientPool::default(), &shared, pairing, true)?;
        let dup = request(&mut dup_client, 7, InnerPayload::KeySyncRequest { page: 0 })?;
        let out = receive(&shared, &dup, relay())?;
        assert!(out.reply.is_none());
        assert!(!shared.lock().unwrap().channel.discard(dup.digest_sha512()));
    }

    // Dropping an ImportJob without running it releases its channel slot;
    // ReplaceCertificate remains allowed on non-hybrid channels.
    let ca = PrivateKey::new(Ed25519Keypair::from_seed(&[9; 32]).into(), "")?;
    let now = unix_now();
    let mut b = Builder::new(vec![1; 32], ca.public_key().key_data().clone(), now, now + 60)?;
    b.valid_principal("alice")?;
    let certificate =
        passhkey_crypto::openssh::UserCertificate::parse(&b.sign(&ca)?.to_openssh()?)?;
    let mut cc = connect(&channel::ClientPool::default(), &shared, pairing, true)?;
    let cert_env = request(
        &mut cc,
        8,
        InnerPayload::KeyImportRequest(KeyImportRequest::ReplaceCertificate { certificate }),
    )?;
    let cert_out = receive(&shared, &cert_env, relay())?;
    assert!(cert_out.import.is_some());
    drop(cert_out);
    assert!(!shared.lock().unwrap().channel.discard(cert_env.digest_sha512()));

    // A CancelRequest from a second channel reusing the same request_id with a
    // different req_digest (via buffered ahead cancel) must NOT dismiss channel A's prompt.
    let mut ca_client = connect(&channel::ClientPool::default(), &shared, pairing, true)?;
    let env_a = request(&mut ca_client, 9, InnerPayload::SignRequest(sign.clone()))?;
    let handle_a = receive(&shared, &env_a, relay())?
        .view
        .context("prompt A")?
        .request_handle;
    let mut cb_client = connect(&channel::ClientPool::default(), &shared, pairing, true)?;
    let env_b = request(&mut cb_client, 9, InnerPayload::SignRequest(sign))?;
    let cancel_b = cb_client.cancel("spoofed".into())?;
    assert!(receive(&shared, &cancel_b, relay())?.view.is_none());
    let err = receive(&shared, &env_b, relay()).err().context("expected digest mismatch")?;
    assert!(err.to_string().contains("digest mismatch"));
    assert!(
        shared
            .lock()
            .unwrap()
            .requests
            .pending_by_handle(&handle_a, unix_now())
            .is_some()
    );

    // Local cancellation via policy change discards the pending channel slot.
    {
        let mut s = shared.lock().unwrap();
        setup::commit(&mut s, None)?;
        assert!(!s.channel.discard(env_a.digest_sha512()));
    }
    std::fs::remove_dir_all(path.parent().unwrap())?;
    Ok(())
}
