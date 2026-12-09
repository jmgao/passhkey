use super::*;
use crate::{
    channel::{Arrival, ChannelTransport, ClientPool, Server},
    pairing::PairingQrUri,
    types::{InnerPayload, KeySyncPayload},
    unix_now,
};
use passhkey_crypto::identity::DeviceIdentityKeyPair;
use passhkey_crypto::random_bytes;

#[test]
fn pairing_pins_the_canonical_https_base_url() {
    for invalid in [
        "http://example.org",
        "https://x@y",
        "https://x/./api",
        "https://x/api/..",
        "https://x/%2e%2e/api",
        "https://x/api%2Fother",
        "https://x/api//",
        "https://x//api",
        "https://x/api\\other",
        "https://x/api?query",
        "https://x/api#fragment",
        "https://x/?query",
        "https://x/#url",
    ] {
        assert!(Broker::new(invalid).is_err());
    }
    assert_eq!(
        Broker::new("https://Example.org:443/").unwrap().id(),
        Broker::new("https://example.org").unwrap().id()
    );
    let api = Broker::new("https://Example.org:443/p/Api/").unwrap();
    assert_eq!(api.base_url, "https://example.org/p/Api");
    assert_eq!(
        api.id(),
        Broker::new("https://example.org/p/Api").unwrap().id()
    );
    for other in [
        "https://example.org",
        "https://example.org/p/api",
        "https://example.org/Api",
    ] {
        assert_ne!(api.id(), Broker::new(other).unwrap().id());
    }
}

// Plain WS is only reachable inside this test module. No test/caller can
// override the configured production HTTPS base URL with a redirect or QR.
fn local(port: u16) -> Broker {
    Broker {
        base_url: format!("ws://127.0.0.1:{port}"),
        client: crate::https::Web::new().unwrap(),
    }
}

#[tokio::test]
async fn android_setup_fetches_only_the_selected_path_and_bounds_the_response() -> Result<()> {
    use crate::wake::AndroidConfig;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let config = AndroidConfig {
        project_id: "sample-project".into(),
        sender_id: "123".into(),
        app_id: "1:123:android:abc012".into(),
        api_key: format!("AIza{}", "X".repeat(35)),
    };
    let json = config.google_services()?.to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let broker = Broker {
        base_url: format!("http://{}/custom/api", listener.local_addr()?),
        client: crate::https::Web::new()?,
    };
    let server = async {
        for (status, body) in [
            (200, json.clone()),
            (503, json.clone()),
            (200, "{not-json".into()),
            (200, json + &" ".repeat(16384)),
        ] {
            let (mut socket, _) = listener.accept().await?;
            let mut lines = BufReader::new(&mut socket).lines();
            assert_eq!(
                lines.next_line().await?.as_deref(),
                Some("GET /custom/api/google-services.json HTTP/1.1")
            );
            while lines
                .next_line()
                .await?
                .is_some_and(|line| !line.is_empty())
            {}
            socket.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let client = async {
        assert!(broker.android_config().await? == config);
        let err = broker
            .android_config()
            .await
            .err()
            .context("expected 503 error")?;
        assert_eq!(err.status(), Some(503));
        assert!(matches!(err, BrokerError::Http { status: 503, .. }));
        let err = broker
            .android_config()
            .await
            .err()
            .context("expected decode error")?;
        assert!(matches!(err, BrokerError::Decode { .. }), "{err:?}");
        assert!(broker.android_config().await.is_err());
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(server, client)
    })
    .await??;
    Ok(())
}

// A deliberately untrusted forwarder. Every socket sees *all* other traffic.
async fn example_relay(max_sockets: u64) -> Result<(Broker, tokio::sync::broadcast::Sender<()>)> {
    filtered_relay(max_sockets, |_| true).await
}

async fn filtered_relay(
    max_sockets: u64,
    forward: impl FnMut(&[u8]) -> bool + Clone + Send + 'static,
) -> Result<(Broker, tokio::sync::broadcast::Sender<()>)> {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let broker = local(tcp.local_addr()?.port());
    let (kick, _) = tokio::sync::broadcast::channel(4);
    let disconnect = kick.clone();
    tokio::spawn(async move {
        let (broadcast, _) = tokio::sync::broadcast::channel::<(u64, Message)>(64);
        for id in 0..max_sockets {
            let (stream, _) = tcp.accept().await.unwrap();
            let mut end = disconnect.subscribe();
            let tx = broadcast.clone();
            let mut rx = tx.subscribe();
            let mut forward = forward.clone();
            tokio::spawn(async move {
                let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
                loop {
                    tokio::select! {
                        _ = end.recv() => break,
                        msg = socket.next() => match msg {
                            Some(Ok(Message::Binary(bytes))) => {
                                if forward(&bytes) {
                                    let _ = tx.send((id, Message::Binary(bytes)));
                                }
                            }
                            Some(Ok(Message::Ping(_))) => if socket.flush().await.is_err() { break; },
                            _ => break,
                        },
                        Ok((peer, msg)) = rx.recv() => if peer != id && socket.send(msg).await.is_err() { break; }
                    }
                }
            });
        }
    });
    Ok((broker, kick))
}

struct Pair {
    psk: crate::pairing::PairingPsk,
    server: std::sync::Mutex<Server>,
    id: Id,
    desktop: DeviceIdentityKeyPair,
    phone: DeviceIdentityKeyPair,
    desktop_route: crate::wake::Routed<crate::wake::DesktopBearer>,
    phone_route: crate::wake::Routed<crate::wake::PhoneBearer>,
}

impl Pair {
    fn new(broker: &Broker) -> Result<Self> {
        let desktop = DeviceIdentityKeyPair::generate()?;
        let phone = DeviceIdentityKeyPair::generate()?;
        let invite = crate::wake::Invite {
            broker: broker.id(),
            target: Target {
                channel: random_bytes()?,
                key: random_bytes()?,
            },
        };
        let credentials =
            Credentials::issue(&phone, &desktop.public_key()?, &invite, 0, unix_now())?;
        let id = random_bytes()?;
        let desktop_bearer = crate::wake::DesktopBearer::from_bytes(random_bytes()?);
        let phone_bearer = desktop_bearer.phone_bearer();
        Ok(Self {
            psk: crate::pairing::PairingPsk::from_bytes(random_bytes()?),
            server: Default::default(),
            id,
            desktop,
            phone,
            desktop_route: credentials.clone().for_desktop(desktop_bearer),
            phone_route: credentials.for_phone(phone_bearer),
        })
    }

    fn phone(&self, broker: Broker) -> Result<(Phone, tokio::sync::mpsc::Receiver<Offer>)> {
        Phone::start(
            broker,
            &self.phone_route,
            self.id,
            self.phone.clone(),
            self.desktop.public_key()?,
        )
    }
    fn client(&self, broker: Broker) -> Result<Client> {
        self.listening_client(broker, tokio::sync::watch::channel([0; 16]).0)
    }
    fn listening_client(
        &self,
        broker: Broker,
        notify: tokio::sync::watch::Sender<Id>,
    ) -> Result<Client> {
        Client::start(
            broker,
            &self.desktop_route,
            self.id,
            self.desktop.clone(),
            self.phone.public_key()?,
            notify,
        )
    }
    fn deliver(&self, env: &PasshkeyEnvelope) -> Result<Arrival> {
        self.server
            .lock()
            .unwrap()
            .receive(env, &self.psk, ChannelTransport::Relay)
    }
    fn page(&self, page: u32) -> Result<Query> {
        let mut channel = ClientPool::default().checkout(self.id, &self.psk)?;
        let mut response = None;
        while let Some((packet, _)) = channel.handshake(response.as_ref())? {
            let Arrival::Reply(reply) = self.deliver(&packet)? else {
                bail!("missing handshake reply")
            };
            response = Some(reply);
        }
        let (env, handle) = channel.request(
            random_bytes()?,
            unix_now() + 60,
            InnerPayload::KeySyncRequest { page },
        )?;
        Ok(Query {
            env,
            handle,
            channel: std::sync::Mutex::new(channel),
        })
    }
    async fn respond(
        &self,
        mut session: Session,
        keys: &[crate::types::PublicKeySummary],
    ) -> Result<()> {
        let env = session.receive_request()?;
        ensure!(session.receive_request().is_err());
        let Arrival::Request { inner, .. } = self.deliver(&env)? else {
            bail!("expected request")
        };
        let InnerPayload::KeySyncRequest { page } = inner.payload else {
            bail!("expected key sync")
        };
        let response = self.server.lock().unwrap().respond(
            env.digest_sha512(),
            InnerPayload::KeySyncResponse(KeySyncPayload::for_page(keys, 1, page)?),
        )?;
        session.respond(&response).await
    }
}
struct Query {
    env: PasshkeyEnvelope,
    handle: Id,
    channel: std::sync::Mutex<crate::channel::Client>,
}
impl Query {
    async fn fetch(&self, client: &Client) -> Result<KeySyncPayload> {
        let reply = client.exchange(&self.env, self.handle).await?;
        let InnerPayload::KeySyncResponse(page) = self.channel.lock().unwrap().response(&reply)?
        else {
            bail!("expected key sync response")
        };
        Ok(page)
    }
}

#[test]
fn starting_a_phone_without_a_runtime_is_fallible() -> Result<()> {
    let broker = local(0);
    let pair = Pair::new(&broker)?;
    assert!(pair.phone(broker.clone()).is_err());

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let _guard = runtime.enter();
    let _phone = pair.phone(broker)?;
    Ok(())
}

async fn persistent_exchange(broker: Broker) -> Result<()> {
    let pair = Pair::new(&broker)?;
    let (phone, mut offers) = pair.phone(broker.clone())?;
    phone.probe().await?;
    let (notify, mut changes) = tokio::sync::watch::channel([0; 16]);
    let client = pair.listening_client(broker, notify)?;
    let first = pair.page(0)?;
    let second = pair.page(0)?;
    let serve = async {
        let a = offers.recv().await.unwrap();
        // The routing identifier from BLE is never sent on WSS.
        let envelope = PasshkeyEnvelope::from_bytes(&a.0[HEADER..])?;
        ensure!(envelope.header.route_handle == [0; 16]);
        let b = offers.recv().await.unwrap();
        let (a, b) = (phone.accept(a)?, phone.accept(b)?);
        ensure!(a.stream() != b.stream());
        tokio::try_join!(pair.respond(b, &[]), pair.respond(a, &[]))?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(first.fetch(&client), second.fetch(&client), serve)?;
    phone.keys_changed().await?;
    timeout(Duration::from_secs(3), changes.changed()).await??;
    ensure!(*changes.borrow_and_update() == pair.id);
    // A multi-page snapshot uses independent authenticated envelopes over
    // those same two sockets; no relay-supplied continuation flags.
    use passhkey_crypto::keys::{
        BiometricAuthPolicy, HardwareSecurityLevel, ProtectionTier, SoftwareKeyPair,
        SshKeyAlgorithm,
    };
    let keys: Vec<_> = (0..5)
        .map(|i| {
            let pk = SoftwareKeyPair::generate(SshKeyAlgorithm::MlDsa87P384)?.public_key()?;
            Ok::<_, anyhow::Error>(crate::types::PublicKeySummary {
                key_id: format!("test-{i}"),
                label: format!("test-{i}"),
                certificates: vec![],
                algorithm: SshKeyAlgorithm::MlDsa87P384,
                ssh_public_key_blob: pk.to_ssh_blob(),
                fingerprint_sha256: pk.fingerprint_sha256(),
                protection_tier: ProtectionTier::HardwareSealedSoftwareKey,
                security_level: HardwareSecurityLevel::StrongBox,
                auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
                invalidate_on_biometric_enrollment: false,
            })
        })
        .collect::<Result<_>>()?;
    let mut pages = crate::key_sync::KeySyncPages::default();
    loop {
        let next = pair.page(pages.next_page())?;
        let (payload, ()) = tokio::try_join!(next.fetch(&client), async {
            let session = phone.accept(offers.recv().await.unwrap())?;
            pair.respond(session, &keys).await
        })?;
        if let Some(snapshot) = pages.push(payload)? {
            ensure!(pages.next_page() > 0 && snapshot.revision == 1 && snapshot.keys == keys);
            break;
        }
    }
    Ok(())
}

#[tokio::test]
async fn tls_cancel_needs_no_desktop_round_trip() -> Result<()> {
    let (broker, _keep_open) = example_relay(2).await?;
    let pair = Pair::new(&broker)?;
    let (phone, mut offers) = pair.phone(broker.clone())?;
    phone.probe().await?;
    let client = pair.client(broker)?;
    let query = pair.page(0)?;
    ensure!(matches!(pair.deliver(&query.env)?, Arrival::Request { .. }));
    let cancel = query.channel.lock().unwrap().cancel("test".into())?;
    client.send_cancel(&cancel).await?;
    let mut session = phone.accept(
        timeout(Duration::from_secs(3), offers.recv())
            .await?
            .unwrap(),
    )?;
    let Arrival::Request { inner, .. } = pair.deliver(&session.receive_request()?)? else {
        bail!("missing cancellation")
    };
    ensure!(matches!(inner.payload, InnerPayload::CancelRequest(_)));
    Ok(())
}

#[tokio::test]
async fn repeated_and_concurrent_commands_use_only_two_sockets() -> Result<()> {
    let (broker, _keep_open) = example_relay(2).await?;
    timeout(Duration::from_secs(20), persistent_exchange(broker)).await?
}

async fn exchange(broker: Broker) -> Result<()> {
    let pair = Pair::new(&broker)?;
    let client = pair.client(broker.clone())?;
    let mut channel = ClientPool::default().checkout(pair.id, &pair.psk)?;
    let mut response = None;
    let mut hub = None;
    while let Some((packet, handle)) = channel.handshake(response.as_ref())? {
        let send = client.exchange(&packet, handle);
        let answer = async {
            if hub.is_none() {
                // Lose the initial send before the FCM wake opens a socket.
                sleep(Duration::from_millis(250)).await;
                hub = Some(pair.phone(broker.clone())?);
            }
            let (phone, offers) = hub.as_mut().unwrap();
            let mut session = phone.accept(offers.recv().await.unwrap())?;
            let Arrival::Reply(reply) = pair.deliver(&session.receive_request()?)? else {
                bail!("missing handshake reply")
            };
            session.respond(&reply).await
        };
        let (reply, ()) = tokio::try_join!(send, answer)?;
        response = Some(reply);
    }
    let (env, handle) = channel.request(
        random_bytes()?,
        unix_now() + 60,
        InnerPayload::KeySyncRequest { page: 0 },
    )?;
    let query = Query {
        env,
        handle,
        channel: std::sync::Mutex::new(channel),
    };
    let (phone, mut offers) = hub.unwrap();
    let (page, ()) = tokio::try_join!(query.fetch(&client), async {
        let session = phone.accept(offers.recv().await.unwrap())?;
        pair.respond(session, &[]).await
    })?;
    ensure!(page.page == 0);
    Ok(())
}

#[tokio::test]
async fn loopback_cold_wake_and_handshake() -> Result<()> {
    let (broker, _keep_open) = example_relay(u64::MAX).await?;
    timeout(Duration::from_secs(15), exchange(broker)).await?
}

#[tokio::test]
async fn lost_response_is_retried_verbatim_until_receipted() -> Result<()> {
    for acknowledge in [true, false] {
        let mut lost = None;
        let (broker, _keep_open) = filtered_relay(2, move |frame| {
            if frame[16 + HEADER - 1] != direct::RESPONSE {
                return true;
            }
            if let Some(first) = &lost {
                return first == frame;
            }
            lost = Some(frame.to_vec());
            false
        })
        .await?;
        let pair = Pair::new(&broker)?;
        let (phone, mut offers) = pair.phone(broker.clone())?;
        phone.probe().await?;
        let client = pair.client(broker)?;
        let query = pair.page(0)?;
        timeout(Duration::from_secs(5), async {
            tokio::try_join!(query.fetch(&client), async {
                let session = phone.accept(offers.recv().await.unwrap())?;
                if acknowledge {
                    session.acknowledge().await?;
                }
                pair.respond(session, &[]).await
            })
        })
        .await??;
        assert_eq!(phone.active_route_count(), 0);
        assert!(offers.try_recv().is_err());
    }
    Ok(())
}

#[tokio::test]
async fn accepted_request_recovers_a_cached_reply_if_ble_fails() -> Result<()> {
    let (broker, _keep_open) = example_relay(2).await?;
    let pair = Pair::new(&broker)?;
    let (phone, mut offers) = pair.phone(broker.clone())?;
    phone.probe().await?;
    let client = pair.client(broker)?;
    let query = pair.page(0)?;
    ensure!(matches!(pair.deliver(&query.env)?, Arrival::Request { .. }));

    let serve = async {
        let mut first = phone.accept(offers.recv().await.unwrap())?;
        ensure!(matches!(
            pair.deliver(&first.receive_request()?)?,
            Arrival::Duplicate
        ));
        first.acknowledge().await?;
        ensure!(
            timeout(Duration::from_secs(1), offers.recv())
                .await
                .is_err()
        );
        let reply = pair.server.lock().unwrap().respond(
            query.env.digest_sha512(),
            InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?),
        )?;
        let mut retry = phone.accept(offers.recv().await.unwrap())?;
        ensure!(retry.stream() == first.stream());
        let Arrival::Reply(cached) = pair.deliver(&retry.receive_request()?)? else {
            bail!("missing cached response")
        };
        ensure!(cached == reply);
        retry.respond(&cached).await
    };
    timeout(Duration::from_secs(10), async {
        tokio::try_join!(query.fetch(&client), serve)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn reconnect_preserves_only_live_requests() -> Result<()> {
    let (broker, kick) = example_relay(u64::MAX).await?;
    let pair = Pair::new(&broker)?;
    let other = Broker::new("https://other.example.org")?;
    ensure!(pair.phone(other.clone()).is_err() && pair.client(other).is_err());
    let (phone, mut offers) = pair.phone(broker.clone())?;
    let client = pair.client(broker)?;
    let query = pair.page(0)?;
    let (page, ()) = timeout(Duration::from_secs(12), async {
        tokio::try_join!(query.fetch(&client), async {
            let offer = offers.recv().await.unwrap();
            let mut altered = offer.0.clone();
            // Offer parsing rejects trailing bytes; TLS authenticates the ciphertext later.
            altered.push(0);
            ensure!(phone.accept(Offer(altered)).is_err());
            let stream = phone.accept(offer)?.stream();
            kick.send(())?;
            let session = phone.accept(offers.recv().await.unwrap())?;
            ensure!(session.stream() == stream);
            pair.respond(session, &[]).await
        })
    })
    .await??;
    ensure!(page.page == 0);
    Ok(())
}

#[tokio::test]
async fn reconnect_replaces_stale_reader_and_dropping_request_disables_fetch() -> Result<()> {
    let (broker, disconnect) = example_relay(u64::MAX).await?;
    let hub = Hub::start(broker.clone())?;
    let (mut listener, offer) = hub.listen().await?;
    let qr = PairingQrUri::new([1; 32], unix_now() + 300, "desk".into(), Some(offer))?;
    let scanned = PairingQrUri::from_uri(&qr.to_uri()?)?;
    let target = scanned.remote.as_ref().unwrap().target.clone();
    let (mut stale, phone) = tokio::try_join!(listener.accept(), Link::connect(&broker, &target))?;
    drop(phone);
    let (mut current, mut phone) =
        tokio::try_join!(listener.accept(), Link::connect(&broker, &target))?;
    assert!(stale.read().await.is_err());
    drop(stale);
    current.send(b"still live").await?;
    assert_eq!(phone.read().await?, b"still live");
    disconnect.send(())?;
    assert!(
        timeout(Duration::from_secs(2), current.read())
            .await?
            .is_err()
    );
    drop(current);
    let (mut current, mut phone) =
        tokio::try_join!(listener.accept(), Link::connect(&broker, &target))?;
    current.send(b"resumed").await?;
    assert_eq!(phone.read().await?, b"resumed");
    drop(current);
    drop(listener);
    // The agent's socket still exists, but that request no longer does.
    let _next = hub.listen().await?;
    assert!(
        timeout(Duration::from_millis(250), Link::join(&broker, &target))
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn idle_hub_connects_without_a_request_and_recovers_from_a_silent_socket() -> Result<()> {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let hub = Hub::start(local(tcp.local_addr()?.port()))?;
    // No request and no phone yet. Hold the first socket open but never poll
    // it, simulating a lost network with no FIN. The next probe must fail over.
    let (stream, _) = timeout(Duration::from_secs(2), tcp.accept()).await??;
    let _stale = tokio_tungstenite::accept_async(stream).await?;
    let replacement = async {
        let (stream, _) = tcp.accept().await?;
        let mut socket = tokio_tungstenite::accept_async(stream).await?;
        assert!(matches!(socket.next().await, Some(Ok(Message::Ping(_)))));
        socket.flush().await?;
        Ok::<_, anyhow::Error>(socket)
    };
    let (_request, _healthy) = timeout(Duration::from_secs(8), async {
        tokio::try_join!(hub.listen(), replacement)
    })
    .await??;
    Ok(())
}

#[test]
fn relay_cannot_replay_a_desktop_handshake_or_read_the_envelope() -> Result<()> {
    let target = Target {
        channel: random_bytes()?,
        key: random_bytes()?,
    };
    let id = random_bytes()?;
    let mut client = Tls::rendezvous(&target, &id, false)?;
    let hello = client.start()?;
    for (key, room, attempt) in [(1, 0, 0), (0, 1, 0), (0, 0, 1)] {
        let mut wrong = target.clone();
        wrong.key[0] ^= key;
        wrong.channel[0] ^= room;
        let mut wrong_id = id;
        wrong_id[0] ^= attempt;
        let mut desktop = Tls::rendezvous(&wrong, &wrong_id, true)?;
        desktop.input(&hello)?;
        assert!(desktop.start().is_err());
    }
    let mut desktop = Tls::rendezvous(&target, &id, true)?;
    desktop.input(&hello)?;
    let welcome = desktop.start()?;
    let mut fresh = Tls::rendezvous(&target, &id, false)?;
    fresh.start()?;
    fresh.input(&welcome)?;
    assert!(fresh.finish().is_err());
    client.input(&welcome)?;
    client.finish()?;
    desktop.input(&client.take()?)?;
    desktop.finish()?;
    let packet = desktop.send(b"sensitive")?;
    assert!(!packet.windows(9).any(|w| w == b"sensitive"));
    client.input(&packet)?;
    assert_eq!(client.read(32)?.as_slice(), b"sensitive");
    client.input(&packet)?;
    assert!(client.read(32).is_err());
    Ok(())
}

#[tokio::test]
async fn forged_relay_response_is_ignored_without_receipt_or_abort() -> Result<()> {
    let (broker, _keep_open) = example_relay(u64::MAX).await?;
    let pair = Pair::new(&broker)?;
    let (phone, mut offers) = pair.phone(broker.clone())?;
    phone.probe().await?;
    let client = pair.client(broker.clone())?;
    let query = pair.page(0)?;

    // Open a third WebSocket on the untrusted broadcast relay acting as a hostile relay.
    let mut attacker_ws = broker.socket(&[0xaa; 32], None).await?;
    let attacker_id = DeviceIdentityKeyPair::generate()?;

    let (page, ()) = timeout(Duration::from_secs(10), async {
        tokio::try_join!(query.fetch(&client), async {
            let offer = offers.recv().await.unwrap();
            let session = phone.accept(offer)?;
            let stream = session.stream();

            // Craft a syntactically valid reply envelope matching handle + encapsulation,
            // and inject both an unsigned legacy RESPONSE and an attacker-signed RESPONSE.
            let mut forged_env = query.env.clone();
            forged_env.header.route_handle = query.handle;
            let forged_bytes = forged_env.to_bytes();
            let forged_nonce = [0x99; 16];
            let wrong_sig = attacker_id.sign(b"forged")?;
            let bus = [0u8; 16];
            for body in [
                forged_bytes.clone(),
                direct::encode_response(&forged_bytes, &wrong_sig),
            ] {
                let frame = [
                    bus.as_slice(),
                    &packet(stream, forged_nonce, direct::RESPONSE, &body),
                ]
                .concat();
                attacker_ws.send(Message::binary(frame)).await?;
            }

            // Confirm the desktop does NOT sign or emit a RECEIPT for the forged frames.
            let saw_forged_receipt = timeout(Duration::from_millis(200), async {
                while let Some(Ok(Message::Binary(raw))) = attacker_ws.next().await {
                    if let Some(pkt) = raw.strip_prefix(&bus)
                        && pkt.len() >= HEADER
                        && pkt[..16] == stream
                        && pkt[16..32] == forged_nonce
                        && pkt[32] == direct::RECEIPT
                    {
                        return true;
                    }
                }
                false
            })
            .await
            .unwrap_or(false);
            ensure!(
                !saw_forged_receipt,
                "desktop signed receipt for forged RESPONSE"
            );

            // Now let the honest phone send the genuine signed RESPONSE.
            pair.respond(session, &[]).await
        })
    })
    .await??;
    ensure!(page.page == 0);
    Ok(())
}

#[tokio::test]
async fn phone_respond_times_out_and_releases_route_slots_on_drop() -> Result<()> {
    let (broker, _keep_open) = example_relay(u64::MAX).await?;
    let pair = Pair::new(&broker)?;
    let (phone, _offers) = pair.phone(broker.clone())?;
    phone.probe().await?;

    let query = pair.page(0)?;
    ensure!(matches!(pair.deliver(&query.env)?, Arrival::Request { .. }));
    let reply = pair.server.lock().unwrap().respond(
        query.env.digest_sha512(),
        InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?),
    )?;

    // Exceed MAX_ROUTES sequential timeouts with no desktop receipt: each must fail
    // on timeout and immediately release its slot via RouteGuard.
    for i in 0..(MAX_ROUTES + 2) {
        let mut stream = [0u8; 16];
        stream[0] = i as u8;
        let err = phone
            .respond_with_timeout(stream, &reply, Duration::from_millis(25))
            .await;
        ensure!(err.is_err(), "missing receipt must time out");
        ensure!(
            phone.active_route_count() == 0,
            "route slot leaked on timeout"
        );
    }

    // Dropping an in-flight respond future must also release its route slot immediately.
    let stream = [0xff; 16];
    let fut = phone.respond(stream, &reply);
    let _ = timeout(Duration::from_millis(25), fut).await;
    ensure!(phone.active_route_count() == 0, "route slot leaked on drop");
    Ok(())
}

#[tokio::test]
async fn broker_requires_exact_status_codes() -> Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let broker = Broker {
        base_url: format!("http://{}", listener.local_addr()?),
        client: crate::https::Web::new()?,
    };
    let pair = Pair::new(&broker)?;
    let now = unix_now();
    let token = "fcm-token-value";
    let reg = Registration::new(&pair.phone, broker.id(), token.into(), 0, now)?;
    let confirm = Confirmation::new(
        &pair.phone,
        broker.id(),
        crate::wake::token_hash(token),
        "11".repeat(32),
    )?;
    let revoke = pair.phone_route.credentials.revoke(&pair.phone, 1)?;
    let wake =
        pair.desktop_route
            .credentials
            .wake(&pair.phone.public_key()?, &pair.desktop, true, now)?;

    let statuses = [
        ("POST /register HTTP/1.1", 200u16),
        ("POST /register HTTP/1.1", 202),
        ("POST /register HTTP/1.1", 204),
        ("POST /confirm HTTP/1.1", 200),
        ("POST /confirm HTTP/1.1", 204),
        ("POST /revoke HTTP/1.1", 200),
        ("POST /revoke HTTP/1.1", 403),
        ("POST /revoke HTTP/1.1", 429),
        ("POST /revoke HTTP/1.1", 204),
        ("POST /wake HTTP/1.1", 200),
        ("POST /wake HTTP/1.1", 204),
        ("POST /wake HTTP/1.1", 202),
    ];
    let server = async {
        for (expected_line, status) in statuses {
            let (mut socket, _) = listener.accept().await?;
            let mut reader = BufReader::new(&mut socket);
            let mut line = String::new();
            reader.read_line(&mut line).await?;
            assert_eq!(line.trim_end(), expected_line);
            let mut content_len = 0usize;
            loop {
                line.clear();
                reader.read_line(&mut line).await?;
                let trimmed = line.trim_end();
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse()?;
                }
            }
            let mut body = vec![0u8; content_len];
            reader.read_exact(&mut body).await?;
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let client = async {
        assert_eq!(
            broker.register(&reg, false).await.unwrap_err().status(),
            Some(200)
        );
        broker.register(&reg, false).await?;
        broker.register(&reg, false).await?;

        assert_eq!(
            broker.confirm(&confirm).await.unwrap_err().status(),
            Some(200)
        );
        broker.confirm(&confirm).await?;

        assert_eq!(
            broker.revoke(&revoke).await.unwrap_err().status(),
            Some(200)
        );
        assert_eq!(
            broker.revoke(&revoke).await.unwrap_err().status(),
            Some(403)
        );
        assert_eq!(
            broker.revoke(&revoke).await.unwrap_err().status(),
            Some(429)
        );
        broker.revoke(&revoke).await?;

        assert_eq!(broker.wake(&wake).await.unwrap_err().status(), Some(200));
        assert_eq!(broker.wake(&wake).await.unwrap_err().status(), Some(204));
        broker.wake(&wake).await?;
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(server, client)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn client_exchange_receives_while_send_is_stalled_and_fails_fast_on_expiry() -> Result<()> {
    // Bind a listener that never completes a WebSocket upgrade so `sender()` stays pending.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let broker = local(listener.local_addr()?.port());
    let pair = Pair::new(&broker)?;
    let client = pair.client(broker.clone())?;
    let query = pair.page(0)?;
    ensure!(matches!(pair.deliver(&query.env)?, Arrival::Request { .. }));
    let reply = pair.server.lock().unwrap().respond(
        query.env.digest_sha512(),
        InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?),
    )?;
    let reply_bytes = reply.to_bytes();
    let nonce = [0x44; 16];
    let sig = pair.phone.sign(&client.peer().control(
        query.handle,
        nonce,
        direct::RESPONSE,
        &reply.digest_sha512(),
    ))?;
    let framed = packet(
        query.handle,
        nonce,
        direct::RESPONSE,
        &direct::encode_response(&reply_bytes, &sig),
    );

    let inject = async {
        while client.peer().routes.active_len() == 0 {
            sleep(Duration::from_millis(5)).await;
        }
        client.peer().routes.receive(&framed);
        Ok::<_, anyhow::Error>(())
    };
    let (got, ()) = timeout(Duration::from_secs(4), async {
        tokio::try_join!(client.exchange(&query.env, query.handle), inject)
    })
    .await??;
    assert_eq!(got, reply);

    // An expired grant fails immediately without waiting for `connection.sender()`.
    let routes = direct::Routes::default();
    let connection = Connection::start(
        broker,
        Zeroizing::new([0x55; 32]),
        Endpoint::Paired(routes.clone()),
    )?;
    let expired_peer = direct::Peer {
        pairing: pair.id,
        identity: pair.desktop.clone(),
        remote: pair.phone.public_key()?,
        connection,
        routes,
        expires: unix_now(),
    };
    let expired_client = Client::with_peer(expired_peer);
    let err = timeout(
        Duration::from_millis(200),
        expired_client.peer().sender_for(b"x"),
    )
    .await?
    .err()
    .context("expected expired grant error")?;
    assert!(err.to_string().contains("expired relay grant"), "{err}");
    let err = timeout(
        Duration::from_millis(200),
        expired_client.exchange(&query.env, query.handle),
    )
    .await?
    .unwrap_err();
    assert!(err.to_string().contains("expired relay grant"), "{err}");
    Ok(())
}

#[tokio::test]
async fn phone_rejects_mismatched_stream_replay_and_deduplicates_reply_routes() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let broker = local(listener.local_addr()?.port());
    let pair = Pair::new(&broker)?;
    let (phone, _offers) = pair.phone(broker)?;

    let query = pair.page(0)?;
    let mut wire_env = query.env.clone();
    wire_env.header.route_handle = [0; 16];
    let wire_bytes = wire_env.to_bytes();

    for i in 0..MAX_ROUTES {
        let mut wrong_stream = query.handle;
        wrong_stream[0] ^= (i as u8) + 1;
        let offer = Offer(packet(wrong_stream, [0; 16], direct::REQUEST, &wire_bytes));
        assert!(phone.accept(offer).is_err());
    }
    let valid_offer = Offer(packet(query.handle, [0; 16], direct::REQUEST, &wire_bytes));
    assert_eq!(phone.accept(valid_offer)?.stream(), query.handle);

    ensure!(matches!(pair.deliver(&query.env)?, Arrival::Request { .. }));
    let reply = pair.server.lock().unwrap().respond(
        query.env.digest_sha512(),
        InnerPayload::KeySyncResponse(KeySyncPayload::for_page(&[], 1, 0)?),
    )?;

    let mut tasks = Vec::new();
    for i in 0..MAX_ROUTES {
        let phone = phone.clone();
        let reply = reply.clone();
        let mut stream = [0u8; 16];
        stream[0] = i as u8;
        tasks.push(tokio::spawn(async move {
            phone
                .respond_with_timeout(stream, &reply, Duration::from_millis(150))
                .await
        }));
    }
    sleep(Duration::from_millis(20)).await;
    assert!(phone.active_route_count() <= 1);
    let mut dup_errors = 0usize;
    let mut timeout_errors = 0usize;
    for task in tasks {
        let err = task.await?.unwrap_err().to_string();
        if err.contains("already in flight") {
            dup_errors += 1;
        } else if err.contains("timed out") {
            timeout_errors += 1;
        } else {
            bail!("unexpected respond error: {err}");
        }
    }
    assert_eq!(dup_errors, MAX_ROUTES - 1);
    assert_eq!(timeout_errors, 1);
    assert_eq!(phone.active_route_count(), 0);

    // Handshake replies also obey `receipt_timeout` when disconnected.
    let mut ch = ClientPool::default().checkout(pair.id, &pair.psk)?;
    let (hello, handle) = ch.handshake(None)?.unwrap();
    let Arrival::Reply(hello_reply) = pair.deliver(&hello)? else {
        bail!("expected handshake reply");
    };
    let err = timeout(
        Duration::from_secs(2),
        phone.respond_with_timeout(handle, &hello_reply, Duration::from_millis(50)),
    )
    .await?
    .unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    Ok(())
}

#[tokio::test]
async fn probe_wakes_rate_limit_backoff_sleep() -> Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let broker = local(tcp.local_addr()?.port());
    let pair = Pair::new(&broker)?;
    let (phone, _offers) = pair.phone(broker)?;

    // Reject the first upgrade with 429 so `maintain` enters the >= 7.5 s backoff.
    let (mut first, _) = timeout(Duration::from_secs(2), tcp.accept()).await??;
    let mut lines = BufReader::new(&mut first).lines();
    while lines
        .next_line()
        .await?
        .is_some_and(|line| !line.is_empty())
    {}
    first
        .write_all(
            b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await?;
    drop(first);

    // Confirm it stays asleep past the normal 200 ms MIN_BACKOFF.
    assert!(
        timeout(Duration::from_millis(350), tcp.accept())
            .await
            .is_err()
    );

    let accept_second = async {
        let (stream, _) = tcp.accept().await?;
        let mut socket = tokio_tungstenite::accept_async(stream).await?;
        assert!(matches!(socket.next().await, Some(Ok(Message::Ping(_)))));
        socket.flush().await?;
        Ok::<_, anyhow::Error>(socket)
    };
    // Must complete well below RATE_LIMIT_MIN_BACKOFF / 2 (7.5 s).
    let ((), _socket) = timeout(Duration::from_secs(3), async {
        tokio::try_join!(phone.probe(), accept_second)
    })
    .await??;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the local workerd relay on PASSHKEY_TEST_RELAY_PORT"]
async fn worker_resume_and_page_continuation() -> Result<()> {
    let mut broker = local(std::env::var("PASSHKEY_TEST_RELAY_PORT")?.parse()?);
    broker
        .base_url
        .push_str(&std::env::var("PASSHKEY_TEST_API_PREFIX")?);
    timeout(Duration::from_secs(20), async {
        persistent_exchange(broker.clone()).await?;
        exchange(broker.clone()).await?;
        let hub = Hub::start(broker.clone())?;
        let ((mut a, first), (mut b, second)) = tokio::try_join!(hub.listen(), hub.listen())?;
        let first = first.target()?;
        let second = second.target()?;
        assert_eq!(first.channel, second.channel);
        assert_ne!(first.key, second.key);
        let (mut da, mut db, mut pa, mut pb) = tokio::try_join!(
            a.accept(),
            b.accept(),
            Link::connect(&broker, &first),
            Link::connect(&broker, &second)
        )?;
        tokio::try_join!(da.send(b"first"), db.send(b"second"))?;
        assert_eq!(pb.read().await?, b"second");
        assert_eq!(pa.read().await?, b"first");
        drop(da);
        drop(a);
        pb.send(b"independent").await?;
        assert_eq!(db.read().await?, b"independent");
        Ok(())
    })
    .await?
}
