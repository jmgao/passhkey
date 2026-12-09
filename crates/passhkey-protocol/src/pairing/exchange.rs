//! One live handshake per invitation. Cache exact flights for retransmission;
//! never replay a TLS record into libssl or persist the connection itself.
use super::{
    AgentPairHello, PairFlight, PairingPsk, PairingQrUri, PhonePairAckPayload, check_device_name,
    check_pairing_expiry, validate_attestation_chain,
};
use crate::{
    channel::{RejectedFlight, tls::Tls},
    codec::{LeReader, LeWriter},
    envelope::{EnvelopeHeader, EnvelopeKind, PasshkeyEnvelope},
    types::{PROTOCOL_VERSION, PairCompletePayload, PublicKeySummary},
    wake::{Credentials, DesktopBearer, Invite, PhoneBearer, Routed},
};
use anyhow::{Context, Result, bail, ensure};
use passhkey_crypto::identity::{DeviceIdentityKeyPair, DeviceIdentityPublicKey};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

type Id = [u8; 16];
type Transcript = [u8; 64];

/// Derive the Android Keystore attestation challenge for `passhkey/pair/1` from
/// the dedicated TLS 1.3 exporter, `phone_id_pk`, and `SHA-512(hello.to_ble_bytes())`.
pub fn pairing_attestation_challenge(
    tls_exporter: &[u8; 32],
    phone_id_pk: &DeviceIdentityPublicKey,
    hello_digest: &[u8; 64],
) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"passhkey/1/pair-attestation-challenge\0")
        .chain_update(tls_exporter)
        .chain_update(phone_id_pk.sha256_hash())
        .chain_update(hello_digest)
        .finalize()
        .into()
}

/// Verified pairing acknowledgement and TLS-exported secrets on the desktop.
#[derive(Clone, Debug)]
pub struct DesktopPairAccepted {
    pub payload: PhonePairAckPayload,
    pub pairing_id: Id,
    pub transcript: Transcript,
    pub psk: PairingPsk,
    /// Relay credentials paired with the TLS-exported `DesktopBearer` (when remote).
    pub wake: Option<Routed<DesktopBearer>>,
    /// Expected challenge for verifying `payload.attestation_chain`.
    pub attestation_challenge: [u8; 32],
}

/// Sealed pairing acknowledgement and TLS-exported secrets on the phone.
#[derive(Clone, Debug)]
pub struct PhonePairAccepted {
    pub ack: PairFlight,
    pub pairing_id: Id,
    pub transcript: Transcript,
    pub psk: PairingPsk,
    /// Relay credentials paired with `SHA-256(desktop_bearer)` (when remote).
    pub wake: Option<Routed<PhoneBearer>>,
}

struct Session {
    tls: Tls,
    hello: AgentPairHello,
    hello_digest: Transcript,
    remote: Option<Invite>,
}
impl Session {
    fn new(tls: Tls, hello: AgentPairHello, remote: Option<Invite>) -> Self {
        let hello_digest = Sha512::digest(hello.to_ble_bytes()).into();
        Self {
            tls,
            hello,
            hello_digest,
            remote,
        }
    }
    fn check(&self, id: Id, now: u64) -> Result<()> {
        check_pairing_expiry(self.hello.expires_at, now)?;
        if id != self.hello.channel_id {
            return Err(RejectedFlight("wrong pairing channel".into()).into());
        }
        Ok(())
    }
    fn tag(&self, step: &[u8], bytes: &[u8]) -> Result<[u8; 32]> {
        let key = self
            .tls
            .export("EXPORTER-passhkey-1-pair-flight", &self.hello.channel_id)?;
        Ok(crate::channel::hmac_sha256(&key, &[step, bytes]))
    }
    fn seal(&self, step: &[u8], mut bytes: Vec<u8>) -> Result<Vec<u8>> {
        bytes.extend_from_slice(&self.tag(step, &bytes)?);
        Ok(bytes)
    }
    // Verify the outer HMAC before handing any bytes to the invitation's only TLS stream.
    fn input(&mut self, step: &[u8], bytes: &[u8]) -> Result<()> {
        if bytes.len() <= 32 {
            return Err(RejectedFlight("truncated pairing flight".into()).into());
        }
        let (records, tag) = bytes.split_at(bytes.len() - 32);
        if !openssl::memcmp::eq(&self.tag(step, records)?, tag) {
            return Err(RejectedFlight("invalid pairing flight".into()).into());
        }
        self.tls.input(records)
    }
    fn packet(&self, bytes: Vec<u8>) -> PairFlight {
        PairFlight {
            channel_id: self.hello.channel_id,
            bytes,
        }
    }
    fn validate_attestation_presence(&self, chain: &[String]) -> Result<()> {
        if self.hello.skip_attestation {
            ensure!(
                chain.is_empty(),
                "unexpected pairing attestation chain when attestation is skipped"
            );
        } else {
            ensure!(!chain.is_empty(), "missing pairing attestation chain");
        }
        validate_attestation_chain(chain)?;
        Ok(())
    }
    fn validate_grant(&self, payload: &PhonePairAckPayload, now: u64) -> Result<()> {
        match (&self.remote, &payload.wake) {
            (None, None) => Ok(()),
            (Some(invite), Some(wake)) => {
                wake.validate(&payload.phone_id_pk, &self.hello.agent_id_pk, invite, now)
            }
            _ => bail!("pairing transport mismatch"),
        }
    }
    fn attestation_challenge(&self, phone_id_pk: &DeviceIdentityPublicKey) -> Result<[u8; 32]> {
        let exporter: Zeroizing<[u8; 32]> = self
            .tls
            .export("EXPORTER-passhkey-1-pair-attestation", &self.hello_digest)?;
        Ok(pairing_attestation_challenge(
            &exporter,
            phone_id_pk,
            &self.hello_digest,
        ))
    }
    fn export_desktop_bearer(&self, pairing_id: Id, wake: &Credentials) -> Result<DesktopBearer> {
        let mut context = Vec::with_capacity(64 + 16 + 32 + 16);
        context.extend_from_slice(&self.hello_digest);
        context.extend_from_slice(&pairing_id);
        context.extend_from_slice(&wake.broker);
        context.extend_from_slice(&wake.grant_id());
        let secret: Zeroizing<[u8; 32]> = self
            .tls
            .export("EXPORTER-passhkey-1-relay-bearer", &context)?;
        Ok(DesktopBearer::from_bytes(*secret))
    }
    // Bind the signature to this exact handshake, not just the invitation.
    // Sign canonical wire bytes so verification never recompresses a key list.
    fn proof(&self, payload: &[u8]) -> Result<Transcript> {
        let binding: Zeroizing<[u8; 48]> = self
            .tls
            .export("EXPORTER-passhkey-1-phone-binding", &self.hello_digest)?;
        Ok(Sha512::new()
            .chain_update(b"passhkey/1/phone-ack\0")
            .chain_update(binding.as_slice())
            .chain_update(payload)
            .finalize()
            .into())
    }
    fn derive_pairing(&self, ack: &PairFlight) -> Result<(Id, Transcript, PairingPsk)> {
        let hash: Transcript = Sha512::new()
            .chain_update(b"passhkey/1/confirmation\0")
            .chain_update(self.hello_digest)
            .chain_update(ack.to_ble_bytes())
            .finalize()
            .into();
        let mut id = [0; 16];
        id.copy_from_slice(
            &Sha256::new()
                .chain_update(b"passhkey/1/pairing-id\0")
                .chain_update(hash)
                .finalize()[..16],
        );
        let psk = PairingPsk::from_bytes(
            *self
                .tls
                .export("EXPORTER-passhkey-1-operational-psk", &hash)?,
        );
        Ok((id, hash, psk))
    }
}

pub struct DesktopPairing {
    session: Session,
    poisoned: bool,
    handshake: Option<(PairFlight, PairFlight)>,
    accepted: Option<(PairFlight, DesktopPairAccepted)>,
    complete: Option<PasshkeyEnvelope>,
}
impl DesktopPairing {
    pub fn start(
        qr: &PairingQrUri,
        agent: &DeviceIdentityKeyPair,
        skip_attestation: bool,
    ) -> Result<(Self, AgentPairHello)> {
        let agent_id_pk = agent.public_key()?;
        ensure!(
            qr.version == PROTOCOL_VERSION && agent_id_pk.sha256_hash() == qr.agent_pk_hash,
            "invalid desktop invitation"
        );
        check_device_name(&qr.hostname, "hostname")?;
        let mut tls = Tls::pairing(&qr.seed, &qr.channel_id, false)?;
        let mut hello = AgentPairHello {
            version: qr.version,
            channel_id: qr.channel_id,
            expires_at: qr.expires_at,
            hostname: qr.hostname.clone(),
            skip_attestation,
            agent_id_pk,
            client_hello: tls.start()?,
            signature: Vec::new(),
        };
        hello.signature = agent.sign(&hello.sign_input(qr)?)?;
        let session = Session::new(tls, hello.clone(), qr.remote.clone());
        Ok((
            Self {
                session,
                poisoned: false,
                handshake: None,
                accepted: None,
                complete: None,
            },
            hello,
        ))
    }

    /// Recover from a failed/rogue peer flight before the handshake commits by
    /// regenerating a fresh TLS pairing ClientHello and signed AgentPairHello
    /// under the same scanned QR invitation.
    pub fn reset_attempt(
        &mut self,
        qr: &PairingQrUri,
        agent: &DeviceIdentityKeyPair,
    ) -> Result<AgentPairHello> {
        ensure!(
            self.handshake.is_none() && self.accepted.is_none() && self.complete.is_none(),
            "pairing handshake already committed"
        );
        ensure!(
            qr.version == PROTOCOL_VERSION
                && qr.channel_id == self.session.hello.channel_id
                && qr.expires_at == self.session.hello.expires_at
                && qr.hostname == self.session.hello.hostname
                && qr.remote == self.session.remote,
            "pairing invitation mismatch"
        );
        let (fresh, hello) = Self::start(qr, agent, self.session.hello.skip_attestation)?;
        *self = fresh;
        Ok(hello)
    }

    pub fn continue_handshake(&mut self, server: &PairFlight, now: u64) -> Result<PairFlight> {
        self.session.check(server.channel_id, now)?;
        if let Some((previous, finished)) = &self.handshake {
            ensure!(
                previous == server,
                "different server flight for this invitation"
            );
            return Ok(finished.clone());
        }
        ensure!(
            !self.poisoned,
            "pairing handshake attempt failed; reset attempt before retrying"
        );
        self.poisoned = true;
        self.session.tls.input(&server.bytes)?;
        self.session.tls.finish()?;
        let bytes = self.session.tls.take()?;
        let finished = self
            .session
            .packet(self.session.seal(b"finished\0", bytes)?);
        self.poisoned = false;
        self.handshake = Some((server.clone(), finished.clone()));
        Ok(finished)
    }

    /// Compute the pairing attestation challenge after `continue_handshake` completes.
    pub fn attestation_challenge(&self, phone_id_pk: &DeviceIdentityPublicKey) -> Result<[u8; 32]> {
        ensure!(self.handshake.is_some(), "pairing handshake incomplete");
        self.session.attestation_challenge(phone_id_pk)
    }

    /// Verify the encrypted phone acknowledgement. Outer-HMAC and routing-header
    /// failures return a [`RejectedFlight`] (check with `channel::is_rejected_flight`)
    /// without poisoning the TLS session.
    pub fn verify_ack(&mut self, ack: &PairFlight, now: u64) -> Result<DesktopPairAccepted> {
        self.session.check(ack.channel_id, now)?;
        ensure!(self.handshake.is_some(), "pairing handshake incomplete");
        if let Some((previous, verified)) = &self.accepted {
            if previous != ack {
                return Err(RejectedFlight("different phone acknowledgement".into()).into());
            }
            return Ok(verified.clone());
        }
        ensure!(!self.poisoned, "pairing acknowledgement already failed");
        self.session.input(b"ack\0", &ack.bytes)?;
        self.poisoned = true;
        let message = self.session.tls.read(crate::channel::MAX_BODY)?;
        let mut r = LeReader::new(&message);
        let body = r.read_bytes()?;
        let signature = r.read_bytes()?;
        r.ensure_eof()?;
        let payload = PhonePairAckPayload::from_binary(body)?;
        let identity = DeviceIdentityPublicKey::from_bytes(payload.phone_id_pk.bytes.clone())?;
        identity.verify(&self.session.proof(body)?, signature)?;
        self.session
            .validate_attestation_presence(&payload.attestation_chain)?;
        self.session.validate_grant(&payload, now)?;
        let (pairing_id, transcript, psk) = self.session.derive_pairing(ack)?;
        let wake = payload
            .wake
            .as_ref()
            .map(|creds| {
                let bearer = self.session.export_desktop_bearer(pairing_id, creds)?;
                Ok::<_, anyhow::Error>(creds.clone().for_desktop(bearer))
            })
            .transpose()?;
        let attestation_challenge = self.session.attestation_challenge(&payload.phone_id_pk)?;
        let result = DesktopPairAccepted {
            payload,
            pairing_id,
            transcript,
            psk,
            wake,
            attestation_challenge,
        };
        self.poisoned = false;
        self.accepted = Some((ack.clone(), result.clone()));
        Ok(result)
    }

    /// The caller releases this flight only after explicit user confirmation
    /// and durable commit. The encrypted transcript confirms the exact ACK.
    pub fn complete(&mut self, now: u64) -> Result<PasshkeyEnvelope> {
        let s = &mut self.session;
        s.check(s.hello.channel_id, now)?;
        if let Some(previous) = &self.complete {
            return Ok(previous.clone());
        }
        let (_, accepted) = self
            .accepted
            .as_ref()
            .context("no verified phone acknowledgement")?;
        let records = s.tls.send(&accepted.transcript)?;
        let complete = PasshkeyEnvelope {
            header: EnvelopeHeader {
                version: PROTOCOL_VERSION,
                kind: EnvelopeKind::PairComplete,
                route_handle: accepted.pairing_id,
                encapsulation: s.hello.channel_id.to_vec(),
            },
            ciphertext: s.seal(b"complete\0", records)?,
        };
        self.complete = Some(complete.clone());
        Ok(complete)
    }
}

pub struct PhonePairing {
    session: Session,
    poisoned: bool,
    finished: Option<PairFlight>,
    accepted: Option<PhonePairAccepted>,
    complete: Option<PasshkeyEnvelope>,
}
impl PhonePairing {
    pub fn start(
        hello: &AgentPairHello,
        qr: &PairingQrUri,
        now: u64,
    ) -> Result<(Self, PairFlight)> {
        hello.verify_against_qr(qr, now)?;
        let mut tls = Tls::pairing(&qr.seed, &hello.channel_id, true)?;
        tls.input(&hello.client_hello)?;
        let server = PairFlight {
            channel_id: hello.channel_id,
            bytes: tls.start()?,
        };
        let session = Session::new(tls, hello.clone(), qr.remote.clone());
        Ok((
            Self {
                session,
                poisoned: false,
                finished: None,
                accepted: None,
                complete: None,
            },
            server,
        ))
    }

    pub fn skip_attestation(&self) -> bool {
        self.session.hello.skip_attestation
    }

    /// Verify the desktop's `Finished` flight (idempotent for exact retries) and
    /// return the pairing attestation challenge. Callers must generate hardware
    /// attestation and issue wake `Credentials` only after this succeeds.
    pub fn verify_finished(
        &mut self,
        finished: &PairFlight,
        phone_id_pk: &DeviceIdentityPublicKey,
        now: u64,
    ) -> Result<[u8; 32]> {
        self.session.check(finished.channel_id, now)?;
        if let Some(prior) = &self.finished {
            if prior != finished {
                return Err(RejectedFlight("different client Finished".into()).into());
            }
            return self.session.attestation_challenge(phone_id_pk);
        }
        ensure!(!self.poisoned, "pairing handshake already failed");
        self.session.input(b"finished\0", &finished.bytes)?;
        self.poisoned = true;
        self.session.tls.finish()?;
        self.poisoned = false;
        self.finished = Some(finished.clone());
        self.session.attestation_challenge(phone_id_pk)
    }

    /// Return the pairing attestation challenge once `verify_finished` has succeeded.
    pub fn attestation_challenge(&self, phone_id_pk: &DeviceIdentityPublicKey) -> Result<[u8; 32]> {
        ensure!(self.finished.is_some(), "client Finished not yet verified");
        self.session.attestation_challenge(phone_id_pk)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn acknowledge(
        &mut self,
        finished: &PairFlight,
        phone_id: &DeviceIdentityKeyPair,
        phone_name: String,
        attestation_chain: Vec<String>,
        wake: Option<Credentials>,
        keys: Vec<PublicKeySummary>,
        now: u64,
    ) -> Result<PhonePairAccepted> {
        let s = &mut self.session;
        s.check(finished.channel_id, now)?;
        let Some(prior) = &self.finished else {
            bail!("client Finished not yet verified");
        };
        if prior != finished {
            return Err(RejectedFlight("different client Finished".into()).into());
        }
        if let Some(result) = &self.accepted {
            return Ok(result.clone());
        }
        ensure!(!self.poisoned, "pairing handshake already failed");
        check_device_name(&phone_name, "phone name")?;
        s.validate_attestation_presence(&attestation_chain)?;
        let payload = PhonePairAckPayload {
            phone_id_pk: phone_id.public_key()?,
            phone_name,
            attestation_chain,
            wake,
            key_count: keys.len(),
            keys,
        };
        s.validate_grant(&payload, now)?;
        let body = Zeroizing::new(payload.to_binary()?);
        let mut w = LeWriter::new();
        w.write_bytes(&body);
        w.write_bytes(&phone_id.sign(&s.proof(&body)?)?);
        let framed = Zeroizing::new(w.into_bytes());
        self.poisoned = true;
        let bytes = s.tls.send(&framed)?;
        let ack = s.packet(s.seal(b"ack\0", bytes)?);
        let (pairing_id, transcript, psk) = s.derive_pairing(&ack)?;
        let routed_wake = payload
            .wake
            .as_ref()
            .map(|creds| {
                let bearer = s.export_desktop_bearer(pairing_id, creds)?.phone_bearer();
                Ok::<_, anyhow::Error>(creds.clone().for_phone(bearer))
            })
            .transpose()?;
        self.poisoned = false;
        let result = PhonePairAccepted {
            ack,
            pairing_id,
            transcript,
            psk,
            wake: routed_wake,
        };
        self.accepted = Some(result.clone());
        Ok(result)
    }

    pub fn open_complete(
        &mut self,
        env: &PasshkeyEnvelope,
        now: u64,
    ) -> Result<PairCompletePayload> {
        let s = &mut self.session;
        s.check(s.hello.channel_id, now)?;
        let accepted = self
            .accepted
            .as_ref()
            .context("phone acknowledgement missing")?;
        if !(env.header.is(EnvelopeKind::PairComplete)
            && env.header.route_handle == accepted.pairing_id
            && env.header.encapsulation == s.hello.channel_id)
        {
            return Err(RejectedFlight("pairing completion routing mismatch".into()).into());
        }
        if let Some(previous) = &self.complete {
            if previous != env {
                return Err(RejectedFlight("different pairing completion".into()).into());
            }
        } else {
            ensure!(!self.poisoned, "pairing completion already failed");
            s.input(b"complete\0", &env.ciphertext)?;
            self.poisoned = true;
            ensure!(
                s.tls.read(accepted.transcript.len())?.as_slice() == accepted.transcript,
                "wrong confirmation transcript"
            );
            self.poisoned = false;
            self.complete = Some(env.clone());
        }
        Ok(PairCompletePayload {
            pairing_id: accepted.pairing_id,
            pair_transcript_hash: accepted.transcript.to_vec(),
            desktop_hostname: s.hello.hostname.clone(),
        })
    }
}
