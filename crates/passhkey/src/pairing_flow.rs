//! Single-use, expiring TLS pairing invitation with durable commit and exact
//! `PairComplete` retransmission for the accepted acknowledgment.

use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use passhkey_crypto::identity::{DeviceIdentityKeyPair, DeviceIdentityPublicKey};
use passhkey_protocol::channel::is_rejected_flight;
use passhkey_protocol::envelope::{EnvelopeKind, PasshkeyEnvelope};
use passhkey_protocol::pairing::{
    AgentPairHello, DesktopPairing, PairFlight, PairingQrUri, RelayOffer, identity_fingerprint,
};
use passhkey_protocol::unix_now;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::state::{AgentState, PairedPhone};

pub const PAIRING_TTL_SECS: u64 = 300;

/// Format the phone's device identity public key as a 128-bit grouped uppercase
/// hex verification code (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`).
pub fn phone_identity_short_fp(pk: &DeviceIdentityPublicKey) -> String {
    identity_fingerprint(pk)
}

/// Pre-TLS pairing flight rejection (wrong channel or invalid outer HMAC) that
/// left the underlying `DesktopPairing` TLS state intact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedPairFlight(pub String);

impl std::fmt::Display for RejectedPairFlight {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RejectedPairFlight {}

/// Returns `true` if `err` represents a pre-TLS pairing flight rejection that
/// did not poison the pairing TLS session (including across control IPC).
pub fn is_rejected_pair_flight(err: &anyhow::Error) -> bool {
    is_rejected_flight(err) || err.chain().any(|e| e.is::<RejectedPairFlight>())
}

/// Verified metadata shown for attestation and explicit desktop confirmation before commit.
#[derive(Debug, Clone)]
pub struct VerifiedPairAck {
    pub phone_name: String,
    pub phone_fingerprint: String,
    pub key_count: usize,
    pub attestation_chain: Vec<String>,
    pub attestation_challenge: [u8; 32],
}

/// Whether committing a pairing replaced an existing local pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplacedPairing {
    None,
    SamePhone,
    DifferentPhone,
}

/// Result of durably committing a verified pairing acknowledgment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedPair {
    pub complete_envelope: PasshkeyEnvelope,
    pub replaced: ReplacedPairing,
}

struct PendingVerifiedAck {
    ack_hash: [u8; 32],
    summary: VerifiedPairAck,
    phone: PairedPhone,
    // Prepared only after confirmation, then retained if the disk commit fails.
    completion: Option<PasshkeyEnvelope>,
}

/// The live TLS state, candidate replacement identity, and exported PSK never
/// leave the desktop session via IPC.
pub struct PairingSession {
    pub qr: PairingQrUri,
    pub hello: AgentPairHello,
    agent_id: DeviceIdentityKeyPair,
    rotate_identity: bool,
    tls: Option<DesktopPairing>,
    start_pairing_gen: u64,
    replace_allowed: bool,
    pending_verified: Option<PendingVerifiedAck>,
    completed: Option<CompletedPairing>,
}

struct CompletedPairing {
    ack_hash: [u8; 32],
    summary: VerifiedPairAck,
    pairing_id: [u8; 16],
    complete_envelope: PasshkeyEnvelope,
    replaced: ReplacedPairing,
}

impl PairingSession {
    pub async fn start_with_policy(
        state: &Arc<AgentState>,
        hostname: String,
        remote: Option<RelayOffer>,
        replace_allowed: bool,
        skip_attestation: bool,
    ) -> Result<Self> {
        let (start_pairing_gen, current_id, has_paired_phone) =
            state.pairing_start_snapshot().await;
        ensure!(
            replace_allowed || !has_paired_phone,
            "already paired; pass --replace to replace the active phone"
        );
        // Generate a fresh desktop identity when replacing an existing pairing,
        // and commit it atomically with the new phone so an aborted `--replace`
        // leaves the active pairing untouched.
        let rotate_identity = replace_allowed && has_paired_phone;
        let agent_id = if rotate_identity {
            DeviceIdentityKeyPair::generate()?
        } else {
            current_id
        };
        let qr = PairingQrUri::new(
            agent_id.public_key()?.sha256_hash(),
            unix_now() + PAIRING_TTL_SECS,
            hostname,
            remote,
        )?;
        let (tls, hello) = DesktopPairing::start(&qr, &agent_id, skip_attestation)?;
        Ok(Self {
            qr,
            hello,
            agent_id,
            rotate_identity,
            tls: Some(tls),
            start_pairing_gen,
            replace_allowed,
            pending_verified: None,
            completed: None,
        })
    }

    pub fn continue_handshake(&mut self, server: &PairFlight, now_unix: u64) -> Result<PairFlight> {
        self.check_flight(server, now_unix)?;
        self.tls
            .as_mut()
            .context("pairing invitation already consumed")?
            .continue_handshake(server, now_unix)
    }

    /// Reset a failed pre-commitment pairing attempt to a fresh TLS ClientHello and signed
    /// `AgentPairHello` under the same QR invitation so failover can try the next candidate peer.
    pub fn reset_attempt(&mut self) -> Result<AgentPairHello> {
        self.qr.check_expiry(unix_now())?;
        let hello = self
            .tls
            .as_mut()
            .context("pairing invitation already consumed")?
            .reset_attempt(&self.qr, &self.agent_id)?;
        self.hello = hello.clone();
        Ok(hello)
    }

    /// Verify the encrypted acknowledgment without committing, for attestation
    /// verification and explicit desktop user confirmation.
    pub fn verify_ack(&mut self, ack: &PairFlight, now_unix: u64) -> Result<VerifiedPairAck> {
        self.check_flight(ack, now_unix)?;
        let ack_hash = Sha256::digest(ack.to_ble_bytes()).into();
        if let Some(done) = &self.completed {
            ensure!(
                done.ack_hash == ack_hash,
                "pairing invitation already consumed"
            );
            return Ok(done.summary.clone());
        }
        if let Some(pending) = &self.pending_verified {
            ensure!(
                pending.ack_hash == ack_hash,
                "different acknowledgment for this invitation"
            );
            return Ok(pending.summary.clone());
        }
        let mut accepted = self
            .tls
            .as_mut()
            .context("pairing invitation already consumed")?
            .verify_ack(ack, now_unix)?;
        let phone_name = std::mem::take(&mut accepted.payload.phone_name);
        let phone_id_pk = accepted.payload.phone_id_pk.clone();
        let attestation_chain = std::mem::take(&mut accepted.payload.attestation_chain);
        let cached_keys = std::mem::take(&mut accepted.payload.keys);
        let summary = VerifiedPairAck {
            phone_name: phone_name.clone(),
            phone_fingerprint: phone_identity_short_fp(&phone_id_pk),
            key_count: accepted.payload.key_count,
            attestation_chain,
            attestation_challenge: accepted.attestation_challenge,
        };
        self.pending_verified = Some(PendingVerifiedAck {
            ack_hash,
            summary: summary.clone(),
            phone: PairedPhone {
                pairing_id: accepted.pairing_id,
                phone_name,
                phone_id_pk,
                psk: accepted.psk,
                wake: accepted.wake,
                cached_keys,
                cached_keys_revision: 0,
            },
            completion: None,
        });
        Ok(summary)
    }

    fn check_flight(&self, flight: &PairFlight, now: u64) -> Result<()> {
        ensure!(now < self.hello.expires_at, "pairing invitation expired");
        if flight.channel_id != self.hello.channel_id {
            return Err(RejectedPairFlight("wrong pairing channel".into()).into());
        }
        Ok(())
    }

    /// Explicit confirmation: durably commit the verified phone (and rotated
    /// desktop identity on `--replace`), then release the TLS-encrypted
    /// `PairComplete` for delivery.
    pub async fn commit_verified_ack(
        &mut self,
        state: &Arc<AgentState>,
        now_unix: u64,
    ) -> Result<CommittedPair> {
        ensure!(
            now_unix < self.hello.expires_at,
            "pairing invitation expired"
        );
        if let Some(done) = &self.completed {
            ensure!(
                state
                    .paired_phone()
                    .await
                    .is_some_and(|p| p.pairing_id == done.pairing_id),
                "pairing was replaced by a newer phone"
            );
            return Ok(CommittedPair {
                complete_envelope: done.complete_envelope.clone(),
                replaced: done.replaced,
            });
        }

        let pending = self
            .pending_verified
            .as_mut()
            .context("no verified phone acknowledgment awaiting commit")?;
        let complete_env = match &pending.completion {
            Some(env) => env.clone(),
            None => {
                let env = self
                    .tls
                    .as_mut()
                    .context("no pairing TLS session")?
                    .complete(now_unix)?;
                pending.completion = Some(env.clone());
                env
            }
        };
        ensure!(
            complete_env.header.is(EnvelopeKind::PairComplete)
                && complete_env.header.route_handle == pending.phone.pairing_id,
            "invalid PairComplete route"
        );
        let new_identity = self.rotate_identity.then(|| self.agent_id.clone());
        let new_phone_pk = pending.phone.phone_id_pk.clone();
        // The ciphertext is not released on a failed commit. Retain it so a
        // retry does not advance or recreate the one-shot TLS stream.
        let previous = state
            .commit_pairing_checked(
                pending.phone.clone(),
                new_identity,
                self.start_pairing_gen,
                self.replace_allowed,
            )
            .await?;
        let replaced = match previous {
            None => ReplacedPairing::None,
            Some(prev) if prev.phone_id_pk == new_phone_pk => ReplacedPairing::SamePhone,
            Some(_) => ReplacedPairing::DifferentPhone,
        };
        self.rotate_identity = false;
        self.completed = Some(CompletedPairing {
            ack_hash: pending.ack_hash,
            summary: pending.summary.clone(),
            pairing_id: pending.phone.pairing_id,
            complete_envelope: complete_env.clone(),
            replaced,
        });
        self.pending_verified = None;
        self.tls = None;
        self.qr.seed.zeroize();
        self.qr.remote = None;
        Ok(CommittedPair {
            complete_envelope: complete_env,
            replaced,
        })
    }
}

/// Render a compact QR code in the terminal using Unicode half-blocks.
pub fn render_terminal_qr(uri: &str) -> Result<String> {
    use qrcode::QrCode;
    use qrcode::render::{Renderer, unicode::Dense1x2};
    let code = QrCode::new(uri.as_bytes())?;
    let width = code.width();
    // Two modules give one terminal row above and below, two columns on either side.
    Ok(Renderer::new(&code.into_colors(), width, 2)
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .build())
}

#[cfg(test)]
mod tests {
    use super::*;
    use passhkey_crypto::random_bytes;
    use passhkey_protocol::pairing::{PhonePairAccepted, PhonePairing};

    #[test]
    fn terminal_qr_has_a_two_module_border() -> Result<()> {
        let uri = "passhkey://pair?ABCD";
        let width = qrcode::QrCode::new(uri)?.width() + 4;
        let image = render_terminal_qr(uri)?;
        assert_eq!(image.lines().count(), width.div_ceil(2));
        assert!(image.lines().all(|line| line.chars().count() == width));
        Ok(())
    }

    fn complete_phone_handshake(
        desktop: &mut PairingSession,
        phone_id: &DeviceIdentityKeyPair,
        name: &str,
        chain: Vec<String>,
        now: u64,
    ) -> Result<(PhonePairing, PhonePairAccepted, [u8; 32])> {
        let (mut phone, server) = PhonePairing::start(&desktop.hello, &desktop.qr, now)?;
        let finished = desktop.continue_handshake(&server, now)?;
        let challenge = phone.verify_finished(&finished, &phone_id.public_key()?, now)?;
        let accepted =
            phone.acknowledge(&finished, phone_id, name.into(), chain, None, vec![], now)?;
        Ok((phone, accepted, challenge))
    }

    #[tokio::test]
    async fn completion_is_withheld_on_failed_disk_commit_and_retryable() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "passhkey-pair-{}",
            hex::encode(random_bytes::<16>()?)
        ));
        let path = dir.join("state.json");
        let state = AgentState::load_or_create_exclusive(path.clone())?;
        let mut desktop =
            PairingSession::start_with_policy(&state, "desktop".into(), None, true, true).await?;
        let now = unix_now();
        let identity = DeviceIdentityKeyPair::generate()?;
        let (mut phone, accepted, _) =
            complete_phone_handshake(&mut desktop, &identity, "phone", vec![], now)?;
        let verified = desktop.verify_ack(&accepted.ack, now)?;
        assert_eq!(verified.phone_fingerprint.len(), 8 * 4 + 7);

        std::fs::remove_file(&path)?;
        std::fs::create_dir(&path)?;
        assert!(desktop.commit_verified_ack(&state, now).await.is_err());
        assert!(state.paired_phone().await.is_none());
        std::fs::remove_dir(&path)?;

        let committed = desktop.commit_verified_ack(&state, now).await?;
        assert_eq!(committed.replaced, ReplacedPairing::None);
        let repeated = desktop.commit_verified_ack(&state, now).await?;
        assert_eq!(repeated, committed);
        let on_disk = AgentState::load_readonly(path)?
            .paired_phone()
            .await
            .context("not durable")?;
        assert_eq!(on_disk.psk, accepted.psk);
        assert_eq!(on_disk.cached_keys_revision, 0);
        assert_eq!(
            phone
                .open_complete(&committed.complete_envelope, now)?
                .pairing_id,
            accepted.pairing_id
        );
        desktop.verify_ack(&accepted.ack, now)?;
        assert_eq!(
            desktop
                .commit_verified_ack(&state, now)
                .await?
                .complete_envelope,
            committed.complete_envelope
        );
        assert!(
            desktop
                .verify_ack(&accepted.ack, desktop.hello.expires_at)
                .is_err()
        );
        drop(state);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn reset_attempt_recovers_from_rogue_server_flight_before_commit() -> Result<()> {
        let state = AgentState::in_memory()?;
        let mut desktop =
            PairingSession::start_with_policy(&state, "desktop".into(), None, true, true).await?;
        let now = unix_now();
        let initial_hello = desktop.hello.clone();

        let rogue_flight = PairFlight {
            channel_id: desktop.hello.channel_id,
            bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
        };
        assert!(desktop.continue_handshake(&rogue_flight, now).is_err());

        let fresh_hello = desktop.reset_attempt()?;
        assert_eq!(fresh_hello.channel_id, initial_hello.channel_id);
        assert_ne!(fresh_hello.client_hello, initial_hello.client_hello);
        assert_eq!(desktop.hello, fresh_hello);

        let identity = DeviceIdentityKeyPair::generate()?;
        let (mut phone, accepted, _) =
            complete_phone_handshake(&mut desktop, &identity, "honest-phone", vec![], now)?;

        // Tampered outer-HMAC ACK is reported as RejectedPairFlight without poisoning TLS.
        let mut tampered = accepted.ack.clone();
        *tampered.bytes.last_mut().unwrap() ^= 0xff;
        let err = desktop.verify_ack(&tampered, now).unwrap_err();
        assert!(is_rejected_pair_flight(&err));

        let mut wrong_ch = accepted.ack.clone();
        wrong_ch.channel_id[0] ^= 1;
        assert!(is_rejected_pair_flight(
            &desktop.verify_ack(&wrong_ch, now).unwrap_err()
        ));

        let verified = desktop.verify_ack(&accepted.ack, now)?;
        assert_eq!(verified.phone_name, "honest-phone");
        let committed = desktop.commit_verified_ack(&state, now).await?;
        assert_eq!(state.paired_phone().await.unwrap().psk, accepted.psk);
        assert_eq!(
            phone
                .open_complete(&committed.complete_envelope, now)?
                .pairing_id,
            accepted.pairing_id
        );
        Ok(())
    }

    #[tokio::test]
    async fn replace_rotates_agent_identity_atomically_and_reports_phone_change() -> Result<()> {
        let state = AgentState::in_memory()?;
        let initial_pk = state.agent_identity().await?.public_key()?;
        let now = unix_now();
        let phone_a = DeviceIdentityKeyPair::generate()?;
        let phone_b = DeviceIdentityKeyPair::generate()?;

        // Initial pairing keeps the existing desktop identity.
        let mut s1 =
            PairingSession::start_with_policy(&state, "desktop".into(), None, false, true).await?;
        assert_eq!(s1.hello.agent_id_pk, initial_pk);
        let (_, ack1, _) = complete_phone_handshake(&mut s1, &phone_a, "phone-a", vec![], now)?;
        s1.verify_ack(&ack1.ack, now)?;
        let c1 = s1.commit_verified_ack(&state, now).await?;
        assert_eq!(c1.replaced, ReplacedPairing::None);
        assert_eq!(state.agent_identity().await?.public_key()?, initial_pk);

        // Starting without replace fails while paired.
        assert!(
            PairingSession::start_with_policy(&state, "desktop".into(), None, false, true)
                .await
                .is_err()
        );

        // Aborted --replace keeps the old identity and pairing intact.
        let mut aborted =
            PairingSession::start_with_policy(&state, "desktop".into(), None, true, true).await?;
        assert_ne!(aborted.hello.agent_id_pk, initial_pk);
        let (_, ack_abort, _) =
            complete_phone_handshake(&mut aborted, &phone_b, "phone-b", vec![], now)?;
        aborted.verify_ack(&ack_abort.ack, now)?;
        drop(aborted);
        assert_eq!(state.agent_identity().await?.public_key()?, initial_pk);
        assert_eq!(
            state.paired_phone().await.unwrap().pairing_id,
            ack1.pairing_id
        );

        // Committed --replace with a different phone rotates identity and flags the change.
        let mut s2 =
            PairingSession::start_with_policy(&state, "desktop".into(), None, true, true).await?;
        let s2_pk = s2.hello.agent_id_pk.clone();
        assert_ne!(s2_pk, initial_pk);
        let reset_hello = s2.reset_attempt()?;
        assert_eq!(reset_hello.agent_id_pk, s2_pk);
        let (_, ack2, _) = complete_phone_handshake(&mut s2, &phone_b, "phone-b", vec![], now)?;
        s2.verify_ack(&ack2.ack, now)?;
        let c2 = s2.commit_verified_ack(&state, now).await?;
        assert_eq!(c2.replaced, ReplacedPairing::DifferentPhone);
        let repeated = s2.commit_verified_ack(&state, now).await?;
        assert_eq!(repeated, c2);
        assert_eq!(state.agent_identity().await?.public_key()?, s2_pk);

        // Committed --replace with the same phone still rotates identity and reports SamePhone.
        let mut s3 =
            PairingSession::start_with_policy(&state, "desktop".into(), None, true, true).await?;
        let s3_pk = s3.hello.agent_id_pk.clone();
        assert_ne!(s3_pk, s2_pk);
        let (_, ack3, _) = complete_phone_handshake(&mut s3, &phone_b, "phone-b", vec![], now)?;
        s3.verify_ack(&ack3.ack, now)?;
        let c3 = s3.commit_verified_ack(&state, now).await?;
        assert_eq!(c3.replaced, ReplacedPairing::SamePhone);
        assert_eq!(state.agent_identity().await?.public_key()?, s3_pk);
        Ok(())
    }

    #[tokio::test]
    async fn pairing_attestation_challenge_and_chain_are_surfaced_and_required() -> Result<()> {
        let state = AgentState::in_memory()?;
        let now = unix_now();
        let phone_id = DeviceIdentityKeyPair::generate()?;

        let mut desktop =
            PairingSession::start_with_policy(&state, "desktop".into(), None, false, false).await?;
        assert!(!desktop.hello.skip_attestation);
        let chain = vec!["AQID".to_string()];
        let (_, accepted, phone_challenge) =
            complete_phone_handshake(&mut desktop, &phone_id, "pixel", chain.clone(), now)?;
        let verified = desktop.verify_ack(&accepted.ack, now)?;
        assert_eq!(verified.attestation_challenge, phone_challenge);
        assert_eq!(verified.attestation_chain, chain);

        // Empty chain is rejected when skip_attestation is false.
        let mut desktop2 =
            PairingSession::start_with_policy(&state, "desktop".into(), None, false, false).await?;
        assert!(complete_phone_handshake(&mut desktop2, &phone_id, "pixel", vec![], now).is_err());
        Ok(())
    }
}
