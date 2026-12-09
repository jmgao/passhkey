//! A QR pairing's transport state and exact retransmits live only in RAM.
//! The pending TLS credential is committed before an ACK leaves the phone.
use super::*;
use anyhow::{Context, ensure};
use passhkey_protocol::{
    pairing::{MAX_DEVICE_NAME_BYTES, MAX_DEVICE_NAME_CHARS, PhonePairing},
    wake::Credentials,
};

pub(super) const COMPLETED_BLE_PAIRING_GRACE_SECS: u64 = 30;

pub(super) fn ensure_unused(
    state: &PersistedMobileState,
    id: [u8; 16],
    now: u64,
) -> anyhow::Result<()> {
    ensure!(
        !state.paired_desktops.iter().any(|p| p.invitation_id == id)
            && !state.pending_pairings.iter().any(|p| p.invitation_id == id)
            && !state
                .used_invitations
                .iter()
                .any(|&(used, expires_at)| used == id && now < expires_at),
        "pairing invitation was already used; generate a new QR code"
    );
    Ok(())
}

pub(super) fn normalize_phone_name(raw: &str) -> String {
    let sanitized = request_manager::sanitize_ui_display_bounded(
        raw.trim(),
        MAX_DEVICE_NAME_CHARS,
        MAX_DEVICE_NAME_BYTES,
    );
    let trimmed = sanitized.trim();
    if trimmed.is_empty() {
        "Android Phone".into()
    } else {
        trimmed.to_string()
    }
}

pub(super) fn attest_pairing(challenge: &[u8; 32]) -> anyhow::Result<Vec<String>> {
    #[cfg(target_os = "android")]
    {
        storage::attest_pairing(challenge)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = challenge;
        anyhow::bail!("hardware pairing attestation is only available on Android")
    }
}

struct PendingAck {
    pairing: PersistedPendingPairing,
    issued_epoch: Option<u64>,
}

struct Ack {
    finished: PairFlight,
    flight: PairFlight,
    pairing_id: [u8; 16],
    transcript: [u8; 64],
    // Retain the exact result if the first Keystore write fails. Clear after
    // durable commit; retransmits must not recreate removed trust records.
    uncommitted: Option<PendingAck>,
}

pub(super) struct LivePairing {
    hello: AgentPairHello,
    server: PairFlight,
    phone: PhonePairing,
    expires_at: u64,
    completed_at: Option<u64>,
    ack: Option<Ack>,
}

impl LivePairing {
    pub(super) fn start(
        state: &PersistedMobileState,
        hello: AgentPairHello,
        qr: &PairingQrUri,
        now: u64,
    ) -> anyhow::Result<(Self, PairFlight)> {
        qr.check_expiry(now)?;
        let expires_at = hello.expires_at.min(qr.expires_at);
        ensure!(now < expires_at, "pairing invitation expired");
        ensure_unused(state, qr.channel_id, now)?;
        let (phone, server) = PhonePairing::start(&hello, qr, now)?;
        Ok((
            Self {
                hello,
                server: server.clone(),
                phone,
                expires_at,
                completed_at: None,
                ack: None,
            },
            server,
        ))
    }

    pub(super) fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub(super) fn mark_completed(&mut self, now: u64) {
        self.completed_at.get_or_insert(now);
    }

    pub(super) fn retain_until(&self) -> u64 {
        match self.completed_at {
            Some(at) => self
                .expires_at
                .min(at.saturating_add(COMPLETED_BLE_PAIRING_GRACE_SECS)),
            None => self.expires_at,
        }
    }

    pub(super) fn repeat_hello(&self, bytes: &[u8], now: u64) -> anyhow::Result<PairFlight> {
        ensure!(now < self.retain_until(), "pairing invitation expired");
        ensure!(
            self.hello.to_ble_bytes() == bytes,
            "different Hello for a live pairing invitation"
        );
        Ok(self.server.clone())
    }

    pub(super) fn pairing_id(&self) -> Option<[u8; 16]> {
        self.ack
            .as_ref()
            .filter(|ack| ack.uncommitted.is_none())
            .map(|ack| ack.pairing_id)
    }

    pub(super) fn check_live(&self, state: &PersistedMobileState, now: u64) -> anyhow::Result<()> {
        ensure!(now < self.retain_until(), "pairing invitation expired");
        if let Some(id) = self.pairing_id() {
            ensure!(
                snapshot_pairing_for_envelope(state, id, now).is_some(),
                "pairing expired, replaced or removed"
            );
        }
        Ok(())
    }

    /// Verify the desktop's `Finished` flight and return the attestation challenge
    /// when hardware attestation is required (or `None` on exact ACK retry or when
    /// `skip_attestation` was negotiated).
    pub(super) fn prepare_ack(
        &mut self,
        state: &MobileAppState,
        finished: &PairFlight,
        qr: &PairingQrUri,
        now: u64,
    ) -> anyhow::Result<Option<[u8; 32]>> {
        self.check_live(&state.persisted, now)?;
        ensure!(
            finished.channel_id == self.hello.channel_id && qr.channel_id == finished.channel_id,
            "pairing flight for a different invitation"
        );
        if let Some(ack) = &self.ack {
            ensure!(
                &ack.finished == finished,
                "different Finished for a live pairing invitation"
            );
            return Ok(None);
        }
        ensure_unused(&state.persisted, qr.channel_id, now)?;
        let phone_pk = state.phone_id.public_key()?;
        let challenge = self.phone.verify_finished(finished, &phone_pk, now)?;
        Ok((!self.phone.skip_attestation()).then_some(challenge))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn acknowledge(
        &mut self,
        state: &mut MobileAppState,
        finished: &PairFlight,
        qr: &PairingQrUri,
        phone_name: &str,
        attestation_chain: Vec<String>,
        now: u64,
    ) -> anyhow::Result<(PairFlight, [u8; 16], approval::PolicyCancelled)> {
        self.check_live(&state.persisted, now)?;
        ensure!(
            finished.channel_id == self.hello.channel_id && qr.channel_id == finished.channel_id,
            "pairing flight for a different invitation"
        );
        let ack = match &mut self.ack {
            Some(ack) => {
                ensure!(
                    &ack.finished == finished,
                    "different Finished for a live pairing invitation"
                );
                ack
            }
            None => {
                ensure_unused(&state.persisted, qr.channel_id, now)?;
                // Verify Finished before signing wake credentials or consuming an epoch.
                let phone_pk = state.phone_id.public_key()?;
                self.phone.verify_finished(finished, &phone_pk, now)?;
                ensure!(
                    self.phone.skip_attestation() || !attestation_chain.is_empty(),
                    "missing hardware pairing attestation chain"
                );
                let (wake, issued_epoch) = match qr.remote.as_ref() {
                    Some(invite) => {
                        let epoch = state.persisted.next_grant_epoch;
                        let cred = Credentials::issue(
                            &state.phone_id,
                            &self.hello.agent_id_pk,
                            invite,
                            epoch,
                            now,
                        )?;
                        (Some(cred), Some(epoch))
                    }
                    None => (None, None),
                };
                let accepted = self.phone.acknowledge(
                    finished,
                    &state.phone_id,
                    normalize_phone_name(phone_name),
                    attestation_chain,
                    wake,
                    state.key_summaries(),
                    now,
                )?;
                self.ack.insert(Ack {
                    finished: finished.clone(),
                    flight: accepted.ack,
                    pairing_id: accepted.pairing_id,
                    transcript: accepted.transcript,
                    uncommitted: Some(PendingAck {
                        issued_epoch,
                        pairing: PersistedPendingPairing {
                            pairing_id: accepted.pairing_id,
                            pair_transcript_hash: accepted.transcript.to_vec(),
                            hostname: request_manager::sanitize_ui_display_str(
                                &self.hello.hostname,
                                request_manager::MAX_UI_DISPLAY_CHARS,
                            ),
                            agent_id_pk: self.hello.agent_id_pk.clone(),
                            wake: accepted.wake,
                            expires_at: self.expires_at,
                            psk: accepted.psk,
                            invitation_id: qr.channel_id,
                        },
                    }),
                })
            }
        };
        let mut cancelled = approval::PolicyCancelled::default();
        if let Some(pending) = ack.uncommitted.as_ref() {
            ensure_unused(&state.persisted, qr.channel_id, now)?;
            ensure!(
                snapshot_pairing_for_envelope(&state.persisted, ack.pairing_id, now).is_none(),
                "pairing ID already in use"
            );
            let phone = state.phone_id.clone();
            cancelled = state
                .commit_policy(|next, _| {
                    if let Some(epoch) = pending.issued_epoch {
                        if epoch != next.next_grant_epoch || epoch < next.min_grant_epoch {
                            return Err("wake grant epoch changed; generate a new QR code".into());
                        }
                        next.next_grant_epoch = epoch
                            .checked_add(1)
                            .filter(|&n| n <= storage::MAX_GRANT_EPOCH)
                            .ok_or("wake grant epoch exhausted")?;
                    }
                    upsert_pending_pairing(next, &phone, pending.pairing.clone(), now)?;
                    next.record_used_invitation(qr.channel_id, qr.expires_at, now);
                    Ok(())
                })
                .map_err(anyhow::Error::msg)
                .context("persisting TLS pairing before acknowledgement")?;
            ack.uncommitted = None;
        }
        Ok((ack.flight.clone(), ack.pairing_id, cancelled))
    }

    pub(super) fn complete(
        &mut self,
        state: &mut MobileAppState,
        env: &PasshkeyEnvelope,
        now: u64,
    ) -> anyhow::Result<(Vec<String>, Vec<PendingImportHandle>)> {
        self.check_live(&state.persisted, now)?;
        let ack = self
            .ack
            .as_ref()
            .filter(|ack| ack.uncommitted.is_none())
            .context("no durably acknowledged pairing")?;
        ensure!(
            env.header.is(EnvelopeKind::PairComplete)
                && env.header.route_handle == ack.pairing_id
                && env.header.encapsulation.as_slice() == self.hello.channel_id,
            "unexpected pairing completion route"
        );
        let complete = self.phone.open_complete(env, now)?;
        ensure!(
            complete.pairing_id == ack.pairing_id
                && complete.pair_transcript_hash.as_slice() == ack.transcript,
            "pairing completion transcript mismatch"
        );
        let previous = (state.persisted.clone(), state.requests.clone());
        let (changed, cancelled, cancelled_imports) =
            confirm_or_update_pairing(state, ack.pairing_id, true, now, false)
                .map_err(anyhow::Error::msg)?;
        if changed && let Err(err) = state.save() {
            // PhonePairing allows exact completion replay, including after a
            // failed write. Restore the prior active pairing and its requests.
            (state.persisted, state.requests) = previous;
            return Err(anyhow::Error::msg(err));
        }
        self.mark_completed(now);
        Ok((cancelled, cancelled_imports))
    }
}
