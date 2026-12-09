//! The outer framing is deliberately tiny. Verify the Keystore seal and the
//! digest of the exact metadata bytes before deserializing any public records.
use super::*;
use crate::remote;
use anyhow::ensure;
use passhkey_crypto::aead;
use passhkey_protocol::wake::Revocation;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

// Explicit allowlist for authenticated-but-readable data. Wake credentials are
// public authorizations; routing secrets and private key material stay sealed.
#[derive(Serialize, Deserialize)]
struct Metadata {
    keys: Vec<(PublicKeySummary, String)>,
    desktops: Vec<(DeviceIdentityPublicKey, Option<Credentials>)>,
    revoked: Vec<([u8; 32], Revocation)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    encrypted_activity: Option<EncryptedActivity>,
}

// A fresh key per snapshot keeps the history out of the hardware operation.
// The sealed metadata hash also binds this ciphertext to this exact snapshot.
type ActivityKey = SealedKey32;

#[derive(Serialize, Deserialize)]
struct EncryptedActivity {
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

impl EncryptedActivity {
    const AAD: &[u8] = b"passhkey-mobile-activity-v1";

    fn encrypt(entries: &[ActivityEntry]) -> Result<(ActivityKey, Self)> {
        let key = SealedKey32(random_bytes()?);
        let nonce = random_bytes()?;
        let plaintext = pack(&entries)?;
        let ciphertext = aead::seal(&key.0, &nonce, &plaintext, Self::AAD)
            .map_err(|_| anyhow::anyhow!("activity encryption failed"))?;
        Ok((key, Self { nonce, ciphertext }))
    }

    fn decrypt(self, key: ActivityKey) -> Result<Vec<ActivityEntry>> {
        let plaintext = aead::open(&key.0, &self.nonce, self.ciphertext, Self::AAD)
            .map_err(|_| anyhow::anyhow!("activity authentication failed"))?;
        unpack(&plaintext)
    }
}

#[derive(Serialize, Deserialize)]
struct Pair {
    id: [u8; 16],
    transcript: Vec<u8>,
    hostname: String,
    bearer: Option<PhoneBearer>,
    psk: PairingPsk,
    invitation_id: [u8; 16],
}

const STATE_VERSION: u8 = 1;

#[derive(Deserialize)]
struct VersionHeader {
    version: u64,
}

#[derive(Serialize, Deserialize)]
struct Private {
    version: u8,
    metadata_hash: [u8; 32],
    identity: ChannelSecrets,
    key_revision: u64,
    next_grant_epoch: u64,
    min_grant_epoch: u64,
    sealed_seeds: Vec<Option<String>>,
    settings: MobileSettings,
    paired: Vec<(Pair, Option<u64>)>,
    pending: Vec<(Pair, u64)>,
    used_invitations: Vec<([u8; 16], u64)>,
    known_hosts: Vec<KnownHostEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    activity_key: Option<ActivityKey>,
    request_counters: HashMap<[u8; 16], u128>,
    remote: remote::State,
    pending_split_installs: Vec<[u8; 16]>,
    pending_wrapped_installs: Vec<[u8; 16]>,
}

struct CountingWriter(usize);

impl std::io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_add(buf.len())
            .ok_or_else(|| std::io::Error::other("serialized state size overflow"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct ZeroizingWriter(Zeroizing<Vec<u8>>);

impl std::io::Write for ZeroizingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() > self.0.capacity() - self.0.len() {
            // Allocate a new buffer and drop/zeroize the old one instead of
            // letting Vec reallocation leave an unzeroized copy on the heap.
            let needed = self
                .0
                .len()
                .checked_add(buf.len())
                .ok_or_else(|| std::io::Error::other("serialized state size overflow"))?;
            let mut grown =
                Zeroizing::new(Vec::with_capacity(needed.max(self.0.capacity().saturating_mul(2))));
            grown.extend_from_slice(&self.0);
            self.0 = grown;
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialize_msgpack<W: std::io::Write>(writer: W, value: &impl Serialize) -> Result<()> {
    value.serialize(
        &mut rmp_serde::Serializer::new(writer)
            .with_struct_map()
            .with_bytes(rmp_serde::config::BytesMode::ForceIterables),
    )?;
    Ok(())
}

fn pack(value: &impl Serialize) -> Result<Zeroizing<Vec<u8>>> {
    let mut counter = CountingWriter(0);
    serialize_msgpack(&mut counter, value)?;
    let mut writer = ZeroizingWriter(Zeroizing::new(Vec::with_capacity(counter.0)));
    serialize_msgpack(&mut writer, value)?;
    Ok(writer.0)
}

fn unpack<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let mut input = rmp_serde::Deserializer::new(std::io::Cursor::new(bytes));
    let value = T::deserialize(&mut input)?;
    ensure!(
        input.position() == bytes.len() as u64,
        "trailing state bytes"
    );
    Ok(value)
}

fn frame(sealed: &[u8], public: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(sealed.len())?.to_be_bytes();
    Ok([len.as_slice(), sealed, public].concat())
}

fn open<'a>(raw: &'a [u8], unseal: StateCipher<'_>) -> Result<(Zeroizing<Vec<u8>>, &'a [u8])> {
    let (len, rest) = raw
        .split_first_chunk::<4>()
        .context("missing state header")?;
    let (ct, public) = rest
        .split_at_checked(u32::from_be_bytes(*len) as usize)
        .context("truncated state seal")?;
    Ok((Zeroizing::new(unseal(ct)?), public))
}

impl Metadata {
    fn record_desktop(
        &mut self,
        desktop: &DeviceIdentityPublicKey,
        route: Option<&Routed<PhoneBearer>>,
    ) -> Option<PhoneBearer> {
        self.desktops
            .push((desktop.clone(), route.map(|r| r.credentials.clone())));
        route.map(|r| r.bearer.clone())
    }
}

impl PersistedMobileState {
    pub(super) fn encode(&self, seal: StateCipher<'_>) -> Result<Vec<u8>> {
        let (activity_key, encrypted_activity) = if self.activity.is_empty() {
            (None, None)
        } else {
            let (key, encrypted) = EncryptedActivity::encrypt(&self.activity)?;
            (Some(key), Some(encrypted))
        };
        let mut metadata = Metadata {
            keys: self
                .keys
                .iter()
                .map(|k| (k.summary.clone(), k.authorized_key_line.clone()))
                .collect(),
            desktops: Vec::new(),
            revoked: self.remote.revoked.clone(),
            encrypted_activity,
        };
        // Both lists share a single authenticated order: confirmed, then pending.
        let paired = self
            .paired_desktops
            .iter()
            .map(|d| {
                let bearer = metadata.record_desktop(&d.agent_id_pk, d.wake.as_ref());
                (
                    Pair {
                        id: d.pairing_id,
                        transcript: d.pair_transcript_hash.clone(),
                        hostname: d.hostname.clone(),
                        bearer,
                        psk: d.psk.clone(),
                        invitation_id: d.invitation_id,
                    },
                    d.last_used_at,
                )
            })
            .collect();
        let pending = self
            .pending_pairings
            .iter()
            .map(|d| {
                let bearer = metadata.record_desktop(&d.agent_id_pk, d.wake.as_ref());
                (
                    Pair {
                        id: d.pairing_id,
                        transcript: d.pair_transcript_hash.clone(),
                        hostname: d.hostname.clone(),
                        bearer,
                        psk: d.psk.clone(),
                        invitation_id: d.invitation_id,
                    },
                    d.expires_at,
                )
            })
            .collect();
        let public = pack(&metadata)?;
        let private = Private {
            version: STATE_VERSION,
            metadata_hash: Sha256::digest(&public).into(),
            identity: self.secrets.clone(),
            key_revision: self.key_revision,
            next_grant_epoch: self.next_grant_epoch,
            min_grant_epoch: self.min_grant_epoch,
            sealed_seeds: self
                .keys
                .iter()
                .map(|k| k.sealed_seed_b64.clone())
                .collect(),
            settings: self.settings.clone(),
            paired,
            pending,
            used_invitations: self.used_invitations.clone(),
            known_hosts: self.known_hosts.clone(),
            activity_key,
            request_counters: self.request_counters.clone(),
            remote: self.remote.clone(),
            pending_split_installs: self.pending_split_installs.clone(),
            pending_wrapped_installs: self.pending_wrapped_installs.clone(),
        };
        frame(&seal(&pack(&private)?)?, &public)
    }

    pub(super) fn decode(raw: &[u8], unseal: StateCipher<'_>) -> Result<Self> {
        let (plaintext, public) = open(raw, unseal)?;
        let header: VersionHeader = unpack(&plaintext).context("reading mobile state version")?;
        ensure!(
            header.version == u64::from(STATE_VERSION),
            "unsupported mobile state version {} (expected {STATE_VERSION})",
            header.version
        );
        let mut private: Private = unpack(&plaintext)?;
        ensure!(
            private.key_revision >= 1
                && private.min_grant_epoch >= 1
                && private.next_grant_epoch >= private.min_grant_epoch
                && private.next_grant_epoch <= MAX_GRANT_EPOCH,
            "invalid persisted monotonic counters"
        );
        ensure!(
            private.metadata_hash == <[u8; 32]>::from(Sha256::digest(public)),
            "mobile metadata authentication failed"
        );
        let metadata: Metadata = unpack(public)?;
        ensure!(
            metadata.keys.len() == private.sealed_seeds.len()
                && metadata.desktops.len() == private.paired.len() + private.pending.len(),
            "inconsistent state records"
        );
        let activity = match (private.activity_key, metadata.encrypted_activity) {
            (Some(key), Some(history)) => history.decrypt(key)?,
            (None, None) => Vec::new(),
            _ => anyhow::bail!("inconsistent activity records"),
        };
        let mut desktops = metadata.desktops.into_iter();
        let mut restore = |bearer: Option<PhoneBearer>| -> Result<_> {
            let (desktop, credentials) = desktops.next().context("missing desktop")?;
            let route = match (credentials, bearer) {
                (Some(credentials), Some(bearer)) => Some(Routed {
                    credentials,
                    bearer,
                }),
                (None, None) => None,
                _ => anyhow::bail!("inconsistent relay credentials"),
            };
            Ok((desktop, route))
        };
        let paired_desktops = private
            .paired
            .into_iter()
            .map(|(p, last_used_at)| {
                let (agent_id_pk, wake) = restore(p.bearer)?;
                Ok(PersistedPairedDesktop {
                    pairing_id: p.id,
                    pair_transcript_hash: p.transcript,
                    hostname: p.hostname,
                    agent_id_pk,
                    wake,
                    psk: p.psk,
                    invitation_id: p.invitation_id,
                    last_used_at,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let pending_pairings = private
            .pending
            .into_iter()
            .map(|(p, expires_at)| {
                let (agent_id_pk, wake) = restore(p.bearer)?;
                Ok(PersistedPendingPairing {
                    pairing_id: p.id,
                    pair_transcript_hash: p.transcript,
                    hostname: p.hostname,
                    agent_id_pk,
                    wake,
                    psk: p.psk,
                    invitation_id: p.invitation_id,
                    expires_at,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        private.remote.revoked = metadata.revoked;
        let state = Self {
            secrets: private.identity,
            keys: metadata
                .keys
                .into_iter()
                .zip(private.sealed_seeds)
                .map(
                    |((summary, authorized_key_line), sealed_seed_b64)| StoredMobileKey {
                        summary,
                        sealed_seed_b64,
                        authorized_key_line,
                    },
                )
                .collect(),
            key_revision: private.key_revision,
            next_grant_epoch: private.next_grant_epoch,
            min_grant_epoch: private.min_grant_epoch,
            paired_desktops,
            pending_pairings,
            used_invitations: private.used_invitations,
            settings: private.settings,
            known_hosts: private.known_hosts,
            activity,
            request_counters: private.request_counters,
            remote: private.remote,
            pending_split_installs: private.pending_split_installs,
            pending_wrapped_installs: private.pending_wrapped_installs,
        };
        state.phone_identity()?;
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Inspect the exact bytes handed to the Keystore, not the total file size.
    fn passthrough(bytes: &[u8]) -> Result<Vec<u8>> {
        Ok(bytes.to_vec())
    }

    #[test]
    fn current_schema_round_trips_as_v1_and_rejects_v2() -> Result<()> {
        let raw = PersistedMobileState::generate_fresh()?.encode(&passthrough)?;
        let (sealed, public) = open(&raw, &passthrough)?;
        let mut private: Private = unpack(&sealed)?;
        assert_eq!(private.version, 1);
        PersistedMobileState::decode(&raw, &passthrough)?;

        private.version = 2;
        let v2 = frame(&pack(&private)?, public)?;
        assert!(PersistedMobileState::decode(&v2, &passthrough).is_err());
        Ok(())
    }

    #[test]
    fn rejects_mismatched_version_before_deserializing_full_private_struct() -> Result<()> {
        #[derive(Serialize)]
        struct Header {
            version: u64,
        }
        for version in [0, 2, 3, u64::MAX] {
            let raw = frame(&pack(&Header { version })?, b"")?;
            let err = PersistedMobileState::decode(&raw, &passthrough)
                .err()
                .expect("unsupported version must be rejected");
            assert_eq!(
                err.to_string(),
                format!("unsupported mobile state version {version} (expected 1)")
            );
        }
        Ok(())
    }

    #[test]
    fn channel_secrets_encode_at_constant_length_and_pack_presizes() -> Result<()> {
        let low = ChannelSecrets {
            phone_mldsa87_seed: SealedKey32([0x00; 32]),
            phone_p384_scalar: vec![0x00; 48],
        };
        let high = ChannelSecrets {
            phone_mldsa87_seed: SealedKey32([0xff; 32]),
            phone_p384_scalar: vec![0xff; 48],
        };
        let packed_low = pack(&low)?;
        let packed_high = pack(&high)?;
        assert_eq!(packed_low.len(), packed_high.len());
        assert_eq!(packed_low.len(), packed_low.capacity());

        // Large payload (> 2048 B) is allocated once at exact capacity.
        let large = vec!["x".repeat(100); 60];
        let packed_large = pack(&large)?;
        assert!(packed_large.len() > 2048);
        assert_eq!(packed_large.len(), packed_large.capacity());

        // SealedKey32 rejects integer-array encoding.
        let arr = pack(&[0x11u8; 32])?;
        assert!(unpack::<SealedKey32>(&arr).is_err());
        Ok(())
    }

    #[test]
    fn activity_authenticates_only_the_v1_domain() -> Result<()> {
        let (key, encrypted) = EncryptedActivity::encrypt(&[])?;
        let plaintext = aead::open(
            &key.0,
            &encrypted.nonce,
            encrypted.ciphertext,
            b"passhkey-mobile-activity-v1",
        )?;
        let nonce = random_bytes()?;
        let ciphertext = aead::seal(&key.0, &nonce, &plaintext, b"passhkey-mobile-activity-v2")?;
        let v2 = EncryptedActivity { nonce, ciphertext };
        assert!(v2.decrypt(key).is_err());
        Ok(())
    }

    #[test]
    fn activity_stays_out_of_the_hardware_seal() -> Result<()> {
        let mut state = PersistedMobileState::generate_fresh()?;
        let empty = state.encode(&passthrough)?;
        let (original, _) = open(&empty, &passthrough)?;
        for i in 0..MAX_ACTIVITY_ENTRIES {
            state.push_activity(ActivityEntry {
                id: i.to_string(),
                timestamp: 1_800_000_000,
                kind: ActivityKind::SignApproved,
                title: "SSH login to bench@server.example".into(),
                subtitle: "from desktop • bench".into(),
                transport: Some("bluetooth_le".into()),
                message_hash: None,
                host_verified: Some(true),
                protection_tier: Some(ProtectionTier::HardwareSigningKey),
            });
        }
        let first = state.encode(&passthrough)?;
        let (sealed, metadata) = open(&first, &passthrough)?;
        // The metadata hash's integer encoding may also vary by up to 32 bytes.
        assert!(sealed.len() <= original.len() + 80);
        let marker = state.activity[0].title.as_bytes();
        assert!(!first.windows(marker.len()).any(|bytes| bytes == marker));
        let mut restored = PersistedMobileState::decode(&first, &passthrough)?;
        assert_eq!(restored.activity, state.activity);

        // A second save must not reuse the encrypted history or accept a splice.
        let second = restored.encode(&passthrough)?;
        let (other_seal, other_metadata) = open(&second, &passthrough)?;
        assert_ne!(metadata, other_metadata);
        let spliced = frame(&other_seal, metadata)?;
        assert!(PersistedMobileState::decode(&spliced, &passthrough).is_err());
        // Even with a matching outer digest the wrong history key must fail.
        let mut wrong: Private = unpack(&other_seal)?;
        wrong.metadata_hash = Sha256::digest(metadata).into();
        let wrong_key = frame(&pack(&wrong)?, metadata)?;
        assert!(PersistedMobileState::decode(&wrong_key, &passthrough).is_err());

        restored.activity.clear();
        let cleared = restored.encode(&passthrough)?;
        assert_eq!(cleared, empty);
        Ok(())
    }
}
