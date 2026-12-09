//! Stateless pagination of a compressed key list. Each page gets a fresh authenticated
//! exchange. Never publish a partial list or splice pages from different snapshots.
use crate::types::{KeySyncPayload, PublicKeySummary};
use crate::{ProtocolError, Result};
use passhkey_crypto::keys::SshPublicKey;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

// Leave space for base64, envelope metadata and a registration token in a 12 KiB
// padded response (which fits BLE even with the minimum ATT MTU).
const PAGE_BYTES: usize = 8 * 1024;
const MAX_JSON: usize = 256 * 1024;
const MAX_COMPRESSED: usize = MAX_JSON + PAGE_BYTES;

pub const MAX_KEY_ID_BYTES: usize = 128;
pub const MAX_KEY_LABEL_CHARS: usize = 128;
pub const MAX_KEY_LABEL_BYTES: usize = 256;

fn invalid(reason: impl ToString) -> ProtocolError {
    ProtocolError::Serialization(reason.to_string())
}

/// Validate a single `PublicKeySummary`'s key blob, algorithm, fingerprint,
/// label/ID bounds, and attached certificate subjects, validity intervals, and
/// uniqueness. Wall-clock expiry remains filtered by `active_certificates(now)`
/// so one expired or not-yet-valid certificate does not block syncing other keys.
pub fn validate_key_summary(key: &PublicKeySummary) -> Result<()> {
    if key.key_id.is_empty() || key.key_id.len() > MAX_KEY_ID_BYTES {
        return Err(invalid("invalid key ID length"));
    }
    if key.label.len() > MAX_KEY_LABEL_BYTES || key.label.chars().count() > MAX_KEY_LABEL_CHARS {
        return Err(invalid("key label exceeds maximum length"));
    }
    let pk = SshPublicKey::from_ssh_blob(&key.ssh_public_key_blob).map_err(invalid)?;
    let alg = pk.signing_algorithm().map_err(invalid)?;
    if alg != key.algorithm {
        return Err(invalid("key algorithm does not match public key blob"));
    }
    if pk.fingerprint_sha256() != key.fingerprint_sha256 {
        return Err(invalid("key fingerprint does not match public key blob"));
    }
    let mut cert_fps = HashSet::with_capacity(key.certificates.len());
    let mut cert_issuers = HashSet::with_capacity(key.certificates.len());
    for cert in &key.certificates {
        if cert.subject() != key.ssh_public_key_blob.as_slice() {
            return Err(invalid("certificate subject does not match key"));
        }
        let details = cert.details();
        if details.valid_after >= details.valid_before {
            return Err(invalid("empty certificate validity interval"));
        }
        if !cert_fps.insert(details.fingerprint.as_str()) {
            return Err(invalid("duplicate certificate in key summary"));
        }
        if !cert_issuers.insert(cert.issuer()) {
            return Err(invalid("duplicate certificate issuer in key summary"));
        }
    }
    Ok(())
}

fn validate_keys(keys: &[PublicKeySummary]) -> Result<()> {
    let mut ids = HashSet::with_capacity(keys.len());
    let mut blobs = HashSet::with_capacity(keys.len());
    for key in keys {
        validate_key_summary(key)?;
        if !ids.insert(key.key_id.as_str()) {
            return Err(invalid("duplicate key ID in key list"));
        }
        if !blobs.insert(key.ssh_public_key_blob.as_slice()) {
            return Err(invalid("duplicate public key in key list"));
        }
    }
    Ok(())
}

pub fn validate_key_list(keys: &[PublicKeySummary]) -> Result<()> {
    serialize(keys).map(drop)
}

fn serialize(keys: &[PublicKeySummary]) -> Result<Vec<u8>> {
    validate_keys(keys)?;
    let bytes = serde_json::to_vec(keys).map_err(invalid)?;
    if bytes.len() > MAX_JSON {
        return Err(invalid("key list exceeds the 256 KiB sync limit"));
    }
    Ok(bytes)
}

pub(crate) fn encode(keys: &[PublicKeySummary]) -> Result<Vec<u8>> {
    zstd::bulk::compress(&serialize(keys)?, 3).map_err(invalid)
}

pub(crate) fn decode(bytes: &[u8]) -> Result<Vec<PublicKeySummary>> {
    let json = zstd::bulk::decompress(bytes, MAX_JSON).map_err(invalid)?;
    let keys: Vec<PublicKeySummary> = serde_json::from_slice(&json).map_err(invalid)?;
    validate_keys(&keys)?;
    Ok(keys)
}

impl KeySyncPayload {
    pub fn for_page(keys: &[PublicKeySummary], revision: u64, page: u32) -> Result<Self> {
        let bytes = encode(keys)?;
        let start = (page as usize)
            .checked_mul(PAGE_BYTES)
            .ok_or_else(|| invalid("invalid key sync page"))?;
        // A list shrinking between requests still returns its new digest, so the
        // desktop can report the change immediately instead of timing out.
        let data = bytes.get(start..).unwrap_or_default();
        Ok(Self {
            revision,
            page,
            snapshot: Sha256::digest(&bytes).into(),
            more: data.len() > PAGE_BYTES,
            data: data[..data.len().min(PAGE_BYTES)].to_vec(),
        })
    }
}

/// Complete, validated key-list snapshot assembled by [`KeySyncPages`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySyncSnapshot {
    pub revision: u64,
    pub keys: Vec<PublicKeySummary>,
}

#[derive(Default)]
pub struct KeySyncPages {
    snapshot: Option<(u64, [u8; 32])>,
    bytes: Vec<u8>,
}

impl KeySyncPages {
    pub fn next_page(&self) -> u32 {
        (self.bytes.len() / PAGE_BYTES) as u32
    }

    pub fn revision(&self) -> Option<u64> {
        self.snapshot.map(|(revision, _)| revision)
    }

    pub fn push(&mut self, page: KeySyncPayload) -> Result<Option<KeySyncSnapshot>> {
        let key = (page.revision, page.snapshot);
        if *self.snapshot.get_or_insert(key) != key {
            return Err(invalid("phone key list changed during sync; retry"));
        }
        if page.page != self.next_page()
            || page.data.is_empty()
            || page.data.len() > PAGE_BYTES
            || (page.more && page.data.len() != PAGE_BYTES)
            || self.bytes.len() + page.data.len() > MAX_COMPRESSED
        {
            return Err(invalid("invalid key sync page"));
        }
        self.bytes.extend_from_slice(&page.data);
        if page.more {
            return Ok(None);
        }
        if <[u8; 32]>::from(Sha256::digest(&self.bytes)) != page.snapshot {
            return Err(invalid("incomplete key sync snapshot"));
        }
        Ok(Some(KeySyncSnapshot {
            revision: page.revision,
            keys: decode(&self.bytes)?,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use passhkey_crypto::keys::{
        BiometricAuthPolicy, HardwareSecurityLevel, ProtectionTier, SoftwareKeyPair,
        SshKeyAlgorithm,
    };
    use passhkey_crypto::openssh::UserCertificate;
    use ssh_key::{Algorithm, PrivateKey, certificate::Builder, rand_core::UnwrapErr};

    fn make_key(id: &str, alg: SshKeyAlgorithm) -> PublicKeySummary {
        let pk = SoftwareKeyPair::generate(alg)
            .unwrap()
            .public_key()
            .unwrap();
        PublicKeySummary {
            key_id: id.into(),
            label: format!("label-{id}"),
            algorithm: alg,
            ssh_public_key_blob: pk.to_ssh_blob(),
            certificates: Vec::new(),
            fingerprint_sha256: pk.fingerprint_sha256(),
            protection_tier: ProtectionTier::HardwareSigningKey,
            security_level: HardwareSecurityLevel::Tee,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: true,
        }
    }

    fn raw_encode(keys: &[PublicKeySummary]) -> Vec<u8> {
        zstd::bulk::compress(&serde_json::to_vec(keys).unwrap(), 1).unwrap()
    }

    #[test]
    fn decode_validates_keys_labels_uniqueness_and_certificates() {
        let k1 = make_key("k1", SshKeyAlgorithm::Ed25519);
        let k2 = make_key("k2", SshKeyAlgorithm::Ed25519);
        assert_eq!(
            decode(&raw_encode(&[k1.clone(), k2.clone()]))
                .unwrap()
                .len(),
            2
        );

        // ssh_public_key_blob serializes as URL_SAFE_NO_PAD base64 string.
        let val = serde_json::to_value(&k1).unwrap();
        assert!(val["ssh_public_key_blob"].is_string());

        // Algorithm mismatch
        let mut bad = k1.clone();
        bad.algorithm = SshKeyAlgorithm::EcdsaP384;
        assert!(decode(&raw_encode(&[bad])).is_err());

        // Fingerprint mismatch
        let mut bad = k1.clone();
        bad.fingerprint_sha256 = k2.fingerprint_sha256.clone();
        assert!(decode(&raw_encode(&[bad])).is_err());

        // Invalid/non-signing key blob (P-256)
        let mut rng = UnwrapErr(getrandom::SysRng);
        let p256 = PrivateKey::random(
            &mut rng,
            Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP256,
            },
        )
        .unwrap();
        let mut bad = k1.clone();
        bad.ssh_public_key_blob = p256.public_key().to_bytes().unwrap();
        assert!(decode(&raw_encode(&[bad])).is_err());

        // Label length caps (chars and bytes)
        let mut ok_label = k1.clone();
        ok_label.label = "a".repeat(MAX_KEY_LABEL_CHARS);
        assert!(decode(&raw_encode(&[ok_label])).is_ok());
        let mut bad = k1.clone();
        bad.label = "a".repeat(MAX_KEY_LABEL_CHARS + 1);
        assert!(decode(&raw_encode(&[bad])).is_err());
        let mut bad = k1.clone();
        bad.label = "é".repeat(129); // > 256 bytes and > 128 chars
        assert!(decode(&raw_encode(&[bad])).is_err());
        let mut bad = k1.clone();
        bad.label = "中".repeat(90); // 90 chars <= 128, 270 bytes > 256
        assert!(decode(&raw_encode(&[bad])).is_err());

        // Duplicate key_id and duplicate public key blob
        let mut dup_id = k2.clone();
        dup_id.key_id = k1.key_id.clone();
        assert!(decode(&raw_encode(&[k1.clone(), dup_id])).is_err());
        let mut dup_blob = k1.clone();
        dup_blob.key_id = "other".into();
        assert!(decode(&raw_encode(&[k1.clone(), dup_blob])).is_err());

        // Certificates: wrong subject, duplicate cert, duplicate issuer
        let ca = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let issue = |blob: &[u8], serial: u64| {
            let pk = ssh_key::PublicKey::from_bytes(blob).unwrap();
            let mut b = Builder::new(vec![1; 32], pk.key_data().clone(), 10, 20).unwrap();
            b.valid_principal("alice").unwrap();
            b.serial(serial).unwrap();
            UserCertificate::parse(&b.sign(&ca).unwrap().to_openssh().unwrap()).unwrap()
        };
        let c1 = issue(&k1.ssh_public_key_blob, 1);
        let c1_other_serial = issue(&k1.ssh_public_key_blob, 2);
        let c2 = issue(&k2.ssh_public_key_blob, 3);

        let mut ok_cert = k1.clone();
        ok_cert.certificates = vec![c1.clone()];
        assert!(decode(&raw_encode(&[ok_cert])).is_ok());

        let mut wrong_subj = k1.clone();
        wrong_subj.certificates = vec![c2];
        assert!(decode(&raw_encode(&[wrong_subj])).is_err());

        let mut dup_cert = k1.clone();
        dup_cert.certificates = vec![c1.clone(), c1.clone()];
        assert!(decode(&raw_encode(&[dup_cert])).is_err());

        let mut dup_issuer = k1.clone();
        dup_issuer.certificates = vec![c1, c1_other_serial];
        assert!(decode(&raw_encode(&[dup_issuer])).is_err());
    }

    #[test]
    fn pages_preserve_revision_and_reject_revision_splice() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("k{i}"), SshKeyAlgorithm::MlDsa87P384))
            .collect();
        let p0 = KeySyncPayload::for_page(&keys, 7, 0).unwrap();
        assert!(p0.more);
        let p1_wrong_rev = KeySyncPayload::for_page(&keys, 8, 1).unwrap();
        let mut pages = KeySyncPages::default();
        assert!(pages.push(p0.clone()).unwrap().is_none());
        assert_eq!(pages.revision(), Some(7));
        assert!(pages.push(p1_wrong_rev).is_err());

        let mut pages = KeySyncPages::default();
        let mut idx = 0;
        loop {
            let page = KeySyncPayload::for_page(&keys, 7, idx).unwrap();
            if let Some(snap) = pages.push(page).unwrap() {
                assert_eq!(snap.revision, 7);
                assert_eq!(snap.keys, keys);
                break;
            }
            idx += 1;
        }
    }
}
