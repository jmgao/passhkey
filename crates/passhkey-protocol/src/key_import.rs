//! Key installation policy, import attestation binding, and canonical Android
//! KeyMint `SecureKeyWrapper` `keyDescription` DER construction/validation.
use crate::der::{encode_tlv, encode_u64, expect_tlv, push_context_explicit};
use anyhow::{Result, bail, ensure};
use passhkey_crypto::identity::{DeviceIdentityKeyPair, DeviceIdentityPublicKey};
use passhkey_crypto::keys::{BiometricAuthPolicy, ProtectionTier, SshKeyAlgorithm, SshPublicKey};
use sha2::{Digest, Sha256, Sha512};

/// Secure import wire policy; only the companion AES key uses an auth window.
pub const SPLIT_SEED_AUTH_WINDOW_SECS: u32 = 5;
/// Upper bound on an outer `SecureKeyWrapper` DER blob (fits `MAX_PRIVATE_BYTES` plus RSA-8192 OAEP framing).
pub const MAX_SECURE_KEY_WRAPPER_BYTES: usize = 32 * 1024;

const IMPORT_CHALLENGE_DOMAIN: &[u8] = b"passhkey/1/import-attestation-challenge\0";
const HARDWARE_APPROVED_DOMAIN: &[u8] = b"passhkey/1/import-hardware-approved\0";

pub fn expected_import_protection(split: bool) -> (ProtectionTier, BiometricAuthPolicy) {
    if split {
        (
            ProtectionTier::HybridHardwarePlusSealedPqc,
            BiometricAuthPolicy::AuthWindow {
                seconds: SPLIT_SEED_AUTH_WINDOW_SECS,
            },
        )
    } else {
        (
            ProtectionTier::HardwareSigningKey,
            BiometricAuthPolicy::PerOperationCryptoObject,
        )
    }
}

fn update_framed<D: Digest>(h: &mut D, bytes: &[u8]) {
    h.update((bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}

/// Derive the Android Keystore attestation challenge for `PrepareImport`,
/// binding the desktop nonce to the phone identity, pairing, key and enrollment policy.
pub fn import_attestation_challenge(
    phone_id_pk: &DeviceIdentityPublicKey,
    pairing_id: &[u8; 16],
    public_blob: &[u8],
    desktop_nonce: &[u8; 32],
    invalidate_on_biometric_enrollment: bool,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(IMPORT_CHALLENGE_DOMAIN);
    update_framed(&mut h, &phone_id_pk.bytes);
    update_framed(&mut h, pairing_id);
    update_framed(&mut h, public_blob);
    update_framed(&mut h, desktop_nonce);
    update_framed(&mut h, &[u8::from(invalidate_on_biometric_enrollment)]);
    h.finalize().into()
}

/// Length-prefixed SHA-512 digest signed by `phone_id_pk` for `KeyImportReply::HardwareApproved`.
pub fn hardware_approved_digest(
    pairing_id: &[u8; 16],
    grant: &[u8; 16],
    desktop_nonce: &[u8; 32],
    attestation_challenge: &[u8; 32],
    public_blob: &[u8],
    chain: &[String],
) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(HARDWARE_APPROVED_DOMAIN);
    update_framed(&mut h, pairing_id);
    update_framed(&mut h, grant);
    update_framed(&mut h, desktop_nonce);
    update_framed(&mut h, attestation_challenge);
    update_framed(&mut h, public_blob);
    h.update((chain.len() as u64).to_le_bytes());
    for cert in chain {
        update_framed(&mut h, cert.as_bytes());
    }
    h.finalize().into()
}

/// Fields bound by the phone's `KeyImportReply::HardwareApproved` signature.
pub struct HardwareApproval<'a> {
    pub pairing_id: &'a [u8; 16],
    pub grant: &'a [u8; 16],
    pub desktop_nonce: &'a [u8; 32],
    pub public_blob: &'a [u8],
    pub chain: &'a [String],
    pub invalidate_on_biometric_enrollment: bool,
}

/// Sign a `KeyImportReply::HardwareApproved` response with the phone's long-term identity key.
pub fn sign_hardware_approved(
    phone_id: &DeviceIdentityKeyPair,
    approval: &HardwareApproval<'_>,
) -> Result<Vec<u8>> {
    let phone_pk = phone_id.public_key()?;
    let challenge = import_attestation_challenge(
        &phone_pk,
        approval.pairing_id,
        approval.public_blob,
        approval.desktop_nonce,
        approval.invalidate_on_biometric_enrollment,
    );
    let digest = hardware_approved_digest(
        approval.pairing_id,
        approval.grant,
        approval.desktop_nonce,
        &challenge,
        approval.public_blob,
        approval.chain,
    );
    Ok(phone_id.sign(&digest)?)
}

/// Verify a `KeyImportReply::HardwareApproved` signature and return the expected
/// derived Keystore attestation challenge.
pub fn verify_hardware_approved(
    phone_id_pk: &DeviceIdentityPublicKey,
    approval: &HardwareApproval<'_>,
    signature: &[u8],
) -> Result<[u8; 32]> {
    let identity = DeviceIdentityPublicKey::from_bytes(phone_id_pk.bytes.clone())?;
    let challenge = import_attestation_challenge(
        &identity,
        approval.pairing_id,
        approval.public_blob,
        approval.desktop_nonce,
        approval.invalidate_on_biometric_enrollment,
    );
    let digest = hardware_approved_digest(
        approval.pairing_id,
        approval.grant,
        approval.desktop_nonce,
        &challenge,
        approval.public_blob,
        approval.chain,
    );
    identity.verify(&digest, signature)?;
    Ok(challenge)
}

fn push_tagged_int(out: &mut Vec<u8>, tag: u64, value: u64) {
    push_context_explicit(out, tag, &encode_u64(value));
}

fn push_tagged_int_set(out: &mut Vec<u8>, tag: u64, values: &[u64]) {
    // DER SET OF sorts elements lexicographically by full encoded TLV.
    let mut items: Vec<Vec<u8>> = values.iter().map(|&v| encode_u64(v)).collect();
    items.sort();
    let body: Vec<u8> = items.into_iter().flatten().collect();
    push_context_explicit(out, tag, &encode_tlv(0x31, &body));
}

fn encode_key_description(key_format: u64, params: &[u8]) -> Vec<u8> {
    let mut body = encode_u64(key_format);
    body.extend_from_slice(&encode_tlv(0x30, params));
    encode_tlv(0x30, &body)
}

fn push_biometric_auth(params: &mut Vec<u8>, invalidate: bool) {
    // USER_SECURE_ID selects the biometric SID (2) or GateKeeper root SID (1).
    let sid = if invalidate { 2 } else { 1 };
    push_tagged_int(params, 502, sid);
    push_tagged_int(params, 504, 2); // USER_AUTH_TYPE: strong biometric only
}

/// Canonical DER `KeyDescription` for a classical hardware signing key
/// (`Ed25519`, `EcdsaP384`, `Rsa3072`, or `Rsa4096`). For composite keys, pass
/// `pk.hybrid_classical()`.
pub fn signing_key_description_der(
    pk: &SshPublicKey,
    invalidate_on_biometric_enrollment: bool,
) -> Result<Vec<u8>> {
    let (_, der) = signing_key_description(pk, invalidate_on_biometric_enrollment)?;
    Ok(der)
}

fn signing_key_description(
    pk: &SshPublicKey,
    invalidate_on_biometric_enrollment: bool,
) -> Result<(SshKeyAlgorithm, Vec<u8>)> {
    use SshKeyAlgorithm::*;
    let alg = pk.signing_algorithm()?;
    let mut params = Vec::new();
    push_tagged_int_set(&mut params, 1, &[2]); // SIGN only
    match alg {
        Ed25519 => {
            push_tagged_int(&mut params, 2, 3); // EC
            push_tagged_int(&mut params, 3, 256);
            push_tagged_int_set(&mut params, 5, &[0]); // NONE
            push_tagged_int(&mut params, 10, 4); // Curve25519
        }
        EcdsaP384 => {
            push_tagged_int(&mut params, 2, 3); // EC
            push_tagged_int(&mut params, 3, 384);
            push_tagged_int_set(&mut params, 5, &[5]); // SHA-384
            push_tagged_int(&mut params, 10, 2); // P-384
        }
        Rsa3072 | Rsa4096 => {
            let SshPublicKey::Rsa { e, .. } = pk else {
                unreachable!();
            };
            let rsa_exp = e
                .iter()
                .try_fold(0u64, |v, b| v.checked_mul(256).map(|n| n + u64::from(*b)))
                .ok_or_else(|| anyhow::anyhow!("RSA exponent too large for Android"))?;
            push_tagged_int(&mut params, 2, 1); // RSA
            push_tagged_int(&mut params, 3, if alg == Rsa3072 { 3072 } else { 4096 });
            push_tagged_int_set(&mut params, 5, &[4, 6]); // SHA-256, SHA-512
            push_tagged_int_set(&mut params, 6, &[5]); // PKCS1_SIGN
            push_tagged_int(&mut params, 200, rsa_exp);
        }
        MlDsa44Ed25519 | MlDsa87P384 => {
            bail!("expected classical signing key; pass hybrid_classical() for composite keys");
        }
    }
    // Omit AUTH_TIMEOUT: signing always requires per-operation authentication.
    push_biometric_auth(&mut params, invalidate_on_biometric_enrollment);
    Ok((alg, encode_key_description(1, &params))) // PKCS8
}

/// Canonical DER `KeyDescription` for the split-hybrid companion AES-256-GCM key.
pub fn hybrid_aes_key_description_der(invalidate_on_biometric_enrollment: bool) -> Vec<u8> {
    let mut params = Vec::new();
    push_tagged_int_set(&mut params, 1, &[1]); // DECRYPT only
    push_tagged_int(&mut params, 2, 32); // AES
    push_tagged_int(&mut params, 3, 256);
    push_tagged_int_set(&mut params, 4, &[32]); // GCM
    push_tagged_int_set(&mut params, 6, &[1]); // NONE padding
    push_tagged_int(&mut params, 8, 128); // MIN_MAC_LENGTH = 128 bits
    push_biometric_auth(&mut params, invalidate_on_biometric_enrollment);
    push_tagged_int(&mut params, 505, u64::from(SPLIT_SEED_AUTH_WINDOW_SECS));
    encode_key_description(3, &params) // RAW
}

/// Strictly parse an outer KeyMint `SecureKeyWrapper` DER `SEQUENCE` and require
/// its `keyDescription` TLV to match `expected_key_description` byte-for-byte.
pub fn validate_secure_key_wrapper(
    wrapper_der: &[u8],
    expected_key_description: &[u8],
) -> Result<()> {
    validate_wrapper(wrapper_der, expected_key_description, None)
}

fn validate_wrapper(
    wrapper_der: &[u8],
    expected_key_description: &[u8],
    signing_target: Option<SshKeyAlgorithm>,
) -> Result<()> {
    ensure!(
        wrapper_der.len() <= MAX_SECURE_KEY_WRAPPER_BYTES,
        "SecureKeyWrapper exceeds maximum size"
    );
    let mut outer = wrapper_der;
    let seq = expect_tlv(&mut outer, 0x30)?;
    ensure!(outer.is_empty(), "trailing bytes after SecureKeyWrapper");

    let mut body = seq.value;
    let version = expect_tlv(&mut body, 0x02)?;
    ensure!(
        version.value == [0x00],
        "unsupported SecureKeyWrapper version"
    );
    let transport_len = expect_tlv(&mut body, 0x04)?.value.len();
    // Android decides whether the RSA-4096 import exceeds the TEE's size limit.
    ensure!(
        (256..=1024).contains(&transport_len)
            || (transport_len == 128 && signing_target == Some(SshKeyAlgorithm::Rsa4096)),
        "invalid SecureKeyWrapper transport key length"
    );
    let iv = expect_tlv(&mut body, 0x04)?;
    ensure!(iv.value.len() == 12, "invalid SecureKeyWrapper IV length");
    let key_description = expect_tlv(&mut body, 0x30)?;
    let encrypted_key = expect_tlv(&mut body, 0x04)?;
    ensure!(
        (1..=passhkey_crypto::openssh::MAX_PRIVATE_BYTES).contains(&encrypted_key.value.len()),
        "invalid SecureKeyWrapper encrypted key length"
    );
    let tag = expect_tlv(&mut body, 0x04)?;
    ensure!(
        tag.value.len() == 16,
        "invalid SecureKeyWrapper GCM tag length"
    );
    ensure!(body.is_empty(), "trailing fields inside SecureKeyWrapper");
    ensure!(
        key_description.raw == expected_key_description,
        "SecureKeyWrapper keyDescription does not match canonical policy"
    );
    Ok(())
}

/// Validate a `SecureKeyWrapper` carrying a classical signing key.
pub fn validate_signing_wrapper(
    wrapper_der: &[u8],
    signing_pk: &SshPublicKey,
    invalidate_on_biometric_enrollment: bool,
) -> Result<()> {
    let (alg, expected) = signing_key_description(signing_pk, invalidate_on_biometric_enrollment)?;
    validate_wrapper(wrapper_der, &expected, Some(alg))
}

/// Validate a `SecureKeyWrapper` carrying the split-hybrid companion AES-256-GCM key.
pub fn validate_hybrid_aes_wrapper(
    wrapper_der: &[u8],
    invalidate_on_biometric_enrollment: bool,
) -> Result<()> {
    validate_secure_key_wrapper(
        wrapper_der,
        &hybrid_aes_key_description_der(invalidate_on_biometric_enrollment),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{KeyImportReply, KeyImportRequest};
    use passhkey_crypto::keys::SoftwareKeyPair;

    fn build_wrapper(desc: &[u8]) -> Vec<u8> {
        wrapper_with_transport_len(desc, 256)
    }

    fn wrapper_with_transport_len(desc: &[u8], len: usize) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&encode_u64(0));
        body.extend_from_slice(&encode_tlv(0x04, &vec![0xaa; len]));
        body.extend_from_slice(&encode_tlv(0x04, &[0xbb; 12]));
        body.extend_from_slice(desc);
        body.extend_from_slice(&encode_tlv(0x04, &[0xcc; 48]));
        body.extend_from_slice(&encode_tlv(0x04, &[0xdd; 16]));
        encode_tlv(0x30, &body)
    }

    fn ed25519_desc_custom(
        user_secure_id: u64,
        user_auth_type: u64,
        extra: &[(u64, u64)],
    ) -> Vec<u8> {
        let mut params = Vec::new();
        push_tagged_int_set(&mut params, 1, &[2]);
        push_tagged_int(&mut params, 2, 3);
        push_tagged_int(&mut params, 3, 256);
        push_tagged_int_set(&mut params, 5, &[0]);
        push_tagged_int(&mut params, 10, 4);
        for &(t, v) in extra.iter().filter(|&&(t, _)| t < 502) {
            push_tagged_int(&mut params, t, v);
        }
        push_tagged_int(&mut params, 502, user_secure_id);
        push_tagged_int(&mut params, 504, user_auth_type);
        for &(t, v) in extra.iter().filter(|&&(t, _)| t > 504) {
            push_tagged_int(&mut params, t, v);
        }
        encode_key_description(1, &params)
    }

    fn aes_desc_custom(
        min_mac_len: u64,
        user_secure_id: u64,
        auth_timeout: Option<u64>,
    ) -> Vec<u8> {
        let mut params = Vec::new();
        push_tagged_int_set(&mut params, 1, &[1]);
        push_tagged_int(&mut params, 2, 32);
        push_tagged_int(&mut params, 3, 256);
        push_tagged_int_set(&mut params, 4, &[32]);
        push_tagged_int_set(&mut params, 6, &[1]);
        push_tagged_int(&mut params, 8, min_mac_len);
        push_tagged_int(&mut params, 502, user_secure_id);
        push_tagged_int(&mut params, 504, 2);
        if let Some(t) = auth_timeout {
            push_tagged_int(&mut params, 505, t);
        }
        encode_key_description(3, &params)
    }

    #[test]
    fn single_wrapper_install_rejects_additional_key_material() {
        let request = KeyImportRequest::InstallWrapped {
            grant: [1; 16],
            wrapper: vec![2; 16],
        };
        let mut wire = serde_json::to_value(&request).unwrap();
        assert_eq!(
            serde_json::from_value::<KeyImportRequest>(wire.clone()).unwrap(),
            request
        );
        wire["InstallWrapped"]["sealed_hybrid"] = serde_json::json!("AQ");
        assert!(serde_json::from_value::<KeyImportRequest>(wire).is_err());
    }

    fn rsa_public_key(modulus_bytes: usize) -> SshPublicKey {
        SshPublicKey::Rsa {
            e: vec![0x01, 0x00, 0x01],
            n: vec![0x81; modulus_bytes],
        }
    }

    #[test]
    fn short_transport_requires_rsa4096_signing_target() {
        let rsa4096 = rsa_public_key(512);
        let desc = signing_key_description_der(&rsa4096, false).unwrap();
        let short = wrapper_with_transport_len(&desc, 128);
        validate_signing_wrapper(&short, &rsa4096, false).unwrap();
        assert!(validate_secure_key_wrapper(&short, &desc).is_err());
        let undersized = SshPublicKey::Rsa {
            e: vec![1, 0, 1],
            n: vec![0x7f; 512],
        };
        assert!(validate_signing_wrapper(&short, &undersized, false).is_err());

        for pk in [
            rsa_public_key(384),
            SshPublicKey::Ed25519([1; 32]),
            SshPublicKey::EcdsaP384(vec![4; 97]),
        ] {
            let other_desc = signing_key_description_der(&pk, false).unwrap();
            let other = wrapper_with_transport_len(&other_desc, 128);
            assert!(validate_signing_wrapper(&other, &pk, false).is_err());
            assert!(validate_signing_wrapper(&other, &rsa4096, false).is_err());
        }
        let aes = hybrid_aes_key_description_der(false);
        assert!(
            validate_hybrid_aes_wrapper(&wrapper_with_transport_len(&aes, 128), false).is_err()
        );

        for len in [127, 129, 255, 256, 257, 1024, 1025] {
            let allowed = (256..=1024).contains(&len);
            let signing = wrapper_with_transport_len(&desc, len);
            let hybrid = wrapper_with_transport_len(&aes, len);
            assert_eq!(
                validate_signing_wrapper(&signing, &rsa4096, false).is_ok(),
                allowed
            );
            assert_eq!(validate_hybrid_aes_wrapper(&hybrid, false).is_ok(), allowed);
        }
    }

    #[test]
    fn enrollment_policy_selects_only_the_sid_for_both_wrappers() {
        let ed = SshPublicKey::Ed25519([1; 32]);
        for (invalidate, sid) in [(false, 1), (true, 2)] {
            let signing = signing_key_description_der(&ed, invalidate).unwrap();
            let aes = hybrid_aes_key_description_der(invalidate);
            assert_eq!(signing, ed25519_desc_custom(sid, 2, &[]));
            assert_eq!(aes, aes_desc_custom(128, sid, Some(5)));

            let signing = build_wrapper(&signing);
            let aes = build_wrapper(&aes);
            validate_signing_wrapper(&signing, &ed, invalidate).unwrap();
            validate_hybrid_aes_wrapper(&aes, invalidate).unwrap();
            assert!(validate_signing_wrapper(&signing, &ed, !invalidate).is_err());
            assert!(validate_hybrid_aes_wrapper(&aes, !invalidate).is_err());
        }
    }

    #[test]
    fn canonical_key_descriptions_match_exact_der_and_reject_tampering() {
        let ed = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519)
            .unwrap()
            .public_key()
            .unwrap();
        let p384 = SoftwareKeyPair::generate(SshKeyAlgorithm::EcdsaP384)
            .unwrap()
            .public_key()
            .unwrap();
        let hybrid = SoftwareKeyPair::generate(SshKeyAlgorithm::MlDsa44Ed25519)
            .unwrap()
            .public_key()
            .unwrap();
        let rsa3072 = rsa_public_key(384);
        let rsa4096 = rsa_public_key(512);

        assert!(signing_key_description_der(&hybrid, true).is_err());
        let ed_desc = signing_key_description_der(&ed, true).unwrap();
        assert_eq!(
            hex::encode(&ed_desc),
            "3031020101302ca1053103020102a203020103a30402020100a5053103020100aa03020104bf837603020102bf837803020102"
        );
        let p384_desc = signing_key_description_der(&p384, true).unwrap();
        assert_eq!(
            hex::encode(&p384_desc),
            "3031020101302ca1053103020102a203020103a30402020180a5053103020105aa03020102bf837603020102bf837803020102"
        );
        let rsa3072_desc = signing_key_description_der(&rsa3072, true).unwrap();
        assert_eq!(
            hex::encode(&rsa3072_desc),
            "303f020101303aa1053103020102a203020101a30402020c00a5083106020104020106a6053103020105bf8148050203010001bf837603020102bf837803020102"
        );
        let rsa4096_desc = signing_key_description_der(&rsa4096, true).unwrap();
        assert_eq!(
            hex::encode(&rsa4096_desc),
            "303f020101303aa1053103020102a203020101a30402021000a5083106020104020106a6053103020105bf8148050203010001bf837603020102bf837803020102"
        );
        let aes_desc = hybrid_aes_key_description_der(true);
        assert_eq!(
            hex::encode(&aes_desc),
            "3040020103303ba1053103020101a203020120a30402020100a4053103020120a6053103020101a80402020080bf837603020102bf837803020102bf837903020105"
        );

        for (pk, desc) in [
            (&ed, &ed_desc),
            (&p384, &p384_desc),
            (&rsa3072, &rsa3072_desc),
            (&rsa4096, &rsa4096_desc),
        ] {
            validate_signing_wrapper(&build_wrapper(desc), pk, true).unwrap();
        }
        validate_hybrid_aes_wrapper(&build_wrapper(&aes_desc), true).unwrap();

        // Cross-algorithm mismatch
        assert!(validate_signing_wrapper(&build_wrapper(&p384_desc), &ed, true).is_err());
        assert!(validate_signing_wrapper(&build_wrapper(&aes_desc), &ed, true).is_err());
        assert!(validate_hybrid_aes_wrapper(&build_wrapper(&ed_desc), true).is_err());

        // userSecureId = 0, 1, 3, 4 and wrong userAuthType
        for sid in [0, 1, 3, 4] {
            assert!(
                validate_signing_wrapper(
                    &build_wrapper(&ed25519_desc_custom(sid, 2, &[])),
                    &ed,
                    true
                )
                .is_err()
            );
            assert!(
                validate_hybrid_aes_wrapper(
                    &build_wrapper(&aes_desc_custom(128, sid, Some(5))),
                    true
                )
                .is_err()
            );
        }
        assert!(
            validate_signing_wrapper(&build_wrapper(&ed25519_desc_custom(2, 1, &[])), &ed, true)
                .is_err()
        );

        // Only the companion AES key may carry an authTimeout.
        for timeout in [0, 2, 5] {
            assert!(
                validate_signing_wrapper(
                    &build_wrapper(&ed25519_desc_custom(2, 2, &[(505, timeout)])),
                    &ed,
                    true
                )
                .is_err()
            );
        }
        for timeout in [None, Some(0), Some(2), Some(6)] {
            assert!(
                validate_hybrid_aes_wrapper(
                    &build_wrapper(&aes_desc_custom(128, 2, timeout)),
                    true
                )
                .is_err()
            );
        }

        // Extra tags: 405 (USAGE_COUNT_LIMIT), 506 (ALLOW_WHILE_ON_BODY), 507, 508, 7 (CALLER_NONCE).
        for tag in [7, 405, 506, 507, 508] {
            assert!(
                validate_signing_wrapper(
                    &build_wrapper(&ed25519_desc_custom(2, 2, &[(tag, 1)])),
                    &ed,
                    true
                )
                .is_err()
            );
        }
        // Also tag 506 encoded as ASN.1 NULL (KeyMint BOOL tag).
        let mut with_null_506 = Vec::new();
        let mut inner = &ed_desc[..];
        let kd = expect_tlv(&mut inner, 0x30).unwrap();
        let mut kd_body = kd.value;
        let _fmt = expect_tlv(&mut kd_body, 0x02).unwrap();
        let params = expect_tlv(&mut kd_body, 0x30).unwrap();
        with_null_506.extend_from_slice(params.value);
        push_context_explicit(&mut with_null_506, 506, &[0x05, 0x00]);
        assert!(
            validate_signing_wrapper(
                &build_wrapper(&encode_key_description(1, &with_null_506)),
                &ed,
                true
            )
            .is_err()
        );

        // minMacLength = 96 on AES key
        assert!(
            validate_hybrid_aes_wrapper(&build_wrapper(&aes_desc_custom(96, 2, Some(5))), true)
                .is_err()
        );

        // Trailing bytes and non-canonical DER lengths on outer SecureKeyWrapper.
        let valid = build_wrapper(&ed_desc);
        let mut trailing = valid.clone();
        trailing.push(0x00);
        assert!(validate_signing_wrapper(&trailing, &ed, true).is_err());

        // Non-canonical long-form length with leading zero on outer SEQUENCE.
        let mut outer = valid.as_slice();
        let seq = expect_tlv(&mut outer, 0x30).unwrap();
        let len = seq.value.len();
        let mut non_canon_outer = vec![0x30, 0x83, 0x00, (len >> 8) as u8, len as u8];
        non_canon_outer.extend_from_slice(seq.value);
        assert!(validate_signing_wrapper(&non_canon_outer, &ed, true).is_err());

        // Non-canonical short length encoded in long form (version `02 81 01 00`).
        let mut bad_ver = vec![0x02, 0x81, 0x01, 0x00];
        bad_ver.extend_from_slice(&seq.value[3..]);
        assert!(validate_signing_wrapper(&encode_tlv(0x30, &bad_ver), &ed, true).is_err());

        // Indefinite length on outer SEQUENCE.
        let mut indef = vec![0x30, 0x80];
        indef.extend_from_slice(seq.value);
        indef.extend_from_slice(&[0x00, 0x00]);
        assert!(validate_signing_wrapper(&indef, &ed, true).is_err());

        // Trailing field inside outer SEQUENCE.
        let mut extra_field = seq.value.to_vec();
        extra_field.extend_from_slice(&[0x05, 0x00]);
        assert!(validate_signing_wrapper(&encode_tlv(0x30, &extra_field), &ed, true).is_err());
    }

    #[test]
    fn hardware_approved_signature_binds_all_fields_and_uses_base64url() {
        let phone = DeviceIdentityKeyPair::generate().unwrap();
        let other = DeviceIdentityKeyPair::generate().unwrap();
        let phone_pk = phone.public_key().unwrap();
        let pairing = [1; 16];
        let grant = [2; 16];
        let nonce = [3; 32];
        let blob = b"ssh-ed25519-blob";
        let chain = vec!["AAAA".to_string(), "BBBB".to_string()];

        let make_approval =
            |pairing_id, grant, desktop_nonce, public_blob, chain, invalidate| HardwareApproval {
                pairing_id,
                grant,
                desktop_nonce,
                public_blob,
                chain,
                invalidate_on_biometric_enrollment: invalidate,
            };
        let sig = sign_hardware_approved(
            &phone,
            &make_approval(&pairing, &grant, &nonce, blob, &chain, true),
        )
        .unwrap();
        let verify = |pk, pairing, grant, nonce, blob, chain| {
            verify_hardware_approved(
                pk,
                &make_approval(pairing, grant, nonce, blob, chain, true),
                &sig,
            )
        };
        let other_pk = other.public_key().unwrap();
        assert_ne!(
            import_attestation_challenge(&phone_pk, &pairing, blob, &nonce, true),
            import_attestation_challenge(&other_pk, &pairing, blob, &nonce, true)
        );
        assert!(verify(&other_pk, &pairing, &grant, &nonce, blob, &chain).is_err());
        assert!(verify(&phone_pk, &[9; 16], &grant, &nonce, blob, &chain).is_err());
        assert!(verify(&phone_pk, &pairing, &[9; 16], &nonce, blob, &chain).is_err());
        assert!(verify(&phone_pk, &pairing, &grant, &[9; 32], blob, &chain).is_err());
        assert!(verify(&phone_pk, &pairing, &grant, &nonce, b"other", &chain).is_err());
        // Boundary shift across chain entries must fail (length-prefixed).
        let shifted = vec!["AA".to_string(), "AABBBB".to_string()];
        assert!(verify(&phone_pk, &pairing, &grant, &nonce, blob, &shifted).is_err());

        let disabled = sign_hardware_approved(
            &phone,
            &make_approval(&pairing, &grant, &nonce, blob, &chain, false),
        )
        .unwrap();
        for (invalidate, signature) in [(true, sig), (false, disabled)] {
            let expected =
                import_attestation_challenge(&phone_pk, &pairing, blob, &nonce, invalidate);
            let verify = |policy| {
                verify_hardware_approved(
                    &phone_pk,
                    &make_approval(&pairing, &grant, &nonce, blob, &chain, policy),
                    &signature,
                )
            };
            assert_eq!(verify(invalidate).unwrap(), expected);
            assert!(verify(!invalidate).is_err());

            let reply = KeyImportReply::HardwareApproved {
                grant,
                chain: chain.clone(),
                invalidate_on_biometric_enrollment: invalidate,
                signature,
            };
            let mut val = serde_json::to_value(&reply).unwrap();
            assert!(val["HardwareApproved"]["signature"].is_string());
            assert_eq!(
                serde_json::from_value::<KeyImportReply>(val.clone()).unwrap(),
                reply
            );
            val["HardwareApproved"]
                .as_object_mut()
                .unwrap()
                .remove("invalidate_on_biometric_enrollment");
            assert!(serde_json::from_value::<KeyImportReply>(val).is_err());
        }
    }
}
