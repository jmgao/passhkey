use passhkey_crypto::{keys::*, openssh::UserCertificate};
use passhkey_protocol::types::PublicKeySummary;
use ssh_key::{Algorithm, PrivateKey, certificate::Builder, rand_core::UnwrapErr};

#[test]
fn only_attached_current_certificates_for_this_leaf_can_be_used() {
    let mut rng = UnwrapErr(getrandom::SysRng);
    let leaf = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let other = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let issue = |subject: &PrivateKey, ca: &PrivateKey| {
        let mut b =
            Builder::new(vec![1; 32], subject.public_key().key_data().clone(), 10, 20).unwrap();
        b.valid_principal("alice").unwrap();
        UserCertificate::parse(&b.sign(ca).unwrap().to_openssh().unwrap()).unwrap()
    };
    let a = issue(&leaf, &leaf);
    let b = issue(&leaf, &other);
    let wrong = issue(&other, &leaf);
    let raw = leaf.public_key().to_bytes().unwrap();
    let mut key = PublicKeySummary {
        key_id: "local".into(),
        label: "test".into(),
        algorithm: SshKeyAlgorithm::Ed25519,
        ssh_public_key_blob: raw.clone(),
        fingerprint_sha256: SshPublicKey::from_ssh_blob(&raw)
            .unwrap()
            .fingerprint_sha256(),
        protection_tier: ProtectionTier::HardwareSigningKey,
        security_level: HardwareSecurityLevel::Tee,
        auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
        invalidate_on_biometric_enrollment: false,
        certificates: vec![a.clone(), wrong.clone()],
    };
    assert!(!key.matches_userauth(&raw, b.blob(), b.algorithm(), 10)); // same leaf, unattached cert
    key.certificates.push(b.clone());
    let persisted = serde_json::to_vec(&key).unwrap();
    let key: PublicKeySummary = serde_json::from_slice(&persisted).unwrap();
    for cert in [&a, &b] {
        assert!(key.matches_userauth(&raw, cert.blob(), cert.algorithm(), 10));
        assert!(key.matches_userauth(cert.blob(), cert.blob(), cert.algorithm(), 10));
        assert!(!key.matches_userauth(&raw, cert.blob(), cert.algorithm(), 20));
        assert!(!key.matches_identity(cert.blob(), 9));
    }
    assert!(!key.matches_userauth(a.blob(), b.blob(), b.algorithm(), 10));
    assert!(!key.matches_userauth(&raw, wrong.blob(), wrong.algorithm(), 10));
    assert!(!key.matches_userauth(&raw, a.blob(), "ssh-ed25519", 10));
    assert!(key.matches_identity(&raw, 21));

    // Raw key userauth algorithm enforcement
    assert!(key.matches_userauth(&raw, &raw, "ssh-ed25519", 10));
    assert!(!key.matches_userauth(&raw, &raw, "rsa-sha2-512", 10));
    assert!(!key.matches_userauth(&raw, &raw, "ecdsa-sha2-nistp384", 10));

    let rsa = PrivateKey::random(&mut rng, Algorithm::Rsa { hash: None }).unwrap();
    let rsa_raw = rsa.public_key().to_bytes().unwrap();
    let rsa_key = PublicKeySummary {
        key_id: "rsa".into(),
        label: "rsa".into(),
        algorithm: SshKeyAlgorithm::Rsa3072,
        ssh_public_key_blob: rsa_raw.clone(),
        fingerprint_sha256: SshPublicKey::from_ssh_blob(&rsa_raw)
            .unwrap()
            .fingerprint_sha256(),
        protection_tier: ProtectionTier::HardwareSigningKey,
        security_level: HardwareSecurityLevel::Tee,
        auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
        invalidate_on_biometric_enrollment: false,
        certificates: vec![],
    };
    assert!(rsa_key.matches_userauth(&rsa_raw, &rsa_raw, "rsa-sha2-256", 10));
    assert!(rsa_key.matches_userauth(&rsa_raw, &rsa_raw, "rsa-sha2-512", 10));
    assert!(!rsa_key.matches_userauth(&rsa_raw, &rsa_raw, "ssh-rsa", 10));
    assert!(!rsa_key.matches_userauth(&rsa_raw, &rsa_raw, "ssh-ed25519", 10));
}

#[test]
fn device_identity_public_key_deserialize_validates_type_and_fields() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use passhkey_crypto::identity::{DeviceIdentityKeyPair, DeviceIdentityPublicKey};
    use passhkey_crypto::ssh_request::SessionBindProof;

    let valid = DeviceIdentityKeyPair::generate()
        .unwrap()
        .public_key()
        .unwrap();
    let json = serde_json::to_string(&valid).unwrap();
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    let encoded = URL_SAFE_NO_PAD.encode(&valid.bytes);
    assert_eq!(value, serde_json::json!({ "bytes": encoded }));
    let roundtrip: DeviceIdentityPublicKey = serde_json::from_str(&json).unwrap();
    assert_eq!(roundtrip, valid);

    // Legacy JSON integer arrays must be rejected.
    let int_array = format!(
        "{{\"bytes\":{}}}",
        serde_json::to_string(&valid.bytes).unwrap()
    );
    assert!(serde_json::from_str::<DeviceIdentityPublicKey>(&int_array).is_err());

    // Unknown field must be rejected
    let with_extra = format!("{{\"bytes\":\"{encoded}\",\"extra\":1}}");
    assert!(serde_json::from_str::<DeviceIdentityPublicKey>(&with_extra).is_err());

    // Non-MlDsa87P384 key blob must be rejected on deserialize
    let ed_blob = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519)
        .unwrap()
        .public_key()
        .unwrap()
        .to_ssh_blob();
    let ed_json = format!("{{\"bytes\":\"{}\"}}", URL_SAFE_NO_PAD.encode(&ed_blob));
    assert!(serde_json::from_str::<DeviceIdentityPublicKey>(&ed_json).is_err());

    // SessionBindProof byte fields serialize as URL_SAFE_NO_PAD base64 strings.
    let proof = SessionBindProof {
        host_key_blob: vec![0xfb, 0xff, 0x00, 0x01],
        session_id: vec![0x42; 32],
        signature_blob: vec![0x99; 64],
        is_forwarding_reported: true,
    };
    let proof_val = serde_json::to_value(&proof).unwrap();
    assert!(proof_val["host_key_blob"].is_string());
    assert!(proof_val["session_id"].is_string());
    assert!(proof_val["signature_blob"].is_string());
    assert_eq!(
        serde_json::from_value::<SessionBindProof>(proof_val).unwrap(),
        proof
    );
}
