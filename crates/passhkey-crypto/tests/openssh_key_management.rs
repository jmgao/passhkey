use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use getrandom::SysRng;
use passhkey_crypto::keys::{SshKeyAlgorithm, SshPublicKey};
use passhkey_crypto::openssh::{UserCertificate, imported_public};
use passhkey_crypto::ssh_wire::{SshWriter, strip_leading_zeros};
use signature::{Signer, Verifier};
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{
    Algorithm, Certificate, EcdsaCurve, HashAlg, Mpint, PrivateKey, PublicKey, Signature,
    certificate::{Builder, CertType},
    encoding::Encode,
    private::{KeypairData, RsaKeypair},
    public::RsaPublicKey,
};

fn generate(alg: SshKeyAlgorithm) -> PrivateKey {
    let mut rng = UnwrapErr(SysRng);
    let algorithm = match alg {
        SshKeyAlgorithm::Ed25519 => Algorithm::Ed25519,
        SshKeyAlgorithm::MlDsa44Ed25519 => Algorithm::MlDsa44Ed25519,
        SshKeyAlgorithm::MlDsa87P384 => Algorithm::MlDsa87P384,
        SshKeyAlgorithm::EcdsaP384 => Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        },
        SshKeyAlgorithm::Rsa3072 | SshKeyAlgorithm::Rsa4096 => {
            let bits = if alg == SshKeyAlgorithm::Rsa3072 {
                3072
            } else {
                4096
            };
            return PrivateKey::new(
                KeypairData::Rsa(RsaKeypair::random(&mut rng, bits).unwrap()),
                "test",
            )
            .unwrap();
        }
    };
    PrivateKey::random(&mut rng, algorithm).unwrap()
}

#[test]
fn all_six_import_keys_match_their_public_keys_and_certificate_subjects_round_trip() {
    use SshKeyAlgorithm::*;
    let ca = generate(Ed25519);
    for alg in [
        MlDsa44Ed25519,
        MlDsa87P384,
        EcdsaP384,
        Ed25519,
        Rsa3072,
        Rsa4096,
    ] {
        let key = generate(alg);
        let pk = imported_public(&key).unwrap();
        assert_eq!(pk.signing_algorithm().unwrap(), alg);
        let blob = pk.to_ssh_blob();
        let mut builder =
            Builder::new(vec![1; 32], key.public_key().key_data().clone(), 10, 20).unwrap();
        builder.valid_principal("alice").unwrap();
        let cert = builder.sign(&ca).unwrap();
        let parsed = UserCertificate::parse(&cert.to_openssh().unwrap()).unwrap();
        assert_eq!(parsed.blob(), cert.to_bytes().unwrap());
        assert_eq!(parsed.subject(), blob);
        assert!(!parsed.valid_at(9) && parsed.valid_at(10) && !parsed.valid_at(20));
    }
}

#[test]
fn reject_rsa_signature_algorithms_as_certificate_key_types() {
    let ca = generate(SshKeyAlgorithm::Ed25519);
    let subject = RsaPublicKey::new(
        Mpint::from_bytes(&[1, 0, 1]).unwrap(),
        Mpint::from_bytes(&[0xff; 384]).unwrap(),
    )
    .unwrap();
    let mut builder = Builder::new(vec![1; 32], subject, 10, 20).unwrap();
    builder.valid_principal("alice").unwrap();
    let cert = builder.sign(&ca).unwrap();
    let parsed = UserCertificate::parse(&cert.to_openssh().unwrap()).unwrap();
    assert_eq!(parsed.algorithm(), "ssh-rsa-cert-v01@openssh.com");

    // Re-sign the altered type so rejection cannot be due to a stale signature.
    let sig_len = Vec::<u8>::try_from(cert.signature().clone()).unwrap().len();
    let fields = &parsed.blob()[4 + parsed.algorithm().len()..parsed.blob().len() - 4 - sig_len];
    for alg in [
        "rsa-sha2-256-cert-v01@openssh.com",
        "rsa-sha2-512-cert-v01@openssh.com",
    ] {
        let mut wire = SshWriter::new();
        wire.write_str(alg);
        wire.write_raw(fields);
        let sig = ca.try_sign(wire.as_slice()).unwrap();
        wire.write_bytes(&Vec::<u8>::try_from(sig).unwrap());
        let line = format!("{alg} {}", STANDARD.encode(wire.as_slice()));
        Certificate::from_openssh(&line)
            .unwrap()
            .verify_signature()
            .unwrap();
        assert!(UserCertificate::parse(&line).is_err());
    }
}

#[test]
fn reject_non_signing_subjects_on_import_and_attachment() {
    let mut rng = UnwrapErr(SysRng);
    let ca = generate(SshKeyAlgorithm::Ed25519);
    let weak_rsa = KeypairData::Rsa(RsaKeypair::random(&mut rng, 2048).unwrap());
    for key in [
        PrivateKey::random(
            &mut rng,
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
        )
        .unwrap(),
        PrivateKey::new(weak_rsa, "").unwrap(),
    ] {
        assert!(imported_public(&key).is_err());
        let mut b = Builder::new(vec![3; 32], key.public_key().key_data().clone(), 10, 20).unwrap();
        b.valid_principal("alice").unwrap();
        assert!(UserCertificate::parse(&b.sign(&ca).unwrap().to_openssh().unwrap()).is_err());
    }
}

#[test]
fn openssh_rsa_16384_signature_verifies_directly_and_as_a_ca() {
    // Issued by ssh-keygen with a test-only RSA key made from two public RFC DH primes.
    let line = include_str!("fixtures/rsa16384-signed-ed25519.pub").trim();
    let parsed = UserCertificate::parse(line).unwrap();
    let cert = Certificate::from_openssh(line).unwrap();
    let ca = cert.signature_key().rsa().unwrap();
    let signature = cert.signature();
    assert_eq!(strip_leading_zeros(ca.n().as_bytes()).len(), 2048);
    assert_eq!(
        signature.algorithm(),
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha512)
        }
    );
    assert_eq!(signature.as_bytes().len(), 2048);
    assert_eq!(parsed.algorithm(), "ssh-ed25519-cert-v01@openssh.com");

    let mut blob = cert.to_bytes().unwrap();
    let sig_blob = Vec::<u8>::try_from(signature.clone()).unwrap();
    let signed_len = blob.len() - 4 - sig_blob.len();
    ca.verify(&blob[..signed_len], signature).unwrap();
    let ca_blob = PublicKey::new(cert.signature_key().clone(), "")
        .to_bytes()
        .unwrap();
    let key = SshPublicKey::from_ssh_blob(&ca_blob).unwrap();
    assert!(key.signing_algorithm().is_err());
    key.verify_ssh_signature(&blob[..signed_len], &sig_blob)
        .unwrap();
    let oversized = Signature::new(signature.algorithm(), &[0; 2049]).unwrap();
    assert!(ca.verify(&blob[..signed_len], &oversized).is_err());

    blob[signed_len - 1] ^= 1;
    assert!(ca.verify(&blob[..signed_len], signature).is_err());
    assert!(
        key.verify_ssh_signature(&blob[..signed_len], &sig_blob)
            .is_err()
    );
    blob[signed_len - 1] ^= 1;
    *blob.last_mut().unwrap() ^= 1;
    let tampered = Certificate::from_bytes(&blob)
        .unwrap()
        .to_openssh()
        .unwrap();
    assert!(UserCertificate::parse(&tampered).is_err());
}

#[test]
fn ssh_key_rejects_rsa_modulus_above_openssh_limit() {
    let mut modulus = vec![0; 2049];
    modulus[0] = 1;
    modulus[2048] = 1; // Odd and exactly 16,385 bits.
    let mut wire = SshWriter::new();
    wire.write_str("ssh-rsa");
    wire.write_bytes(&[1, 0, 1]);
    wire.write_bytes(&modulus);
    assert!(ssh_key::PublicKey::from_bytes(&wire.into_bytes()).is_err());
}

#[test]
fn reject_host_certificates_and_unsigned_or_tampered_data() {
    let key = generate(SshKeyAlgorithm::Ed25519);
    let mut builder =
        Builder::new(vec![3; 32], key.public_key().key_data().clone(), 10, 20).unwrap();
    builder
        .cert_type(CertType::Host)
        .unwrap()
        .valid_principal("localhost")
        .unwrap();
    assert!(UserCertificate::parse(&builder.sign(&key).unwrap().to_openssh().unwrap()).is_err());
    assert!(UserCertificate::parse(&key.public_key().to_openssh().unwrap()).is_err());
    let mut builder =
        Builder::new(vec![4; 32], key.public_key().key_data().clone(), 10, 20).unwrap();
    builder.valid_principal("alice").unwrap();
    let cert = builder.sign(&key).unwrap();
    let mut blob = cert.to_bytes().unwrap();
    *blob.last_mut().unwrap() ^= 1;
    let line = format!(
        "{} {}",
        cert.algorithm().to_certificate_type(),
        STANDARD.encode(blob)
    );
    assert!(UserCertificate::parse(&line).is_err());
}

#[test]
fn certificate_extracts_options_and_enforces_bounds_and_ca_policy() {
    use passhkey_crypto::openssh::{
        MAX_CERT_KEY_ID_BYTES, MAX_CERT_OPTION_NAME_BYTES, MAX_CERT_OPTION_VALUE_BYTES,
        MAX_CERT_OPTIONS, MAX_CERT_PRINCIPAL_BYTES, MAX_CERT_PRINCIPALS,
    };

    let ca = generate(SshKeyAlgorithm::Ed25519);
    let leaf = generate(SshKeyAlgorithm::Ed25519);
    let mut b = Builder::new(vec![5; 32], leaf.public_key().key_data().clone(), 10, 20).unwrap();
    b.key_id("alice-laptop").unwrap();
    b.valid_principal("alice").unwrap();
    b.critical_option_data(
        "force-command",
        "/usr/bin/git-shell -c 'x'\n".encode_vec().unwrap(),
    )
    .unwrap();
    b.critical_option_data("source-address", "10.0.0.0/8".encode_vec().unwrap())
        .unwrap();
    b.extension_data("permit-pty", []).unwrap();
    b.extension_data("permit-agent-forwarding", []).unwrap();
    let parsed = UserCertificate::parse(&b.sign(&ca).unwrap().to_openssh().unwrap()).unwrap();
    assert_eq!(
        parsed.details().critical_options,
        vec![
            ("force-command".into(), "/usr/bin/git-shell -c 'x'\n".into()),
            ("source-address".into(), "10.0.0.0/8".into()),
        ]
    );
    assert_eq!(
        parsed.details().extensions,
        vec![
            ("permit-agent-forwarding".into(), String::new()),
            ("permit-pty".into(), String::new()),
        ]
    );

    // key_id bound
    let mut b = Builder::new(vec![6; 32], leaf.public_key().key_data().clone(), 10, 20).unwrap();
    b.valid_principal("alice").unwrap();
    b.key_id("k".repeat(MAX_CERT_KEY_ID_BYTES + 1)).unwrap();
    assert!(UserCertificate::parse(&b.sign(&ca).unwrap().to_openssh().unwrap()).is_err());

    // principal length and count bounds
    let mut b = Builder::new(vec![7; 32], leaf.public_key().key_data().clone(), 10, 20).unwrap();
    b.valid_principal("p".repeat(MAX_CERT_PRINCIPAL_BYTES + 1))
        .unwrap();
    assert!(UserCertificate::parse(&b.sign(&ca).unwrap().to_openssh().unwrap()).is_err());

    let mut b = Builder::new(vec![8; 32], leaf.public_key().key_data().clone(), 10, 20).unwrap();
    for i in 0..=MAX_CERT_PRINCIPALS {
        b.valid_principal(format!("u{i}")).unwrap();
    }
    assert!(UserCertificate::parse(&b.sign(&ca).unwrap().to_openssh().unwrap()).is_err());

    // critical_options and extensions count/size bounds
    let mut b = Builder::new(vec![9; 32], leaf.public_key().key_data().clone(), 10, 20).unwrap();
    b.valid_principal("alice").unwrap();
    for i in 0..=MAX_CERT_OPTIONS {
        b.extension_data(format!("ext-{i:03}@example.com"), [])
            .unwrap();
    }
    assert!(UserCertificate::parse(&b.sign(&ca).unwrap().to_openssh().unwrap()).is_err());

    let mut b = Builder::new(vec![10; 32], leaf.public_key().key_data().clone(), 10, 20).unwrap();
    b.valid_principal("alice").unwrap();
    b.critical_option_data(
        "force-command",
        "x".repeat(MAX_CERT_OPTION_VALUE_BYTES + 1)
            .encode_vec()
            .unwrap(),
    )
    .unwrap();
    assert!(UserCertificate::parse(&b.sign(&ca).unwrap().to_openssh().unwrap()).is_err());

    let mut b = Builder::new(vec![11; 32], leaf.public_key().key_data().clone(), 10, 20).unwrap();
    b.valid_principal("alice").unwrap();
    b.critical_option_data("n".repeat(MAX_CERT_OPTION_NAME_BYTES + 1), [])
        .unwrap();
    assert!(UserCertificate::parse(&b.sign(&ca).unwrap().to_openssh().unwrap()).is_err());

    // Weak 1024-bit RSA CA key must be rejected explicitly (even with rsa-sha2-512).
    let mut rng = UnwrapErr(SysRng);
    let weak_ca = PrivateKey::new(
        KeypairData::Rsa(RsaKeypair::random(&mut rng, 1024).unwrap()),
        "",
    )
    .unwrap();
    let mut b = Builder::new(vec![12; 32], leaf.public_key().key_data().clone(), 10, 20).unwrap();
    b.valid_principal("alice").unwrap();
    let weak_cert = b.sign(&weak_ca).unwrap();
    let err = UserCertificate::parse(&weak_cert.to_openssh().unwrap())
        .unwrap_err()
        .to_string();
    assert!(err.contains("2048"), "unexpected error: {err}");

    // 2048-bit RSA CA with SHA-2 is accepted, while legacy SHA-1 `ssh-rsa` signature is rejected.
    let rsa_ca = PrivateKey::new(
        KeypairData::Rsa(RsaKeypair::random(&mut rng, 2048).unwrap()),
        "",
    )
    .unwrap();
    let mut b = Builder::new(vec![13; 32], leaf.public_key().key_data().clone(), 10, 20).unwrap();
    b.valid_principal("alice").unwrap();
    let ok_cert = b.sign(&rsa_ca).unwrap();
    let ok_parsed = UserCertificate::parse(&ok_cert.to_openssh().unwrap()).unwrap();

    let sig_len = Vec::<u8>::try_from(ok_cert.signature().clone())
        .unwrap()
        .len();
    let tbs = &ok_parsed.blob()[..ok_parsed.blob().len() - 4 - sig_len];
    let mut sha1_sig = SshWriter::new();
    sha1_sig.write_str("ssh-rsa");
    sha1_sig.write_bytes(&vec![0u8; 256]);
    let mut wire = SshWriter::new();
    wire.write_raw(tbs);
    wire.write_bytes(&sha1_sig.into_bytes());
    let sha1_line = format!(
        "{} {}",
        ok_parsed.algorithm(),
        STANDARD.encode(wire.as_slice())
    );
    let err = UserCertificate::parse(&sha1_line).unwrap_err().to_string();
    assert!(err.contains("SHA-1"), "unexpected error: {err}");
}
