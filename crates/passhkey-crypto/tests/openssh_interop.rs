use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use p384::ecdsa::signature::Signer as _;
use p384::ecdsa::{DerSignature, SigningKey as P384Sk};
use passhkey_crypto::identity::{DeviceIdentityKeyPair, DeviceIdentityPublicKey};
use passhkey_crypto::keys::{
    ED25519_SIG_LEN, LABEL_MLDSA44_ED25519, LABEL_MLDSA87_P384, MLDSA44_SIG_LEN,
    SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512, SoftwareKeyPair, SshKeyAlgorithm, SshPublicKey,
    assemble_ecdsa_p384_ssh_signature_from_der, assemble_ed25519_ssh_signature,
    assemble_mldsa44_ed25519_ssh_signature_from_hw_ed25519,
    assemble_mldsa87_p384_ssh_signature_from_der, assemble_rsa_ssh_signature,
    composite_message_representative, mldsa44_public_key_from_seed, mldsa87_public_key_from_seed,
};
use passhkey_crypto::ssh_request::{
    ParsedSignPayload, SessionBindProof, parse_session_bind_extension, parse_sign_payload,
    verify_session_bind,
};
use passhkey_crypto::ssh_wire::{SshReader, SshWriter, validate_canonical_unsigned_mpint};
use sha2::{Digest, Sha512};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("passhkey_{label}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn build_sshsig_to_be_signed(namespace: &str, message: &[u8]) -> Vec<u8> {
    let hash = Sha512::digest(message);
    let mut w = SshWriter::new();
    w.write_raw(b"SSHSIG");
    w.write_str(namespace);
    w.write_bytes(b""); // reserved
    w.write_str("sha512");
    w.write_bytes(&hash);
    w.into_bytes()
}

fn format_sshsig_pem(pubkey_blob: &[u8], namespace: &str, sig_blob: &[u8]) -> String {
    let mut w = SshWriter::new();
    w.write_raw(b"SSHSIG");
    w.write_u32(1); // version
    w.write_bytes(pubkey_blob);
    w.write_str(namespace);
    w.write_bytes(b""); // reserved
    w.write_str("sha512");
    w.write_bytes(sig_blob);
    let b64 = STANDARD.encode(w.into_bytes());
    let mut pem = String::from("-----BEGIN SSH SIGNATURE-----\n");
    for chunk in b64.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END SSH SIGNATURE-----\n");
    pem
}

fn build_userauth_payload(
    session_id: &[u8],
    user_pk: &SshPublicKey,
    hostbound_key: Option<&SshPublicKey>,
) -> Vec<u8> {
    let mut w = SshWriter::new();
    w.write_bytes(session_id);
    w.write_u8(50); // SSH_MSG_USERAUTH_REQUEST
    w.write_str("jmgao");
    w.write_str("ssh-connection");
    w.write_str(if hostbound_key.is_some() {
        "publickey-hostbound-v00@openssh.com"
    } else {
        "publickey"
    });
    w.write_bool(true);
    w.write_str(user_pk.algorithm_name());
    w.write_bytes(&user_pk.to_ssh_blob());
    if let Some(host_pk) = hostbound_key {
        w.write_bytes(&host_pk.to_ssh_blob());
    }
    w.into_bytes()
}

fn with_corrupted_sig(sig_blob: &[u8], mutate: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let mut r = SshReader::new(sig_blob);
    let alg = r.read_str().unwrap();
    let mut raw = r.read_bytes().unwrap().to_vec();
    r.ensure_eof().unwrap();
    mutate(&mut raw);
    let mut w = SshWriter::new();
    w.write_str(alg);
    w.write_bytes(&raw);
    w.into_bytes()
}

fn unwrap_ed25519_raw_sig(sig_blob: &[u8]) -> Vec<u8> {
    let mut r = SshReader::new(sig_blob);
    assert_eq!(r.read_str().unwrap(), "ssh-ed25519");
    let raw = r.read_bytes().unwrap().to_vec();
    r.ensure_eof().unwrap();
    raw
}

fn verify_with_openssh(alg: SshKeyAlgorithm) {
    let kp = SoftwareKeyPair::generate(alg).expect("keygen");
    let pk = kp.public_key().expect("pubkey");
    let pk_blob = pk.to_ssh_blob();

    let parsed_pk = SshPublicKey::from_ssh_blob(&pk_blob).expect("parse pubkey blob");
    assert_eq!(pk, parsed_pk);

    let msg = b"passhkey openssh 10.6p2 interop test message\n";
    let namespace = "passhkey-test";
    let tbs = build_sshsig_to_be_signed(namespace, msg);

    match parse_sign_payload(&tbs).expect("parse SSHSIG") {
        ParsedSignPayload::SshSig(s) => {
            assert_eq!(s.namespace, namespace);
            assert_eq!(s.hash_algorithm, "sha512");
            assert_eq!(s.message_hash, Sha512::digest(msg).as_slice());
        }
        other => panic!("expected SshSig, got {other:?}"),
    }

    let sig_blob = kp.sign_ssh(&tbs).expect("sign_ssh");
    pk.verify_ssh_signature(&tbs, &sig_blob)
        .expect("self verify");

    let tmp = TempDir::new(&format!("interop_{}", alg.ssh_name()));
    let allowed_signers = tmp.join("allowed_signers");
    let sig_file = tmp.join("msg.sig");
    let pub_line = pk.to_authorized_key(Some("test@passhkey")).unwrap();
    assert!(pk.to_authorized_key(Some("bad\nkey")).is_err());
    std::fs::write(&allowed_signers, format!("test@passhkey {pub_line}\n")).unwrap();
    std::fs::write(&sig_file, format_sshsig_pem(&pk_blob, namespace, &sig_blob)).unwrap();

    let mut child = Command::new("ssh-keygen")
        .args([
            "-Y",
            "verify",
            "-f",
            allowed_signers.to_str().unwrap(),
            "-I",
            "test@passhkey",
            "-n",
            namespace,
            "-s",
            sig_file.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ssh-keygen");

    child.stdin.take().unwrap().write_all(msg).unwrap();
    let out = child.wait_with_output().unwrap();

    assert!(
        out.status.success(),
        "ssh-keygen -Y verify failed for {}: stdout={} stderr={}",
        alg.ssh_name(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn openssh_verify_mldsa44_ed25519() {
    verify_with_openssh(SshKeyAlgorithm::MlDsa44Ed25519);
}

#[test]
fn openssh_verify_ed25519() {
    verify_with_openssh(SshKeyAlgorithm::Ed25519);
}

#[test]
fn openssh_verify_ecdsa_p384() {
    verify_with_openssh(SshKeyAlgorithm::EcdsaP384);
}

fn verify_openssh_generated_key(dir_label: &str, keygen_args: &[&str], msg: &[u8]) {
    let tmp = TempDir::new(dir_label);
    let key_path = tmp.join("id");
    let msg_path = tmp.join("msg");
    std::fs::write(&msg_path, msg).unwrap();

    let status = Command::new("ssh-keygen")
        .args(keygen_args)
        .args(["-N", "", "-f", key_path.to_str().unwrap()])
        .status()
        .expect("ssh-keygen");
    assert!(status.success());

    let status = Command::new("ssh-keygen")
        .args([
            "-Y",
            "sign",
            "-f",
            key_path.to_str().unwrap(),
            "-n",
            "file",
            msg_path.to_str().unwrap(),
        ])
        .status()
        .expect("ssh-keygen -Y sign");
    assert!(status.success());

    let pub_text = std::fs::read_to_string(tmp.join("id.pub")).unwrap();
    let pub_b64 = pub_text.split_whitespace().nth(1).unwrap();
    let pub_blob = STANDARD.decode(pub_b64).unwrap();
    let pk = SshPublicKey::from_ssh_blob(&pub_blob).expect("parse OpenSSH pubkey");

    let sig_pem = std::fs::read_to_string(tmp.join("msg.sig")).unwrap();
    let sig_b64: String = sig_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let sshsig_blob = STANDARD.decode(sig_b64).unwrap();
    let mut r = SshReader::new(&sshsig_blob);
    assert_eq!(r.read_raw(6).unwrap(), b"SSHSIG");
    assert_eq!(r.read_u32().unwrap(), 1);
    assert_eq!(r.read_bytes().unwrap(), pub_blob.as_slice());
    let ns = r.read_str().unwrap();
    let _reserved = r.read_bytes().unwrap();
    assert_eq!(r.read_str().unwrap(), "sha512");
    let sig_blob = r.read_bytes().unwrap();

    let tbs = build_sshsig_to_be_signed(ns, msg);
    pk.verify_ssh_signature(&tbs, sig_blob)
        .expect("passhkey must verify OpenSSH-generated signature");
    assert!(
        pk.verify_ssh_signature(b"tampered", sig_blob).is_err(),
        "tampered message must fail verification"
    );
}

#[test]
fn openssh_generated_mldsa44_ed25519_verified_by_passhkey() {
    verify_openssh_generated_key(
        "from_ssh",
        &["-t", "mldsa44-ed25519", "-C", "openssh-gen"],
        b"signed by real OpenSSH 10.6p2",
    );
}

#[test]
fn experimental_mldsa87_p384_and_der_assembly() {
    let kp = SoftwareKeyPair::generate(SshKeyAlgorithm::MlDsa87P384).unwrap();
    let pk = kp.public_key().unwrap();
    let pk_blob = pk.to_ssh_blob();
    assert_eq!(SshPublicKey::from_ssh_blob(&pk_blob).unwrap(), pk);

    let msg = b"hybrid mldsa87+p384 test";
    let sig = kp.sign_ssh(msg).unwrap();
    pk.verify_ssh_signature(msg, &sig).unwrap();

    let SoftwareKeyPair::MlDsa87P384 {
        mldsa87_seed,
        p384_scalar_be,
    } = &kp
    else {
        unreachable!();
    };
    let p384_sk = P384Sk::from_bytes(&(*p384_scalar_be).into()).unwrap();
    let mp = composite_message_representative(LABEL_MLDSA87_P384, b"", msg).unwrap();
    let der: DerSignature = p384_sk.sign(&mp);
    let assembled =
        assemble_mldsa87_p384_ssh_signature_from_der(mldsa87_seed, msg, der.as_bytes()).unwrap();
    pk.verify_ssh_signature(msg, &assembled).unwrap();

    let p384_der: DerSignature = p384_sk.sign(msg);
    let p384_ssh_sig = assemble_ecdsa_p384_ssh_signature_from_der(p384_der.as_bytes()).unwrap();
    let p384_pk = SshPublicKey::EcdsaP384(
        p384_sk
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec(),
    );
    p384_pk.verify_ssh_signature(msg, &p384_ssh_sig).unwrap();
}

#[test]
fn parse_userauth_and_verify_session_bind() {
    let host_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
    let host_pk = host_kp.public_key().unwrap();
    let user_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::MlDsa44Ed25519).unwrap();
    let user_pk = user_kp.public_key().unwrap();

    let session_id = b"0123456789abcdef0123456789abcdef";
    let data = build_userauth_payload(session_id, &user_pk, None);

    match parse_sign_payload(&data).expect("parse userauth") {
        ParsedSignPayload::UserAuth(ua) => {
            assert_eq!(ua.username, "jmgao");
            assert_eq!(ua.session_id, session_id);
            assert_eq!(ua.public_key_blob, user_pk.to_ssh_blob());
        }
        other => panic!("unexpected: {other:?}"),
    }

    assert!(parse_sign_payload(b"arbitrary opaque bytes").is_err());

    let host_sig = host_kp.sign_ssh(session_id).unwrap();
    let mut ew = SshWriter::new();
    ew.write_bytes(&host_pk.to_ssh_blob());
    ew.write_bytes(session_id);
    ew.write_bytes(&host_sig);
    ew.write_bool(false);
    let proof = parse_session_bind_extension(&ew.into_bytes()).unwrap();
    let verified = verify_session_bind(&proof, session_id, None).unwrap();
    assert_eq!(verified.host_key_fingerprint, host_pk.fingerprint_sha256());
    assert!(!verified.is_forwarding_reported_by_client);

    let hostbound_data = build_userauth_payload(session_id, &user_pk, Some(&host_pk));
    match parse_sign_payload(&hostbound_data).expect("parse hostbound userauth") {
        ParsedSignPayload::UserAuth(ua) => {
            assert_eq!(ua.method, "publickey-hostbound-v00@openssh.com");
            assert_eq!(ua.hostbound_server_key_blob, Some(host_pk.to_ssh_blob()));
            verify_session_bind(
                &proof,
                &ua.session_id,
                ua.hostbound_server_key_blob.as_deref(),
            )
            .expect("matching hostbound key verifies");
            assert!(
                verify_session_bind(&proof, &ua.session_id, Some(&user_pk.to_ssh_blob())).is_err()
            );
        }
        other => panic!("unexpected: {other:?}"),
    }

    let mut bad_sshsig = SshWriter::new();
    bad_sshsig.write_raw(b"SSHSIG");
    bad_sshsig.write_str("git");
    bad_sshsig.write_bytes(b"nonempty");
    bad_sshsig.write_str("sha512");
    bad_sshsig.write_bytes(&[0u8; 64]);
    assert!(parse_sign_payload(&bad_sshsig.into_bytes()).is_err());

    let mut bad_len_sshsig = SshWriter::new();
    bad_len_sshsig.write_raw(b"SSHSIG");
    bad_len_sshsig.write_str("git");
    bad_len_sshsig.write_bytes(b"");
    bad_len_sshsig.write_str("sha256");
    bad_len_sshsig.write_bytes(&[0u8; 16]);
    assert!(parse_sign_payload(&bad_len_sshsig.into_bytes()).is_err());

    assert!(verify_session_bind(&proof, b"wrong-session-id", None).is_err());

    let bad_proof = SessionBindProof {
        signature_blob: vec![0; 16],
        ..proof
    };
    assert!(verify_session_bind(&bad_proof, session_id, None).is_err());
}

#[test]
fn device_identity_verifies_only_signed_message() {
    let id = DeviceIdentityKeyPair::generate().unwrap();
    let id_pk = id.public_key().unwrap();
    let sig = id.sign(b"hello passhkey").unwrap();
    id_pk.verify(b"hello passhkey", &sig).unwrap();
    assert!(id_pk.verify(b"tampered", &sig).is_err());
}

#[test]
fn rsa_public_key_and_signature_wire_format() {
    let mut modulus = vec![0x81u8; 384]; // 3072-bit MSB-set modulus (needs 0x00 mpint sign byte)
    modulus[383] = 0x01;
    let pk = SshPublicKey::Rsa {
        e: vec![0x01, 0x00, 0x01], // 65537
        n: modulus,
    };
    let blob = pk.to_ssh_blob();
    let decoded = SshPublicKey::from_ssh_blob(&blob).expect("decode ssh-rsa blob");
    assert_eq!(decoded, pk);

    let auth_line = pk.to_authorized_key(Some("pixel-rsa")).unwrap();
    assert!(auth_line.starts_with("ssh-rsa "));
    assert!(auth_line.ends_with(" pixel-rsa"));

    let sig512 = assemble_rsa_ssh_signature(SSH_AGENT_RSA_SHA2_512, &[0xaa; 384]).unwrap();
    let mut r = SshReader::new(&sig512);
    assert_eq!(r.read_str().unwrap(), "rsa-sha2-512");
    assert_eq!(r.read_bytes().unwrap(), &[0xaa; 384]);
    r.ensure_eof().unwrap();

    let sig256 = assemble_rsa_ssh_signature(SSH_AGENT_RSA_SHA2_256, &[0xbb; 384]).unwrap();
    let mut r2 = SshReader::new(&sig256);
    assert_eq!(r2.read_str().unwrap(), "rsa-sha2-256");
    assert_eq!(r2.read_bytes().unwrap(), &[0xbb; 384]);
    r2.ensure_eof().unwrap();

    assert!(assemble_rsa_ssh_signature(0, &[0xcc; 384]).is_err());
}

#[test]
fn openssh_generated_rsa4096_verified_by_passhkey() {
    verify_openssh_generated_key(
        "rsa_from_ssh",
        &["-t", "rsa", "-b", "4096", "-C", "openssh-rsa4096"],
        b"signed with real OpenSSH rsa-sha2-512",
    );
}

#[test]
fn negative_composite_components_and_strict_der_rejection() {
    let msg = b"negative composite test vector";

    let kp44 = SoftwareKeyPair::generate(SshKeyAlgorithm::MlDsa44Ed25519).unwrap();
    let pk44 = kp44.public_key().unwrap();
    let sig44 = kp44.sign_ssh(msg).unwrap();
    pk44.verify_ssh_signature(msg, &sig44).unwrap();

    let bad_ml44 = with_corrupted_sig(&sig44, |raw| {
        assert_eq!(raw.len(), MLDSA44_SIG_LEN + ED25519_SIG_LEN);
        raw[10] ^= 0x01;
    });
    assert!(pk44.verify_ssh_signature(msg, &bad_ml44).is_err());

    let bad_ed = with_corrupted_sig(&sig44, |raw| raw[MLDSA44_SIG_LEN + 5] ^= 0x01);
    assert!(pk44.verify_ssh_signature(msg, &bad_ed).is_err());

    let kp87 = SoftwareKeyPair::generate(SshKeyAlgorithm::MlDsa87P384).unwrap();
    let pk87 = kp87.public_key().unwrap();
    let sig87 = kp87.sign_ssh(msg).unwrap();
    pk87.verify_ssh_signature(msg, &sig87).unwrap();

    let bad_ml87 = with_corrupted_sig(&sig87, |raw| raw[10] ^= 0x01);
    assert!(pk87.verify_ssh_signature(msg, &bad_ml87).is_err());

    let bad_p384 = with_corrupted_sig(&sig87, |raw| *raw.last_mut().unwrap() ^= 0x01);
    assert!(pk87.verify_ssh_signature(msg, &bad_p384).is_err());

    // Negative INTEGER r (0x80 without leading 0x00)
    let neg_der = [0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01];
    assert!(assemble_ecdsa_p384_ssh_signature_from_der(&neg_der).is_err());
    // Empty INTEGER r
    let empty_der = [0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01];
    assert!(assemble_ecdsa_p384_ssh_signature_from_der(&empty_der).is_err());
    // Non-minimal leading zero INTEGER r (0x00 0x01)
    let non_min_der = [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01];
    assert!(assemble_ecdsa_p384_ssh_signature_from_der(&non_min_der).is_err());
}

#[test]
fn hardware_ed25519_and_hybrid_mldsa44_assembly() {
    let mldsa44_seed = [0x44u8; 32];
    let ed25519_seed = [0x22u8; 32];
    let msg = b"hybrid hardware ed25519 test message";

    let ed_kp = SoftwareKeyPair::Ed25519 { ed25519_seed };
    let ed_pk = ed_kp.public_key().unwrap();
    let expected_ed_sig = ed_kp.sign_ssh(msg).unwrap();
    let raw_ed_sig = unwrap_ed25519_raw_sig(&expected_ed_sig);
    let assembled_ed = assemble_ed25519_ssh_signature(&raw_ed_sig).unwrap();
    assert_eq!(assembled_ed, expected_ed_sig);
    ed_pk.verify_ssh_signature(msg, &assembled_ed).unwrap();
    assert!(assemble_ed25519_ssh_signature(&[0u8; 63]).is_err());

    let full_kp = SoftwareKeyPair::MlDsa44Ed25519 {
        mldsa44_seed,
        ed25519_seed,
    };
    let full_pk = full_kp.public_key().unwrap();
    let expected_hybrid_sig = full_kp.sign_ssh(msg).unwrap();

    let SshPublicKey::Ed25519(ed25519_pk) = ed_pk else {
        panic!("expected Ed25519 pk");
    };
    let rebuilt_pk = SshPublicKey::MlDsa44Ed25519 {
        mldsa44_pk: mldsa44_public_key_from_seed(&mldsa44_seed),
        ed25519_pk,
    };
    assert_eq!(rebuilt_pk.to_ssh_blob(), full_pk.to_ssh_blob());

    let mp = composite_message_representative(LABEL_MLDSA44_ED25519, b"", msg).unwrap();
    let ed_raw_over_mp = unwrap_ed25519_raw_sig(&ed_kp.sign_ssh(&mp).unwrap());

    let assembled_hybrid =
        assemble_mldsa44_ed25519_ssh_signature_from_hw_ed25519(&mldsa44_seed, msg, &ed_raw_over_mp)
            .unwrap();
    // ML-DSA signing is hedged (randomized), so two signatures differ while both
    // verify and carry the identical deterministic Ed25519 suffix.
    assert_ne!(assembled_hybrid, expected_hybrid_sig);
    assert_eq!(
        &assembled_hybrid[assembled_hybrid.len() - ED25519_SIG_LEN..],
        &expected_hybrid_sig[expected_hybrid_sig.len() - ED25519_SIG_LEN..]
    );
    rebuilt_pk
        .verify_ssh_signature(msg, &expected_hybrid_sig)
        .unwrap();
    rebuilt_pk
        .verify_ssh_signature(msg, &assembled_hybrid)
        .unwrap();
}

#[test]
fn strict_rfc4251_mpint_canonicality() {
    assert_eq!(
        validate_canonical_unsigned_mpint(&[]).unwrap(),
        &[] as &[u8]
    );
    assert_eq!(validate_canonical_unsigned_mpint(&[0x01]).unwrap(), &[0x01]);
    assert_eq!(validate_canonical_unsigned_mpint(&[0x7f]).unwrap(), &[0x7f]);
    assert_eq!(
        validate_canonical_unsigned_mpint(&[0x00, 0x80]).unwrap(),
        &[0x80]
    );
    assert_eq!(
        validate_canonical_unsigned_mpint(&[0x00, 0xff, 0x01]).unwrap(),
        &[0xff, 0x01]
    );

    assert!(validate_canonical_unsigned_mpint(&[0x00]).is_err());
    assert!(validate_canonical_unsigned_mpint(&[0x00, 0x00]).is_err());
    assert!(validate_canonical_unsigned_mpint(&[0x00, 0x7f]).is_err());
    assert!(validate_canonical_unsigned_mpint(&[0x00, 0x00, 0x80]).is_err());
    assert!(validate_canonical_unsigned_mpint(&[0x80]).is_err());

    let mut non_canon_rsa = SshWriter::new();
    non_canon_rsa.write_str("ssh-rsa");
    non_canon_rsa.write_bytes(&[0x00, 0x01, 0x00, 0x01]); // unnecessary leading 0x00
    let mut n = vec![0x00, 0x80];
    n.resize(257, 0x11);
    non_canon_rsa.write_bytes(&n);
    assert!(SshPublicKey::from_ssh_blob(&non_canon_rsa.into_bytes()).is_err());
}

#[test]
fn device_identity_verify_enforces_mldsa87_p384() {
    let ed_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
    let ed_blob = ed_kp.public_key().unwrap().to_ssh_blob();
    let msg = b"device identity enforcement";
    let ed_sig = ed_kp.sign_ssh(msg).unwrap();

    assert!(DeviceIdentityPublicKey::from_bytes(ed_blob.clone()).is_err());
    let forged = DeviceIdentityPublicKey { bytes: ed_blob };
    assert!(forged.verify(msg, &ed_sig).is_err());

    let id = DeviceIdentityKeyPair::generate().unwrap();
    let (ml_seed, p384_scalar) = id.to_seeds();
    let restored = DeviceIdentityKeyPair::from_seeds(*ml_seed, *p384_scalar).unwrap();
    let sig = restored.sign(msg).unwrap();
    id.public_key().unwrap().verify(msg, &sig).unwrap();
}

#[test]
fn compressed_sec1_points_and_weak_rsa_keys_are_rejected() {
    use p256::ecdsa::SigningKey as P256Sk;
    use p384::ecdsa::SigningKey as P384Sk;

    // P-384 compressed point (49 bytes, 0x02/0x03 prefix)
    let p384_sk = P384Sk::from_bytes(&[0x11u8; 48].into()).unwrap();
    let p384_compressed = p384_sk.verifying_key().to_sec1_point(true);
    let mut w = SshWriter::new();
    w.write_str("ecdsa-sha2-nistp384");
    w.write_str("nistp384");
    w.write_bytes(p384_compressed.as_bytes());
    assert!(SshPublicKey::from_ssh_blob(&w.into_bytes()).is_err());

    // MlDsa87P384 with compressed P-384 point
    let ml_pk = mldsa87_public_key_from_seed(&[0x22u8; 32]);
    let mut w = SshWriter::new();
    w.write_str("ssh-mldsa87-p384");
    w.write_u32((ml_pk.len() + 4 + p384_compressed.as_bytes().len()) as u32);
    w.write_raw(&ml_pk);
    w.write_bytes(p384_compressed.as_bytes());
    assert!(SshPublicKey::from_ssh_blob(&w.into_bytes()).is_err());

    // P-256 compressed point (33 bytes, 0x02/0x03 prefix)
    let p256_sk = P256Sk::from_bytes(&[0x33u8; 32].into()).unwrap();
    let p256_compressed = p256_sk.verifying_key().to_sec1_point(true);
    let mut w = SshWriter::new();
    w.write_str("ecdsa-sha2-nistp256");
    w.write_str("nistp256");
    w.write_bytes(p256_compressed.as_bytes());
    assert!(SshPublicKey::from_ssh_blob(&w.into_bytes()).is_err());

    let p256_uncompressed = p256_sk.verifying_key().to_sec1_point(false);
    let mut w = SshWriter::new();
    w.write_str("ecdsa-sha2-nistp256");
    w.write_str("nistp256");
    w.write_bytes(p256_uncompressed.as_bytes());
    assert!(SshPublicKey::from_ssh_blob(&w.into_bytes()).is_ok());

    let make_rsa_blob = |e: &[u8], n: &[u8]| {
        let mut w = SshWriter::new();
        w.write_str("ssh-rsa");
        w.write_mpint_unsigned(e);
        w.write_mpint_unsigned(n);
        w.into_bytes()
    };

    // Valid 2048-bit odd modulus, e = 65537
    let mut n_2048 = vec![0x80u8; 256];
    n_2048[255] = 0x01;
    assert!(SshPublicKey::from_ssh_blob(&make_rsa_blob(&[0x01, 0x00, 0x01], &n_2048)).is_ok());

    // 2047-bit modulus (256 bytes, MSB 0x7f) must be rejected
    let mut n_2047 = vec![0x7fu8; 256];
    n_2047[255] = 0x01;
    assert!(SshPublicKey::from_ssh_blob(&make_rsa_blob(&[0x01, 0x00, 0x01], &n_2047)).is_err());

    // 16385-bit modulus must be rejected
    let mut n_16385 = vec![0x01u8; 2049];
    n_16385[2048] = 0x01;
    assert!(SshPublicKey::from_ssh_blob(&make_rsa_blob(&[0x01, 0x00, 0x01], &n_16385)).is_err());

    // Even modulus must be rejected
    let mut n_even = n_2048.clone();
    n_even[255] = 0x00;
    assert!(SshPublicKey::from_ssh_blob(&make_rsa_blob(&[0x01, 0x00, 0x01], &n_even)).is_err());

    // e = 1, e = 2, even e, and > 8-byte e must be rejected
    assert!(SshPublicKey::from_ssh_blob(&make_rsa_blob(&[0x01], &n_2048)).is_err());
    assert!(SshPublicKey::from_ssh_blob(&make_rsa_blob(&[0x02], &n_2048)).is_err());
    assert!(SshPublicKey::from_ssh_blob(&make_rsa_blob(&[0x01, 0x00, 0x02], &n_2048)).is_err());
    assert!(SshPublicKey::from_ssh_blob(&make_rsa_blob(&[0x01; 9], &n_2048)).is_err());
}

#[test]
fn strict_rsa_agent_flags_and_verify_ssh_signature_for_flags() {
    // Dual-set and unknown flag bits are rejected by assemble_rsa_ssh_signature
    assert!(
        assemble_rsa_ssh_signature(
            SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512,
            &[0xaa; 384]
        )
        .is_err()
    );
    assert!(assemble_rsa_ssh_signature(0x01, &[0xaa; 384]).is_err());
    assert!(assemble_rsa_ssh_signature(SSH_AGENT_RSA_SHA2_512 | 0x08, &[0xaa; 384]).is_err());

    // Non-RSA keys accept flags == 0 and reject any non-zero flags
    let ed_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
    let ed_pk = ed_kp.public_key().unwrap();
    let msg = b"flag consistency test";
    let ed_sig = ed_kp.sign_ssh(msg).unwrap();
    ed_pk
        .verify_ssh_signature_for_flags(msg, &ed_sig, 0)
        .unwrap();
    assert!(
        ed_pk
            .verify_ssh_signature_for_flags(msg, &ed_sig, SSH_AGENT_RSA_SHA2_512)
            .is_err()
    );
    assert!(
        ed_pk
            .verify_ssh_signature_for_flags(msg, &ed_sig, 0x01)
            .is_err()
    );

    // Real RSA key generated via ssh-key verifies matching SHA-256 / SHA-512 flags and rejects mismatches
    let mut rng = ssh_key::rand_core::UnwrapErr(getrandom::SysRng);
    let rsa_priv =
        ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Rsa { hash: None }).unwrap();
    let rsa_blob = rsa_priv.public_key().to_bytes().unwrap();
    let rsa_pk = SshPublicKey::from_ssh_blob(&rsa_blob).unwrap();

    let rsa_sk = rsa::PrivateKey::try_from(rsa_priv.key_data().rsa().unwrap()).unwrap();
    let sig512_raw = rsa_sk.pkcs1v15_sign::<Sha512>(msg).unwrap();
    let sig512_wire = assemble_rsa_ssh_signature(SSH_AGENT_RSA_SHA2_512, &sig512_raw).unwrap();
    rsa_pk
        .verify_ssh_signature_for_flags(msg, &sig512_wire, SSH_AGENT_RSA_SHA2_512)
        .unwrap();
    assert!(
        rsa_pk
            .verify_ssh_signature_for_flags(msg, &sig512_wire, SSH_AGENT_RSA_SHA2_256)
            .is_err()
    );
    assert!(
        rsa_pk
            .verify_ssh_signature_for_flags(
                msg,
                &sig512_wire,
                SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512
            )
            .is_err()
    );
    assert!(
        rsa_pk
            .verify_ssh_signature_for_flags(msg, &sig512_wire, 0)
            .is_err()
    );
    assert!(
        rsa_pk
            .verify_ssh_signature_for_flags(msg, &sig512_wire, SSH_AGENT_RSA_SHA2_512 | 0x10)
            .is_err()
    );

    let sig256_raw = rsa_sk.pkcs1v15_sign::<sha2::Sha256>(msg).unwrap();
    let sig256_wire = assemble_rsa_ssh_signature(SSH_AGENT_RSA_SHA2_256, &sig256_raw).unwrap();
    rsa_pk
        .verify_ssh_signature_for_flags(msg, &sig256_wire, SSH_AGENT_RSA_SHA2_256)
        .unwrap();
    assert!(
        rsa_pk
            .verify_ssh_signature_for_flags(msg, &sig256_wire, SSH_AGENT_RSA_SHA2_512)
            .is_err()
    );
}

#[test]
fn mldsa_signing_is_hedged_for_both_parameter_sets_and_device_identity() {
    for alg in [
        SshKeyAlgorithm::MlDsa44Ed25519,
        SshKeyAlgorithm::MlDsa87P384,
    ] {
        let kp = SoftwareKeyPair::generate(alg).unwrap();
        let pk = kp.public_key().unwrap();
        let s1 = kp.sign_ssh(b"hedged").unwrap();
        let s2 = kp.sign_ssh(b"hedged").unwrap();
        assert_ne!(s1, s2);
        pk.verify_ssh_signature(b"hedged", &s1).unwrap();
        pk.verify_ssh_signature(b"hedged", &s2).unwrap();
    }
    let id = DeviceIdentityKeyPair::from_seeds([0x11; 32], [0x22; 48]).unwrap();
    let pk = id.public_key().unwrap();
    let s1 = id.sign(b"identity").unwrap();
    let s2 = id.sign(b"identity").unwrap();
    assert_ne!(s1, s2);
    pk.verify(b"identity", &s1).unwrap();
    pk.verify(b"identity", &s2).unwrap();
}

#[test]
fn ssh_request_bounds_and_error_sanitization() {
    use passhkey_crypto::ssh_request::{
        MAX_NAMESPACE_BYTES, MAX_SESSION_BIND_BYTES, MAX_SESSION_ID_BYTES, MAX_USERNAME_BYTES,
    };

    let user_kp = SoftwareKeyPair::generate(SshKeyAlgorithm::Ed25519).unwrap();
    let user_pk = user_kp.public_key().unwrap();

    // session_id length 1..=128 in userauth and session-bind.
    assert!(parse_sign_payload(&build_userauth_payload(&[], &user_pk, None)).is_err());
    assert!(parse_sign_payload(&build_userauth_payload(&[1], &user_pk, None)).is_ok());
    assert!(
        parse_sign_payload(&build_userauth_payload(
            &[1; MAX_SESSION_ID_BYTES],
            &user_pk,
            None
        ))
        .is_ok()
    );
    assert!(
        parse_sign_payload(&build_userauth_payload(
            &[1; MAX_SESSION_ID_BYTES + 1],
            &user_pk,
            None
        ))
        .is_err()
    );

    let make_bind = |sid: &[u8], sig: &[u8]| {
        let mut w = SshWriter::new();
        w.write_bytes(&user_pk.to_ssh_blob());
        w.write_bytes(sid);
        w.write_bytes(sig);
        w.write_bool(false);
        w.into_bytes()
    };
    assert!(parse_session_bind_extension(&make_bind(&[], b"sig")).is_err());
    let max_sid = vec![0xaa; MAX_SESSION_ID_BYTES];
    let max_sig = user_kp.sign_ssh(&max_sid).unwrap();
    let proof = parse_session_bind_extension(&make_bind(&max_sid, &max_sig)).unwrap();
    verify_session_bind(&proof, &max_sid, None).unwrap();
    let too_long_sid = vec![0xaa; MAX_SESSION_ID_BYTES + 1];
    assert!(parse_session_bind_extension(&make_bind(&too_long_sid, b"sig")).is_err());
    let oversized_proof = SessionBindProof {
        host_key_blob: user_pk.to_ssh_blob(),
        signature_blob: user_kp.sign_ssh(&too_long_sid).unwrap(),
        session_id: too_long_sid.clone(),
        is_forwarding_reported: false,
    };
    assert!(verify_session_bind(&oversized_proof, &too_long_sid, None).is_err());
    assert!(
        parse_session_bind_extension(&make_bind(&[1; 32], &vec![0u8; MAX_SESSION_BIND_BYTES]))
            .is_err()
    );

    // Largest supported host key (ssh-mldsa87-p384) fits comfortably inside MAX_SESSION_BIND_BYTES.
    let pq_host = SoftwareKeyPair::generate(SshKeyAlgorithm::MlDsa87P384).unwrap();
    let pq_sig = pq_host.sign_ssh(&max_sid).unwrap();
    let mut pq_bind = SshWriter::new();
    pq_bind.write_bytes(&pq_host.public_key().unwrap().to_ssh_blob());
    pq_bind.write_bytes(&max_sid);
    pq_bind.write_bytes(&pq_sig);
    pq_bind.write_bool(true);
    let parsed_pq = parse_session_bind_extension(&pq_bind.into_bytes()).unwrap();
    verify_session_bind(&parsed_pq, &max_sid, None).unwrap();

    // username and namespace caps.
    let make_userauth = |user: &str, service: &str, method: &str| {
        let mut w = SshWriter::new();
        w.write_bytes(&[1; 32]);
        w.write_u8(50);
        w.write_str(user);
        w.write_str(service);
        w.write_str(method);
        w.write_bool(true);
        w.write_str("ssh-ed25519");
        w.write_bytes(&user_pk.to_ssh_blob());
        w.into_bytes()
    };
    assert!(
        parse_sign_payload(&make_userauth(
            &"a".repeat(MAX_USERNAME_BYTES),
            "ssh-connection",
            "publickey"
        ))
        .is_ok()
    );
    assert!(
        parse_sign_payload(&make_userauth(
            &"a".repeat(MAX_USERNAME_BYTES + 1),
            "ssh-connection",
            "publickey"
        ))
        .is_err()
    );
    assert!(
        parse_sign_payload(&build_sshsig_to_be_signed(
            &"n".repeat(MAX_NAMESPACE_BYTES),
            b"m"
        ))
        .is_ok()
    );
    assert!(
        parse_sign_payload(&build_sshsig_to_be_signed(
            &"n".repeat(MAX_NAMESPACE_BYTES + 1),
            b"m"
        ))
        .is_err()
    );

    // Peer-supplied strings echoed in errors are escaped and bounded.
    let hostile = format!("\x1b]52;c;AAAA\x07\r\n\u{202e}{}", "\x01".repeat(4096));
    let mut bad_hash = SshWriter::new();
    bad_hash.write_raw(b"SSHSIG");
    bad_hash.write_str("git");
    bad_hash.write_bytes(b"");
    bad_hash.write_str(&hostile);
    bad_hash.write_bytes(&[0; 32]);

    let mut bad_alg_blob = SshWriter::new();
    bad_alg_blob.write_str(&hostile);

    let mut bad_curve_blob = SshWriter::new();
    bad_curve_blob.write_str("ecdsa-sha2-nistp384");
    bad_curve_blob.write_str(&hostile);

    let mut bad_sig_blob = SshWriter::new();
    bad_sig_blob.write_str(&hostile);
    bad_sig_blob.write_bytes(&[0; 64]);

    let errors = [
        parse_sign_payload(&make_userauth("alice", &hostile, "publickey"))
            .unwrap_err()
            .to_string(),
        parse_sign_payload(&make_userauth("alice", "ssh-connection", &hostile))
            .unwrap_err()
            .to_string(),
        parse_sign_payload(&bad_hash.into_bytes())
            .unwrap_err()
            .to_string(),
        SshPublicKey::from_ssh_blob(&bad_alg_blob.into_bytes())
            .unwrap_err()
            .to_string(),
        SshPublicKey::from_ssh_blob(&bad_curve_blob.into_bytes())
            .unwrap_err()
            .to_string(),
        user_pk
            .verify_ssh_signature(b"m", &bad_sig_blob.into_bytes())
            .unwrap_err()
            .to_string(),
        SshKeyAlgorithm::from_ssh_name(&hostile)
            .unwrap_err()
            .to_string(),
    ];
    for msg in errors {
        assert!(msg.len() < 200, "error too long ({}): {msg}", msg.len());
        assert!(
            msg.chars().all(|c| c.is_ascii_graphic() || c == ' '),
            "unsanitized char in error: {msg:?}"
        );
        assert!(msg.contains("..."), "expected truncation marker: {msg}");
    }
}
