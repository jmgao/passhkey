//! Android KeyMint IKeyMintDevice::importWrappedKey wire format. The KeyDescription
//! is authenticated as the exact DER AAD. WrappedKeyEntry uses an all-zero mask.
#[cfg(test)]
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use anyhow::{Result, bail, ensure};
use openssl::{
    md::Md,
    pkey::{PKey, Public},
    pkey_ctx::PkeyCtx,
    rsa::Padding,
};
use passhkey_crypto::{
    keys::{SshKeyAlgorithm, SshPublicKey},
    random_bytes,
};
use passhkey_protocol::key_import::{hybrid_aes_key_description_der, signing_key_description_der};
use rsa::pkcs8::EncodePrivateKey;
use ssh_key::{EcdsaCurve, private::KeypairData};
use zeroize::Zeroizing;

type PublicKey = PKey<Public>;

fn ed25519_pkcs8(seed: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(48));
    bytes.extend_from_slice(&[
        0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
    ]);
    bytes.extend_from_slice(seed);
    bytes
}

/// Desktop-only representation: PKCS#8 for the signing key, prefixed by the
/// 32-byte ML-DSA seed for composite identities. Never send this buffer as a unit.
pub(super) fn material(key: &ssh_key::PrivateKey) -> Result<Zeroizing<Vec<u8>>> {
    match key.key_data() {
        KeypairData::Ed25519(pair) => Ok(ed25519_pkcs8(pair.private().as_ref())),
        KeypairData::Ecdsa(pair) if pair.curve() == EcdsaCurve::NistP384 => Ok(Zeroizing::new(
            p384::SecretKey::from_slice(pair.private_key_bytes())?
                .to_pkcs8_der()?
                .as_bytes()
                .to_vec(),
        )),
        KeypairData::Rsa(pair) => Ok(Zeroizing::new(
            rsa::PrivateKey::try_from(pair)?
                .to_pkcs8_der()?
                .as_bytes()
                .to_vec(),
        )),
        KeypairData::MlDsa44Ed25519(pair) => {
            let mut out = Zeroizing::new(Vec::with_capacity(32 + 48));
            out.extend_from_slice(pair.private().mldsa().as_slice());
            out.extend_from_slice(&ed25519_pkcs8(pair.private().ed25519().as_ref()));
            Ok(out)
        }
        KeypairData::MlDsa87P384(pair) => {
            let der = pair.private().p384().to_pkcs8_der()?;
            let mut out = Zeroizing::new(Vec::with_capacity(32 + der.as_bytes().len()));
            out.extend_from_slice(pair.private().mldsa().as_slice());
            out.extend_from_slice(der.as_bytes());
            Ok(out)
        }
        _ => bail!("unsupported import algorithm"),
    }
}

fn encrypt(key: &[u8; 32], iv: &[u8; 12], bytes: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    passhkey_crypto::aead::seal(key, iv, bytes, aad)
        .map_err(|_| anyhow::anyhow!("AES-GCM encryption failed"))
}

pub(super) fn wrap(
    pk: &SshPublicKey,
    private: &[u8],
    recipient: &PublicKey,
    grant: &[u8; 16],
    invalidate_on_biometric_enrollment: bool,
) -> Result<passhkey_protocol::types::KeyImportRequest> {
    use passhkey_protocol::types::KeyImportRequest;
    if recipient.bits() < 2048 {
        ensure!(
            recipient.bits() == 1024 && pk.signing_algorithm()? == SshKeyAlgorithm::Rsa4096,
            "RSA-1024 staging is only permitted for RSA-4096 imports"
        );
    }
    if let Some(classical) = pk.hybrid_classical() {
        let (seed, pkcs8) = private
            .split_at_checked(32)
            .ok_or_else(|| anyhow::anyhow!("missing ML-DSA seed"))?;
        ensure!(!pkcs8.is_empty(), "missing classical signing key");
        let seal = Zeroizing::new(random_bytes::<32>()?);
        let nonce = random_bytes::<12>()?;
        let aad = format!(
            "passhkey-split-hybrid-v1:{}:{}",
            hex::encode(grant),
            pk.fingerprint_sha256()
        );
        let mut sealed_seed = nonce.to_vec();
        sealed_seed.extend(encrypt(&seal, &nonce, seed, aad.as_bytes())?);
        Ok(KeyImportRequest::InstallSplitHybrid {
            grant: *grant,
            signing_wrapper: secure_wrapper(
                &signing_key_description_der(&classical, invalidate_on_biometric_enrollment)?,
                pkcs8,
                recipient,
            )?,
            aes_wrapper: secure_wrapper(
                &hybrid_aes_key_description_der(invalidate_on_biometric_enrollment),
                &seal[..],
                recipient,
            )?,
            sealed_seed,
        })
    } else {
        Ok(KeyImportRequest::InstallWrapped {
            grant: *grant,
            wrapper: secure_wrapper(
                &signing_key_description_der(pk, invalidate_on_biometric_enrollment)?,
                private,
                recipient,
            )?,
        })
    }
}

// SecureKeyWrapper uses OAEP with SHA-256 but MGF1 with SHA-1.
fn wrap_transport_key(recipient: &PublicKey, key: &[u8; 32]) -> Result<Vec<u8>> {
    let mut ctx = PkeyCtx::new(recipient)?;
    ctx.encrypt_init()?;
    ctx.set_rsa_padding(Padding::PKCS1_OAEP)?;
    ctx.set_rsa_oaep_md(Md::sha256())?;
    ctx.set_rsa_mgf1_md(Md::sha1())?;
    let mut out = vec![0; recipient.size()];
    ensure!(
        ctx.encrypt(key, Some(&mut out))? == out.len(),
        "RSA transport key encryption failed"
    );
    Ok(out)
}

fn secure_wrapper(desc: &[u8], material: &[u8], recipient: &PublicKey) -> Result<Vec<u8>> {
    let transport = Zeroizing::new(random_bytes::<32>()?);
    let encrypted_transport = wrap_transport_key(recipient, &transport)?;
    let iv = random_bytes::<12>()?;
    let ciphertext = encrypt(&transport, &iv, material, desc)?;
    let (encrypted, tag) = ciphertext.split_at(ciphertext.len() - 16);
    Ok(yasna::construct_der(|w| {
        w.write_sequence(|s| {
            s.next().write_u64(0);
            s.next().write_bytes(&encrypted_transport);
            s.next().write_bytes(&iv);
            s.next().write_der(desc);
            s.next().write_bytes(encrypted);
            s.next().write_bytes(tag);
        })
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use passhkey_protocol::key_import::{validate_hybrid_aes_wrapper, validate_signing_wrapper};
    use rsa::{
        Oaep,
        pkcs8::{DecodePrivateKey, EncodePublicKey},
    };
    use ssh_key::{Algorithm, PrivateKey, private::RsaKeypair, rand_core::UnwrapErr};

    #[test]
    fn secure_key_wrapper_roundtrip_for_all_six_types() {
        let mut rng = UnwrapErr(getrandom::SysRng);
        let recipient = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
        let small = rsa::PrivateKey::new(&mut rng, 1024).unwrap();
        let public_key = |key: &rsa::PrivateKey| {
            PKey::public_key_from_der(key.to_public_key().to_public_key_der().unwrap().as_bytes())
                .unwrap()
        };
        let public = public_key(&recipient);
        let small_public = public_key(&small);
        let grant = [1u8; 16];
        let keys = [
            PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap(),
            PrivateKey::random(
                &mut rng,
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP384,
                },
            )
            .unwrap(),
            PrivateKey::random(&mut rng, Algorithm::MlDsa44Ed25519).unwrap(),
            PrivateKey::random(&mut rng, Algorithm::MlDsa87P384).unwrap(),
            PrivateKey::new(
                KeypairData::Rsa(RsaKeypair::random(&mut rng, 3072).unwrap()),
                "",
            )
            .unwrap(),
            PrivateKey::new(
                KeypairData::Rsa(RsaKeypair::random(&mut rng, 4096).unwrap()),
                "",
            )
            .unwrap(),
        ];
        for (key, invalidate) in keys.iter().flat_map(|key| [(key, true), (key, false)]) {
            let pk = passhkey_crypto::openssh::imported_public(key).unwrap();
            let private = material(key).unwrap();
            let operation = wrap(&pk, &private, &public, &grant, invalidate).unwrap();
            use passhkey_protocol::types::KeyImportRequest::*;
            let (der, sealed) = match operation {
                InstallWrapped { wrapper, .. } => {
                    assert!(pk.hybrid_classical().is_none());
                    validate_signing_wrapper(&wrapper, &pk, invalidate).unwrap();
                    (wrapper, None)
                }
                InstallSplitHybrid {
                    signing_wrapper,
                    aes_wrapper,
                    sealed_seed,
                    ..
                } => {
                    let classical = pk.hybrid_classical().unwrap();
                    validate_signing_wrapper(&signing_wrapper, &classical, invalidate).unwrap();
                    validate_hybrid_aes_wrapper(&aes_wrapper, invalidate).unwrap();
                    (signing_wrapper, Some((aes_wrapper, sealed_seed)))
                }
                _ => panic!("unexpected operation"),
            };
            let open = |der: &[u8], recipient: &rsa::PrivateKey, transport_len: usize| {
                let (version, wrapped, iv, aad, mut ct, tag) = yasna::parse_der(der, |r| {
                    r.read_sequence(|s| {
                        Ok((
                            s.next().read_u64()?,
                            s.next().read_bytes()?,
                            s.next().read_bytes()?,
                            s.next().read_der()?,
                            s.next().read_bytes()?,
                            s.next().read_bytes()?,
                        ))
                    })
                })
                .unwrap();
                assert_eq!(version, 0);
                assert_eq!(wrapped.len(), transport_len);
                assert_eq!(tag.len(), 16);
                let transport = recipient
                    .decrypt(
                        Oaep::<sha2::Sha256, sha1::Sha1>::new_with_mgf_hash(),
                        &wrapped,
                    )
                    .unwrap();
                ct.extend(tag);
                let cipher = Aes256Gcm::new_from_slice(&transport).unwrap();
                let iv: [u8; 12] = iv.try_into().unwrap();
                assert!(
                    cipher
                        .decrypt(
                            &iv.into(),
                            Payload {
                                msg: &ct,
                                aad: b"other auth policy"
                            }
                        )
                        .is_err()
                );
                let installed = cipher
                    .decrypt(
                        &iv.into(),
                        Payload {
                            msg: &ct,
                            aad: &aad,
                        },
                    )
                    .unwrap();
                (installed, aad)
            };
            let (installed, signing_desc) = open(&der, &recipient, 256);
            let sid = if invalidate { 2 } else { 1 };
            let auth = format!("bf8376030201{sid:02x}bf837803020102");
            assert!(hex::encode(&signing_desc).ends_with(&auth));
            let alg = pk.signing_algorithm().unwrap();
            let fallback = wrap(&pk, &private, &small_public, &grant, invalidate);
            if alg == SshKeyAlgorithm::Rsa4096 {
                let InstallWrapped { wrapper, .. } = fallback.unwrap() else {
                    panic!("expected a single signing wrapper");
                };
                let (key, desc) = open(&wrapper, &small, 128);
                assert_eq!(key, private.as_slice());
                assert_eq!(desc, signing_desc);
            } else {
                assert!(fallback.is_err(), "{alg:?}");
            }
            if let Some((aes, sealed)) = sealed {
                assert_eq!(
                    signing_desc,
                    signing_key_description_der(&pk.hybrid_classical().unwrap(), invalidate)
                        .unwrap()
                );
                let (seal, aes_desc) = open(&aes, &recipient, 256);
                assert_eq!(seal.len(), 32);
                assert_eq!(aes_desc, hybrid_aes_key_description_der(invalidate));
                assert!(hex::encode(aes_desc).ends_with(&format!("{auth}bf837903020105"))); // AUTH_TIMEOUT = 5
                assert_eq!(sealed.len(), 60);
                let cipher = Aes256Gcm::new_from_slice(&seal).unwrap();
                let nonce: [u8; 12] = sealed[..12].try_into().unwrap();
                let aad = format!(
                    "passhkey-split-hybrid-v1:{}:{}",
                    hex::encode(grant),
                    pk.fingerprint_sha256()
                );
                assert!(
                    cipher
                        .decrypt(
                            &nonce.into(),
                            Payload {
                                msg: &sealed[12..],
                                aad: b"different approved key"
                            }
                        )
                        .is_err()
                );
                let seed = cipher
                    .decrypt(
                        &nonce.into(),
                        Payload {
                            msg: &sealed[12..],
                            aad: aad.as_bytes(),
                        },
                    )
                    .unwrap();
                assert_eq!(seed, &private[..32]);
                assert_eq!(installed, &private[32..]);
                let pair = match alg {
                    SshKeyAlgorithm::MlDsa44Ed25519 => {
                        passhkey_crypto::keys::SoftwareKeyPair::MlDsa44Ed25519 {
                            mldsa44_seed: seed.try_into().unwrap(),
                            ed25519_seed: installed[16..].try_into().unwrap(),
                        }
                    }
                    SshKeyAlgorithm::MlDsa87P384 => {
                        passhkey_crypto::keys::SoftwareKeyPair::MlDsa87P384 {
                            mldsa87_seed: seed.try_into().unwrap(),
                            p384_scalar_be: p384::SecretKey::from_pkcs8_der(&installed)
                                .unwrap()
                                .to_bytes()
                                .into(),
                        }
                    }
                    _ => unreachable!(),
                };
                assert_eq!(pair.public_key().unwrap(), pk);
            } else {
                assert_eq!(installed, private.as_slice());
                if matches!(alg, SshKeyAlgorithm::Rsa3072 | SshKeyAlgorithm::Rsa4096) {
                    rsa::PrivateKey::from_pkcs8_der(&installed).unwrap();
                }
                if alg == SshKeyAlgorithm::EcdsaP384 {
                    p384::SecretKey::from_pkcs8_der(&installed).unwrap();
                }
            }
        }

        // Verify positive DER sign-padding for a u64::MAX RSA public exponent (matches SecureKeyWrapper.kt).
        let mut n = vec![0x80; 384];
        n[383] = 1;
        let max_exp_pk = SshPublicKey::Rsa {
            e: u64::MAX.to_be_bytes().to_vec(),
            n,
        };
        let desc_hex = hex::encode(signing_key_description_der(&max_exp_pk, true).unwrap());
        assert!(
            desc_hex.contains("bf81480b020900ffffffffffffffff"),
            "{desc_hex}"
        );
    }
}
