//! Native AES-256-GCM for Android activity snapshots and import wrappers.
//! Both formats store ciphertext followed by the full 16-byte tag.
use crate::{CryptoError, Result};
use openssl::{cipher::Cipher, cipher_ctx::CipherCtx};
use zeroize::Zeroizing;

const TAG: usize = 16;

fn check_lengths(data: usize, aad: usize) -> Result<()> {
    // EVP_CipherUpdate takes C int lengths; the Rust bindings panic on overflow.
    if data > i32::MAX as usize || aad > i32::MAX as usize {
        return Err(CryptoError::Aead);
    }
    Ok(())
}

pub fn seal(key: &[u8; 32], nonce: &[u8; 12], msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    check_lengths(msg.len(), aad.len())?;
    let err = |_| CryptoError::Aead;
    let mut ctx = CipherCtx::new().map_err(err)?;
    ctx.encrypt_init(Some(Cipher::aes_256_gcm()), Some(key), Some(nonce))
        .map_err(err)?;
    ctx.cipher_update(aad, None).map_err(err)?;
    let mut out = vec![0; msg.len() + TAG];
    let (data, tag) = out.split_at_mut(msg.len());
    // GCM writes exactly one output byte per input byte and no final block.
    if ctx.cipher_update(msg, Some(data)).map_err(err)? != msg.len()
        || ctx.cipher_final(&mut []).map_err(err)? != 0
    {
        return Err(CryptoError::Aead);
    }
    ctx.tag(tag).map_err(err)?;
    Ok(out)
}

pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: Vec<u8>,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(ciphertext);
    let len = out.len().checked_sub(TAG).ok_or(CryptoError::Aead)?;
    check_lengths(len, aad.len())?;
    let err = |_| CryptoError::Aead;
    let mut ctx = CipherCtx::new().map_err(err)?;
    ctx.decrypt_init(Some(Cipher::aes_256_gcm()), Some(key), Some(nonce))
        .map_err(err)?;
    ctx.cipher_update(aad, None).map_err(err)?;
    let (data, tag) = out.split_at_mut(len);
    ctx.set_tag(tag).map_err(err)?;
    // Keep the in-place plaintext in the zeroizing buffer until final verifies the tag.
    if ctx.cipher_update_inplace(data, len).map_err(err)? != len
        || ctx.cipher_final(&mut []).map_err(err)? != 0
    {
        return Err(CryptoError::Aead);
    }
    out.truncate(len);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gcm_known_answer_and_authentication() {
        let key = &[0; 32];
        let iv = &[0; 12];
        let sealed = seal(key, iv, &[0; 16], &[]).unwrap();
        assert_eq!(
            hex::encode(&sealed),
            "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
        );
        assert_eq!(
            open(key, iv, sealed.clone(), &[]).unwrap().as_slice(),
            &[0; 16]
        );
        assert!(open(key, iv, sealed, b"changed").is_err());
        assert!(open(key, iv, vec![0; 15], &[]).is_err());
    }

    #[test]
    fn gcm_authenticates_aad_and_full_tag_with_empty_or_partial_blocks() {
        let key = &[1; 32];
        let aad = b"activity snapshot";
        for (iv, msg) in [([2; 12], [].as_slice()), ([3; 12], b"partial block")] {
            let mut sealed = seal(key, &iv, msg, aad).unwrap();
            assert_eq!(sealed.len(), msg.len() + TAG);
            assert_eq!(open(key, &iv, sealed.clone(), aad).unwrap().as_slice(), msg);
            assert!(open(key, &iv, sealed.clone(), b"wrong AAD").is_err());
            *sealed.last_mut().unwrap() ^= 1;
            assert!(open(key, &iv, sealed, aad).is_err());
        }
    }
}
