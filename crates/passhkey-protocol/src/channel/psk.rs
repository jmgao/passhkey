//! OpenSSL's TLS 1.3 external PSK API takes an SSL_SESSION *template*. No
//! session is ever serialized, resumed from a ticket or shared across channels.
use anyhow::{Result, ensure};
use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::{
    ex_data::Index,
    md::Md,
    pkey::Id as KeyId,
    pkey_ctx::PkeyCtx,
    ssl::{Ssl, SslRef, SslSession},
};
use openssl_sys as ffi;
use std::{ffi::c_int, sync::OnceLock};
use zeroize::Zeroizing;

// RFC 8446 external PSKs ("ext binder"), not RFC 9258 imported PSKs.
// RFC 5869 info = fixed domain || 16-byte public channel ID || context.
// Operational channels bind ALPN, mode, HELLO handle, and timestamp in context;
// pairing binds ALPN; QR rendezvous binds the room commitment.
fn derive(key: &[u8], id: &super::Id, context: &[u8]) -> Result<Zeroizing<[u8; 48]>> {
    hkdf(key, &[b"passhkey/1/tls13-external-psk\0", id, context])
}

pub(crate) fn hkdf<const N: usize>(key: &[u8], info: &[&[u8]]) -> Result<Zeroizing<[u8; N]>> {
    ensure!(key.iter().any(|&x| x != 0), "missing TLS PSK");
    let mut hkdf = PkeyCtx::new_id(KeyId::HKDF)?;
    hkdf.derive_init()?;
    hkdf.set_hkdf_md(Md::sha384())?;
    hkdf.set_hkdf_key(key)?;
    for part in info {
        hkdf.add_hkdf_info(part)?;
    }
    let mut secret = Zeroizing::new([0u8; N]);
    ensure!(hkdf.derive(Some(&mut *secret))? == secret.len());
    Ok(secret)
}

// rust-openssl's set_psk_* wrappers use the legacy TLS 1.2 callback ABI,
// which cannot select the required SHA384 binder. These are public libssl APIs.
type Client = unsafe extern "C" fn(
    *mut ffi::SSL,
    *const ffi::EVP_MD,
    *mut *const u8,
    *mut usize,
    *mut *mut ffi::SSL_SESSION,
) -> c_int;
type Server =
    unsafe extern "C" fn(*mut ffi::SSL, *const u8, usize, *mut *mut ffi::SSL_SESSION) -> c_int;
unsafe extern "C" {
    fn SSL_set_psk_use_session_callback(ssl: *mut ffi::SSL, cb: Client);
    fn SSL_set_psk_find_session_callback(ssl: *mut ffi::SSL, cb: Server);
    fn SSL_CIPHER_find(ssl: *mut ffi::SSL, id: *const u8) -> *const ffi::SSL_CIPHER;
    fn SSL_SESSION_new() -> *mut ffi::SSL_SESSION;
    fn SSL_SESSION_set_protocol_version(s: *mut ffi::SSL_SESSION, version: c_int) -> c_int;
    fn SSL_SESSION_set_cipher(s: *mut ffi::SSL_SESSION, cipher: *const ffi::SSL_CIPHER) -> c_int;
    fn SSL_SESSION_set1_master_key(s: *mut ffi::SSL_SESSION, key: *const u8, len: usize) -> c_int;
}
struct Credential {
    identity: super::Id,
    template: SslSession,
}
static INDEX: OnceLock<Index<Ssl, Credential>> = OnceLock::new();

pub(super) fn install(
    ssl: &mut Ssl,
    server: bool,
    key: &[u8],
    id: &super::Id,
    context: &[u8],
) -> Result<()> {
    let secret = derive(key, id, context)?;
    if INDEX.get().is_none() {
        let _ = INDEX.set(Ssl::new_ex_index()?);
    }
    // SAFETY: SSL owns its ex_data for the entire callback lifetime. Adopt
    // the new session immediately; set1 copies the secret before it is wiped.
    unsafe {
        let cipher = SSL_CIPHER_find(ssl.as_ptr(), [0x13, 0x02].as_ptr());
        ensure!(!cipher.is_null(), "missing TLS_AES_256_GCM_SHA384");
        let ptr = SSL_SESSION_new();
        ensure!(!ptr.is_null(), "allocating external PSK session");
        let template = SslSession::from_ptr(ptr);
        ensure!(
            SSL_SESSION_set_protocol_version(ptr, 0x0304) == 1
                && SSL_SESSION_set_cipher(ptr, cipher) == 1
                && SSL_SESSION_set1_master_key(ptr, secret.as_ptr(), secret.len()) == 1,
            "configuring external PSK"
        );
        ssl.set_ex_data(
            *INDEX.get().unwrap(),
            Credential {
                identity: *id,
                template,
            },
        );
        if server {
            SSL_set_psk_find_session_callback(ssl.as_ptr(), find);
        } else {
            SSL_set_psk_use_session_callback(ssl.as_ptr(), offer);
        }
    }
    Ok(())
}

// SAFETY: OpenSSL supplies a live SSL and writable out parameters. The
// identity is borrowed from that SSL. Each successful callback transfers
// exactly one new session reference to OpenSSL. No unwinding across C.
unsafe extern "C" fn offer(
    ssl: *mut ffi::SSL,
    _md: *const ffi::EVP_MD,
    id: *mut *const u8,
    len: *mut usize,
    out: *mut *mut ffi::SSL_SESSION,
) -> c_int {
    unsafe {
        let Some(c) = INDEX.get().and_then(|i| SslRef::from_ptr(ssl).ex_data(*i)) else {
            return 0;
        };
        if ffi::SSL_SESSION_up_ref(c.template.as_ptr()) != 1 {
            return 0;
        }
        *id = c.identity.as_ptr();
        *len = c.identity.len();
        *out = c.template.as_ptr();
    }
    1
}
unsafe extern "C" fn find(
    ssl: *mut ffi::SSL,
    id: *const u8,
    len: usize,
    out: *mut *mut ffi::SSL_SESSION,
) -> c_int {
    unsafe {
        let Some(c) = INDEX.get().and_then(|i| SslRef::from_ptr(ssl).ex_data(*i)) else {
            return 0;
        };
        if id.is_null()
            || len != c.identity.len()
            || std::slice::from_raw_parts(id, len) != c.identity
            || ffi::SSL_SESSION_up_ref(c.template.as_ptr()) != 1
        {
            return 0;
        }
        *out = c.template.as_ptr();
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_psk_known_answer() -> Result<()> {
        // Independent RFC 5869 HMAC-SHA384 calculation, one expand block.
        let key: [u8; 48] = std::array::from_fn(|i| i as u8);
        let id = std::array::from_fn(|i| i as u8);
        let derived = derive(&key, &id, b"passhkey/1")?;
        assert_eq!(
            hex::encode(&derived[..]),
            "94bebf6090964ad6056bf24e930d5039389a4106b42a52ad32f4b0ff22e0b456a1dfcbd8afee9c0c833da3a64e623fdb"
        );
        assert_ne!(derived, derive(&key, &id, b"passhkey/pair/1")?);
        Ok(())
    }
}
