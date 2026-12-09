//! TLS 1.3 over complete, ordered flights. No sockets, early data or live state serialization.
use super::{Id, PairingPsk};
use anyhow::{Context, Result, bail, ensure};
use foreign_types::ForeignTypeRef;
use openssl::ssl::{
    AlpnError, Error as SslError, ErrorCode, Ssl, SslContextBuilder, SslMethod, SslOptions,
    SslSessionCacheMode, SslStream, SslVerifyMode, SslVersion, select_next_proto,
};
use openssl_sys as ffi;
use std::{
    collections::VecDeque,
    io::{self, Read, Write},
};
use zeroize::Zeroizing;

#[derive(Default)]
struct Pipe {
    input: VecDeque<u8>,
    output: Vec<u8>,
}
impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.input.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.input.read(buf)
    }
}
impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Not exposed by openssl-sys.
const SSL_KEY_UPDATE_NONE: std::ffi::c_int = -1;
unsafe extern "C" {
    fn SSL_get_key_update_type(ssl: *const ffi::SSL) -> std::ffi::c_int;
}

const ALPN: &[u8] = b"\x0apasshkey/1";
const ALPN_IMPORT: &[u8] = b"\x11passhkey/import/1";
pub(crate) struct Tls {
    alpn: &'static [u8],
    hybrid: bool,
    stream: SslStream<Pipe>,
    server: bool,
}
impl Tls {
    /// Bind the derived external PSK (and therefore the TLS 1.3 binder) to the
    /// channel mode/ALPN, `HELLO` reply handle, and Unix timestamp.
    pub fn new(
        psk: &PairingPsk,
        id: &Id,
        handle: &Id,
        timestamp: u64,
        hybrid: bool,
        server: bool,
    ) -> Result<Self> {
        let alpn = if hybrid { ALPN_IMPORT } else { ALPN };
        let mut context = Vec::with_capacity(alpn.len() + 1 + 16 + 8);
        context.extend_from_slice(&alpn[1..]);
        context.push(0);
        context.push(super::mode_byte(hybrid));
        context.extend_from_slice(handle);
        context.extend_from_slice(&timestamp.to_le_bytes());
        Self::with_psk(psk.as_bytes(), id, server, alpn, &context, hybrid)
    }

    #[cfg(feature = "relay")]
    pub(crate) fn rendezvous(
        target: &crate::wake::Target,
        attempt: &Id,
        server: bool,
    ) -> Result<Self> {
        use sha2::{Digest, Sha256};
        // Bind the PSK to the room without putting the bearer in ClientHello.
        let context = Sha256::new()
            .chain_update(b"passhkey/qr/1\0")
            .chain_update(target.channel)
            .finalize();
        Self::with_psk(
            &target.key,
            attempt,
            server,
            b"\x0bpasshkey/qr",
            &context,
            false,
        )
    }

    pub(crate) fn pairing(seed: &[u8; 32], channel: &Id, server: bool) -> Result<Self> {
        Self::with_psk(
            seed,
            channel,
            server,
            b"\x0fpasshkey/pair/1",
            b"passhkey/pair/1",
            true,
        )
    }

    pub(crate) fn export<const N: usize>(
        &self,
        label: &str,
        context: &[u8],
    ) -> Result<Zeroizing<[u8; N]>> {
        let mut out = Zeroizing::new([0; N]);
        self.stream
            .ssl()
            .export_keying_material(&mut *out, label, Some(context))?;
        Ok(out)
    }

    fn with_psk(
        key: &[u8],
        id: &Id,
        server: bool,
        alpn: &'static [u8],
        context: &[u8],
        hybrid: bool,
    ) -> Result<Self> {
        let mut ctx = SslContextBuilder::new(SslMethod::tls())?;
        ctx.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        ctx.set_max_proto_version(Some(SslVersion::TLS1_3))?;
        ctx.set_groups_list(if hybrid {
            "SecP384r1MLKEM1024"
        } else {
            "P-384"
        })?;
        ctx.set_ciphersuites("TLS_AES_256_GCM_SHA384")?;
        ctx.set_num_tickets(0)?;
        ctx.set_max_early_data(0)?;
        ctx.set_options(SslOptions::NO_TICKET);
        // A TLS server ignoring the external PSK must never authenticate by certificate.
        if !server {
            ctx.set_verify_callback(SslVerifyMode::PEER, |_, _| false);
        }
        ctx.set_session_cache_mode(SslSessionCacheMode::OFF);
        if server {
            ctx.set_alpn_select_callback(move |_, offered| {
                select_next_proto(alpn, offered).ok_or(AlpnError::ALERT_FATAL)
            });
        } else {
            ctx.set_alpn_protos(alpn)?;
        }

        let mut ssl = Ssl::new(&ctx.build())?;
        super::psk::install(&mut ssl, server, key, id, context)?;
        Ok(Self {
            hybrid,
            stream: SslStream::new(ssl, Pipe::default())?,
            server,
            alpn,
        })
    }
    fn step(&mut self) -> Result<(), SslError> {
        if self.server {
            self.stream.accept()
        } else {
            self.stream.connect()
        }
    }
    pub fn start(&mut self) -> Result<Vec<u8>> {
        match self.step() {
            Err(e) if e.code() == ErrorCode::WANT_READ => (),
            Err(e) => return Err(e.into()),
            Ok(()) => bail!("premature TLS handshake completion"),
        }
        if self.server {
            // WANT_READ with output can also mean HelloRetryRequest. A server
            // flight must prove PSK selection and include our Finished.
            let ssl = self.stream.ssl();
            ensure!(
                ssl.session_reused() && ssl.finished(&mut []) != 0,
                "expected PSK-authenticated server flight"
            );
        }
        self.take()
    }
    pub fn finish(&mut self) -> Result<()> {
        self.step()?;
        let ssl = self.stream.ssl();
        ensure!(
            ssl.selected_alpn_protocol() == Some(&self.alpn[1..]),
            "wrong ALPN"
        );
        // OpenSSL marks external PSK handshakes as reused. There are no stored
        // sessions or tickets, and PSK-only key exchange is not permitted.
        ensure!(ssl.session_reused(), "external PSK not selected");
        // SAFETY: the group name is a borrowed NUL-terminated string on this live SSL.
        let group = unsafe {
            let name = ffi::SSL_get0_group_name(ssl.as_ptr());
            ensure!(!name.is_null(), "TLS did not negotiate an ephemeral group");
            std::ffi::CStr::from_ptr(name).to_bytes()
        };
        ensure!(
            if self.hybrid {
                group == b"SecP384r1MLKEM1024"
            } else {
                matches!(group, b"secp384r1" | b"P-384")
            },
            "unexpected TLS group: {}",
            String::from_utf8_lossy(group)
        );
        ensure!(
            ssl.current_cipher()
                .is_some_and(|c| c.name() == "TLS_AES_256_GCM_SHA384"),
            "unexpected TLS cipher"
        );
        // Client Finished stays queued until take() or the first send().
        // Server Finished has already gone out; no ticket should be pending.
        Ok(())
    }
    pub fn input(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(self.stream.get_ref().input.is_empty());
        let mut records = bytes;
        while !records.is_empty() {
            ensure!(records.len() >= 5, "truncated TLS header");
            let length = u16::from_be_bytes(records[3..5].try_into()?) as usize;
            records = records.get(5 + length..).context("truncated TLS record")?;
        }
        self.stream.get_mut().input.extend(bytes);
        Ok(())
    }
    pub fn take(&mut self) -> Result<Vec<u8>> {
        let bytes = std::mem::take(&mut self.stream.get_mut().output);
        ensure!(
            !bytes.is_empty() && bytes.len() <= super::MAX_FLIGHT,
            "invalid TLS output size"
        );
        Ok(bytes)
    }
    pub fn send(&mut self, body: &[u8]) -> Result<Vec<u8>> {
        ensure!(body.len() <= super::MAX_BODY, "oversized TLS message");
        let mut data = Zeroizing::new(Vec::with_capacity(4 + body.len()));
        data.extend((body.len() as u32).to_be_bytes());
        data.extend_from_slice(body);
        self.stream.write_all(&data)?;
        self.take()
    }
    pub fn read(&mut self, max: usize) -> Result<Zeroizing<Vec<u8>>> {
        let mut header = [0; 4];
        self.stream.read_exact(&mut header)?;
        let size = u32::from_be_bytes(header) as usize;
        ensure!(size <= max, "oversized TLS message");
        let mut data = Zeroizing::new(vec![0; size]);
        self.stream.read_exact(&mut data)?;
        ensure!(
            matches!(self.stream.ssl_read(&mut [0]), Err(e) if e.code() == ErrorCode::WANT_READ),
            "trailing TLS data"
        );
        // OpenSSL may defer a requested KeyUpdate reply until the next write.
        // SAFETY: the SSL is live and borrowed for this query.
        let update = unsafe { SSL_get_key_update_type(self.stream.ssl().as_ptr()) };
        ensure!(
            self.stream.get_ref().output.is_empty() && update == SSL_KEY_UPDATE_NONE,
            "unexpected TLS response during read"
        );
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_retry_is_not_an_authenticated_server_flight() -> Result<()> {
        let mut ctx = SslContextBuilder::new(SslMethod::tls())?;
        ctx.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        ctx.set_groups_list("X25519:P-384")?;
        ctx.set_alpn_protos(ALPN)?;
        let mut client = SslStream::new(Ssl::new(&ctx.build())?, Pipe::default())?;
        assert_eq!(client.connect().unwrap_err().code(), ErrorCode::WANT_READ);

        let psk = PairingPsk::from_bytes([1; 48]);
        let mut server = Tls::new(&psk, &[2; 16], &[3; 16], 1_000, false, true)?;
        server.input(&client.get_ref().output)?;
        assert!(server.start().is_err());
        Ok(())
    }

    #[test]
    fn requested_key_update_cannot_cross_flights() -> Result<()> {
        unsafe extern "C" {
            fn SSL_key_update(ssl: *mut ffi::SSL, kind: std::ffi::c_int) -> std::ffi::c_int;
        }
        let psk = PairingPsk::from_bytes([1; 48]);
        let mut client = Tls::new(&psk, &[2; 16], &[3; 16], 1_000, false, false)?;
        let mut server = Tls::new(&psk, &[2; 16], &[3; 16], 1_000, false, true)?;
        server.input(&client.start()?)?;
        client.input(&server.start()?)?;
        client.finish()?;
        server.input(&client.take()?)?;
        server.finish()?;

        let mut reply = server.send(b"reply")?;
        // SAFETY: exclusively held SSL, SSL_KEY_UPDATE_REQUESTED = 1.
        assert_eq!(
            unsafe { SSL_key_update(server.stream.ssl().as_ptr(), 1) },
            1
        );
        server.stream.do_handshake()?;
        reply.extend(server.take()?);
        client.input(&reply)?;
        assert_eq!(
            client.read(32).unwrap_err().to_string(),
            "unexpected TLS response during read"
        );
        Ok(())
    }
}
