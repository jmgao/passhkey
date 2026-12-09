//! Public HTTPS/WSS transport. Never share trust or sessions with paired TLS.
use crate::der::{expect_tlv, is_canonical_non_negative_int, read_tlv};
use anyhow::{Result, ensure};
use foreign_types::ForeignTypeRef;
use http_body_util::{BodyExt, Full};
use hyper::{Request, StatusCode, Uri, body::Bytes, http::uri::Scheme};
use hyper_openssl::{SslStream, client::legacy::MaybeHttpsStream};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use openssl::{
    nid::Nid,
    pkey::{Id, PKeyRef, Public},
    ssl::{SslConnector, SslMethod, SslOptions, SslSessionCacheMode, SslVerifyMode, SslVersion},
    x509::{
        X509, X509AlgorithmRef, X509Ref, X509VerifyResult, store::X509StoreBuilder,
        verify::X509CheckFlags,
    },
};
use openssl_sys as ffi;
use std::{
    error::Error as StdError,
    ffi::c_int,
    future::Future,
    net::IpAddr,
    pin::Pin,
    ptr,
    sync::OnceLock,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{net::TcpStream, time::timeout};
use tower_service::Service;

#[cfg(feature = "relay")]
pub(crate) type Stream = TokioIo<MaybeHttpsStream<TokioIo<TcpStream>>>;

type BoxError = Box<dyn StdError + Send + Sync>;

/// Minimal HTTPS connector wrapping `hyper_openssl::SslStream` directly.
/// `hyper_openssl::client::legacy::HttpsConnector::with_connector` overwrites
/// `SslSessionCacheMode::OFF` with `CLIENT` and installs an in-process session
/// cache, which would allow TLS 1.2/1.3 resumption across QR, wake, and paired
/// connections.
#[derive(Clone)]
struct Connector {
    http: HttpConnector,
    ssl: SslConnector,
}

impl Service<Uri> for Connector {
    type Response = MaybeHttpsStream<TokioIo<TcpStream>>;
    type Error = BoxError;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<Self::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), BoxError>> {
        self.http.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, req: Uri) -> Self::Future {
        let tls_setup =
            (req.scheme() == Some(&Scheme::HTTPS)).then(|| (self.ssl.clone(), req.clone()));
        let connect = self.http.call(req);
        Box::pin(async move {
            let conn = connect.await.map_err(BoxError::from)?;
            let Some((ssl, uri)) = tls_setup else {
                return Ok(MaybeHttpsStream::Http(conn));
            };
            let host = uri.host().ok_or("URI missing host")?;
            let mut config = ssl.configure()?;
            // Configure host flags directly before `into_ssl()`, whose default
            // hostname setup overwrites them. PEER verification still checks the
            // expected host/IP during certificate validation.
            let ip = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(host)
                .parse::<IpAddr>();
            let param = config.param_mut();
            param.set_hostflags(
                X509CheckFlags::NO_PARTIAL_WILDCARDS | X509CheckFlags::NEVER_CHECK_SUBJECT,
            );
            match ip {
                Ok(ip) => {
                    param.set_ip(ip)?;
                    config.set_use_server_name_indication(false);
                }
                Err(_) => param.set_host(host)?,
            }
            config.set_verify_hostname(false);
            let mut stream = SslStream::new(config.into_ssl(host)?, conn)?;
            if let Err(err) = Pin::new(&mut stream).connect().await {
                let verify = stream.ssl().verify_result();
                let msg = if verify != X509VerifyResult::OK {
                    format!("{err}: {verify}")
                } else {
                    err.to_string()
                };
                return Err(msg.into());
            }
            Ok(MaybeHttpsStream::Https(stream))
        })
    }
}

const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];

fn valid_sha2_alg_id(mut der: &[u8]) -> bool {
    let Ok(seq) = expect_tlv(&mut der, 0x30) else {
        return false;
    };
    if !der.is_empty() {
        return false;
    }
    let mut inner = seq.value;
    let Ok(oid) = expect_tlv(&mut inner, 0x06) else {
        return false;
    };
    if !matches!(oid.value, OID_SHA256 | OID_SHA384 | OID_SHA512) {
        return false;
    }
    // RFC 4055 / RFC 5754 allow either absent parameters or explicit NULL.
    inner.is_empty() || inner == [0x05, 0x00]
}

fn valid_mgf1_sha2_alg_id(mut der: &[u8]) -> bool {
    let Ok(seq) = expect_tlv(&mut der, 0x30) else {
        return false;
    };
    if !der.is_empty() {
        return false;
    }
    let mut inner = seq.value;
    let Ok(oid) = expect_tlv(&mut inner, 0x06) else {
        return false;
    };
    oid.value == OID_MGF1 && valid_sha2_alg_id(inner)
}

/// Strictly validate DER-encoded RFC 4055 `RSASSA-PSS-params`, requiring both
/// `hashAlgorithm` and `maskGenAlgorithm` (MGF1) to be explicitly present and
/// in `{SHA-256, SHA-384, SHA-512}` (rejecting RFC 4055's SHA-1 defaults and SHA-224).
pub fn valid_rsa_pss_params_der(mut der: &[u8]) -> bool {
    let Ok(seq) = expect_tlv(&mut der, 0x30) else {
        return false;
    };
    if !der.is_empty() {
        return false;
    }
    let mut body = seq.value;
    let mut last_tag = 0u8;
    let mut has_hash = false;
    let mut has_mgf = false;
    while !body.is_empty() {
        let Ok(field) = read_tlv(&mut body) else {
            return false;
        };
        if field.tag <= last_tag {
            return false;
        }
        last_tag = field.tag;
        match field.tag {
            0xa0 => {
                if !valid_sha2_alg_id(field.value) {
                    return false;
                }
                has_hash = true;
            }
            0xa1 => {
                if !valid_mgf1_sha2_alg_id(field.value) {
                    return false;
                }
                has_mgf = true;
            }
            0xa2 => {
                let mut v = field.value;
                let Ok(salt) = expect_tlv(&mut v, 0x02) else {
                    return false;
                };
                if !v.is_empty() || !is_canonical_non_negative_int(salt.value) {
                    return false;
                }
            }
            0xa3 => {
                let mut v = field.value;
                let Ok(trailer) = expect_tlv(&mut v, 0x02) else {
                    return false;
                };
                if !v.is_empty() || trailer.value != [0x01] {
                    return false;
                }
            }
            _ => return false,
        }
    }
    has_hash && has_mgf
}

/// Validate the `RSASSA-PSS-params` attached to an OpenSSL `X509AlgorithmRef`.
pub fn valid_rsa_pss_params(alg: &X509AlgorithmRef) -> bool {
    if alg.object().nid() != Nid::RSASSAPSS {
        return false;
    }
    let mut ptype: c_int = 0;
    let mut pval: *const std::ffi::c_void = ptr::null();
    // SAFETY: `alg` is a live `X509_ALGOR`; `X509_ALGOR_get0` borrows its
    // internal parameter pointer without mutating or transferring ownership.
    // When `ptype == V_ASN1_SEQUENCE`, `pval` points to an `ASN1_STRING`
    // holding the full DER-encoded `SEQUENCE` (tag, length, and contents).
    let der = unsafe {
        ffi::X509_ALGOR_get0(ptr::null_mut(), &mut ptype, &mut pval, alg.as_ptr());
        if ptype != ffi::V_ASN1_SEQUENCE || pval.is_null() {
            return false;
        }
        let seq = pval.cast::<ffi::ASN1_STRING>();
        let len = ffi::ASN1_STRING_length(seq);
        let data = ffi::ASN1_STRING_get0_data(seq);
        if len <= 0 || data.is_null() {
            return false;
        }
        std::slice::from_raw_parts(data, len as usize)
    };
    valid_rsa_pss_params_der(der)
}

/// Signature allowlist for verified paths, excluding the root self-signature.
pub fn modern_signature(cert: &X509Ref) -> bool {
    let alg = cert.signature_algorithm();
    let signature = alg.object().nid();
    if signature == Nid::RSASSAPSS {
        return valid_rsa_pss_params(alg);
    }
    signature == Nid::from_raw(ffi::NID_ED25519)
        || matches!(
            signature,
            Nid::SHA256WITHRSAENCRYPTION
                | Nid::SHA384WITHRSAENCRYPTION
                | Nid::SHA512WITHRSAENCRYPTION
                | Nid::ECDSA_WITH_SHA256
                | Nid::ECDSA_WITH_SHA384
                | Nid::ECDSA_WITH_SHA512
        )
}

fn strong_public_key(key: &PKeyRef<Public>) -> bool {
    match key.id() {
        Id::RSA => (2048..=8192).contains(&key.bits()),
        Id::EC => key.ec_key().ok().is_some_and(|ec| {
            matches!(
                ec.group().curve_name(),
                Some(Nid::X9_62_PRIME256V1 | Nid::SECP384R1 | Nid::SECP521R1)
            )
        }),
        Id::ED25519 => true,
        _ => false,
    }
}

fn connector() -> Result<Connector> {
    // Replace, don't augment, system roots. Use the Mozilla bundle on all platforms.
    let mut roots = X509StoreBuilder::new()?;
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        // Mozilla imposes a .tr constraint on this anchor outside its DER.
        // Omit it rather than silently trust it for every domain.
        if hex::encode(openssl::sha::sha256(der.as_ref()))
            == "46edc3689046d53a453fb3104ab80dcaec658b2660ea1629dd7e867990648716"
        {
            continue;
        }
        roots.add_cert(X509::from_der(der.as_ref())?)?;
    }
    connector_with_roots(roots)
}

fn connector_with_roots(roots: X509StoreBuilder) -> Result<Connector> {
    let mut tls = SslConnector::builder(SslMethod::tls())?;
    tls.set_cert_store(roots.build());
    // The default path builder also supports legacy algorithms. Only narrow
    // its result; never override a chain or hostname validation failure.
    tls.set_verify_callback(SslVerifyMode::PEER, |valid, ctx| {
        if !valid {
            return false;
        }
        let Some(cert) = ctx.current_cert() else {
            return false;
        };
        let Ok(key) = cert.public_key() else {
            return false;
        };
        let strong = strong_public_key(&key);
        let anchor = ctx
            .chain()
            .is_some_and(|path| ctx.error_depth() as usize + 1 == path.len());
        strong && (anchor || modern_signature(cert))
    });
    tls.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    // Disable session tickets and caching so QR, wake, and paired connections
    // cannot be linked across the shared process-wide connector.
    tls.set_options(SslOptions::NO_RENEGOTIATION | SslOptions::NO_TICKET);
    tls.set_session_cache_mode(SslSessionCacheMode::OFF);
    tls.set_ciphersuites(
        "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
    )?;
    tls.set_cipher_list(
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
         ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:\
         ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256",
    )?;
    tls.set_alpn_protos(b"\x08http/1.1")?;
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    Ok(Connector {
        http,
        ssl: tls.build(),
    })
}

fn endpoint(url: &str) -> Result<Uri> {
    let uri: Uri = url.parse()?;
    let secure = uri.scheme_str() == Some("https")
        || (cfg!(test) && uri.host() == Some("127.0.0.1") && uri.scheme_str() == Some("http"));
    ensure!(secure, "HTTPS required");
    ensure!(
        uri.host().is_some_and(|host| !host.is_empty()),
        "missing host"
    );
    Ok(uri)
}

#[derive(Clone)]
pub struct Web {
    http: Client<Connector, Full<Bytes>>,
    #[cfg(feature = "relay")]
    connector: Connector,
}

impl Web {
    pub fn new() -> Result<Self> {
        static CONNECTOR: OnceLock<Connector> = OnceLock::new();
        if CONNECTOR.get().is_none() {
            let _ = CONNECTOR.set(connector()?); // Concurrent initialization may win.
        }
        let connector = CONNECTOR.get().unwrap().clone();
        Ok(Self {
            http: Client::builder(TokioExecutor::new())
                .pool_timer(TokioTimer::new())
                .build(connector.clone()),
            #[cfg(feature = "relay")]
            connector,
        })
    }

    #[cfg(feature = "relay")]
    pub(crate) async fn stream(&self, base_url: &str) -> Result<Stream> {
        #[cfg(test)]
        let base_url = &base_url.replacen("ws://", "http://", 1);
        // Use the HTTPS URI for DNS, SNI and port selection, not the upgrade URI.
        let stream = self
            .connector
            .clone()
            .call(endpoint(base_url)?)
            .await
            .map_err(anyhow::Error::from_boxed)?;
        Ok(hyper_util::rt::TokioIo::new(stream))
    }

    /// Hyper never follows redirects. Cap streamed bodies even without Content-Length.
    pub async fn get(&self, url: &str, limit: usize, deadline: Duration) -> Result<Vec<u8>> {
        self.get_checked(url, limit, deadline)
            .await
            .map_err(|err| match err {
                HttpError::Status(status) => anyhow::anyhow!("HTTP {status}"),
                HttpError::Timeout => anyhow::anyhow!("HTTPS request timed out"),
                HttpError::Other(err) => err,
            })
    }

    pub(crate) async fn get_checked(
        &self,
        url: &str,
        limit: usize,
        deadline: Duration,
    ) -> std::result::Result<Vec<u8>, HttpError> {
        timeout(deadline, async {
            let req = Request::get(endpoint(url).map_err(HttpError::Other)?)
                .body(Full::default())
                .map_err(|e| HttpError::Other(e.into()))?;
            let res = self
                .http
                .request(req)
                .await
                .map_err(|e| HttpError::Other(e.into()))?;
            if res.status() != StatusCode::OK {
                return Err(HttpError::Status(res.status()));
            }
            let mut body = res.into_body();
            let mut bytes = Vec::new();
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(|e| HttpError::Other(e.into()))?;
                if let Ok(chunk) = frame.into_data() {
                    if chunk.len() > limit - bytes.len() {
                        return Err(HttpError::Other(anyhow::anyhow!("HTTP response too large")));
                    }
                    bytes.extend_from_slice(&chunk);
                }
            }
            Ok(bytes)
        })
        .await
        .map_err(|_| HttpError::Timeout)?
    }

    #[cfg(feature = "relay")]
    pub(crate) async fn status(
        &self,
        url: &str,
        json: Option<Vec<u8>>,
    ) -> std::result::Result<StatusCode, HttpError> {
        let uri = endpoint(url).map_err(HttpError::Other)?;
        let req = match json {
            Some(bytes) => Request::post(uri)
                .header("content-type", "application/json")
                .body(Full::new(bytes.into())),
            None => Request::get(uri).body(Full::default()),
        }
        .map_err(|e| HttpError::Other(e.into()))?;
        let res = timeout(Duration::from_secs(6), self.http.request(req))
            .await
            .map_err(|_| HttpError::Timeout)?
            .map_err(|e| HttpError::Other(e.into()))?;
        Ok(res.status())
    }
}

pub(crate) enum HttpError {
    Status(StatusCode),
    Timeout,
    Other(anyhow::Error),
}

#[cfg(all(test, feature = "relay"))]
mod tests {
    use super::*;
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        ssl::SslAcceptor,
        x509::{X509NameBuilder, extension::SubjectAlternativeName},
    };

    fn relay_tls(with_san: bool) -> Result<(SslAcceptor, Web)> {
        let key = PKey::from_rsa(Rsa::generate(2048)?)?;
        let mut cert = X509::builder()?;
        cert.set_version(2)?;
        let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
        cert.set_serial_number(&serial)?;
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_text("CN", "localhost")?;
        let name = name.build();
        cert.set_subject_name(&name)?;
        cert.set_issuer_name(&name)?;
        cert.set_pubkey(&key)?;
        let start = Asn1Time::days_from_now(0)?;
        let end = Asn1Time::days_from_now(1)?;
        cert.set_not_before(&start)?;
        cert.set_not_after(&end)?;
        if with_san {
            let san = SubjectAlternativeName::new()
                .dns("localhost")
                .build(&cert.x509v3_context(None, None))?;
            cert.append_extension(san)?;
        }
        cert.sign(&key, MessageDigest::sha256())?;
        let cert = cert.build();
        let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        tls.set_private_key(&key)?;
        tls.set_certificate(&cert)?;
        let mut roots = X509StoreBuilder::new()?;
        roots.add_cert(cert)?;
        let mut trusted = Web::new()?;
        trusted.connector = connector_with_roots(roots)?;
        Ok((tls.build(), trusted))
    }

    #[tokio::test]
    async fn relay_verifies_both_trust_and_hostname_before_upgrade() -> Result<()> {
        let (server, trusted) = relay_tls(true)?;
        let public = Web::new()?;
        let listen = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listen.local_addr()?.port();
        let task = std::thread::spawn(move || {
            for _ in 0..3 {
                let (socket, _) = listen.accept().unwrap();
                let _ = server.accept(socket);
            }
        });
        let url = format!("https://localhost:{port}");
        assert!(public.stream(&url).await.is_err());
        assert!(
            trusted
                .stream(&format!("https://127.0.0.1:{port}"))
                .await
                .is_err()
        );
        trusted.stream(&url).await?;
        task.join().unwrap();
        Ok(())
    }

    #[tokio::test]
    async fn relay_rejects_common_name_without_san() -> Result<()> {
        let (server, trusted) = relay_tls(false)?;
        let listen = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listen.local_addr()?.port();
        let task = std::thread::spawn(move || {
            let (socket, _) = listen.accept().unwrap();
            let _ = server.accept(socket);
        });
        assert!(
            trusted
                .stream(&format!("https://localhost:{port}"))
                .await
                .is_err()
        );
        task.join().unwrap();
        Ok(())
    }

    fn tls12_server(cipher_list: &str) -> Result<(SslAcceptor, Web)> {
        let key = PKey::from_rsa(Rsa::generate(2048)?)?;
        let mut cert = X509::builder()?;
        cert.set_version(2)?;
        let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
        cert.set_serial_number(&serial)?;
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_text("CN", "localhost")?;
        let name = name.build();
        cert.set_subject_name(&name)?;
        cert.set_issuer_name(&name)?;
        cert.set_pubkey(&key)?;
        let start = Asn1Time::days_from_now(0)?;
        let end = Asn1Time::days_from_now(1)?;
        cert.set_not_before(&start)?;
        cert.set_not_after(&end)?;
        let san = SubjectAlternativeName::new()
            .dns("localhost")
            .build(&cert.x509v3_context(None, None))?;
        cert.append_extension(san)?;
        cert.sign(&key, MessageDigest::sha256())?;
        let cert = cert.build();
        let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        tls.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        tls.set_max_proto_version(Some(SslVersion::TLS1_2))?;
        tls.set_cipher_list(cipher_list)?;
        tls.set_private_key(&key)?;
        tls.set_certificate(&cert)?;
        let mut roots = X509StoreBuilder::new()?;
        roots.add_cert(cert)?;
        let mut trusted = Web::new()?;
        trusted.connector = connector_with_roots(roots)?;
        Ok((tls.build(), trusted))
    }

    #[tokio::test]
    async fn tls12_rejects_weak_ciphers_and_allows_ecdhe_aead() -> Result<()> {
        let (weak_server, weak_client) = tls12_server("AES256-SHA256:ECDHE-RSA-AES256-SHA384")?;
        let listen = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listen.local_addr()?.port();
        let task = std::thread::spawn(move || {
            let (socket, _) = listen.accept().unwrap();
            let _ = weak_server.accept(socket);
        });
        assert!(
            weak_client
                .stream(&format!("https://localhost:{port}"))
                .await
                .is_err()
        );
        task.join().unwrap();

        let (strong_server, strong_client) = tls12_server("ECDHE-RSA-AES256-GCM-SHA384")?;
        let listen = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listen.local_addr()?.port();
        let task = std::thread::spawn(move || {
            let (socket, _) = listen.accept().unwrap();
            let _ = strong_server.accept(socket);
        });
        strong_client
            .stream(&format!("https://localhost:{port}"))
            .await?;
        task.join().unwrap();
        Ok(())
    }

    #[tokio::test]
    async fn tls_sessions_are_never_cached_or_resumed() -> Result<()> {
        use std::io::Write;
        use tokio::io::AsyncReadExt;

        for (server, client) in [
            relay_tls(true)?,
            tls12_server("ECDHE-RSA-AES256-GCM-SHA384")?,
        ] {
            let listen = std::net::TcpListener::bind("127.0.0.1:0")?;
            let port = listen.local_addr()?.port();
            let task = std::thread::spawn(move || {
                let mut reused = Vec::new();
                for _ in 0..2 {
                    let (socket, _) = listen.accept().unwrap();
                    let mut tls = server.accept(socket).unwrap();
                    reused.push(tls.ssl().session_reused());
                    // Send application data so the client reads past any TLS 1.3 NewSessionTicket.
                    tls.write_all(b"ok").unwrap();
                    tls.flush().unwrap();
                }
                reused
            });
            let url = format!("https://localhost:{port}");
            for _ in 0..2 {
                let mut stream = client.stream(&url).await?;
                let mut buf = [0u8; 2];
                stream.read_exact(&mut buf).await?;
                assert_eq!(&buf, b"ok");
                let MaybeHttpsStream::Https(inner) = stream.inner() else {
                    panic!("expected HTTPS stream");
                };
                assert!(!inner.ssl().session_reused());
            }
            assert_eq!(task.join().unwrap(), vec![false, false]);
        }
        Ok(())
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;
    use crate::der::{encode_tlv, encode_u64, push_context_explicit};
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        x509::X509NameBuilder,
    };

    const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
    const OID_SHA224: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04];
    const OID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];

    fn alg_id(oid: &[u8], params: Option<&[u8]>) -> Vec<u8> {
        let mut body = encode_tlv(0x06, oid);
        if let Some(p) = params {
            body.extend_from_slice(p);
        }
        encode_tlv(0x30, &body)
    }

    fn pss_params(
        hash: Option<&[u8]>,
        mgf_hash: Option<&[u8]>,
        with_null: bool,
        salt: Option<u64>,
        trailer: Option<u64>,
    ) -> Vec<u8> {
        let null = with_null.then_some(&[0x05u8, 0x00][..]);
        let mut body = Vec::new();
        if let Some(h) = hash {
            push_context_explicit(&mut body, 0, &alg_id(h, null));
        }
        if let Some(m) = mgf_hash {
            let mgf = alg_id(OID_MGF1, Some(&alg_id(m, null)));
            push_context_explicit(&mut body, 1, &mgf);
        }
        if let Some(s) = salt {
            push_context_explicit(&mut body, 2, &encode_u64(s));
        }
        if let Some(t) = trailer {
            push_context_explicit(&mut body, 3, &encode_u64(t));
        }
        encode_tlv(0x30, &body)
    }

    fn cert_with_outer_sig_alg(sig_alg_der: &[u8]) -> X509 {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        b.set_serial_number(&serial).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "pss.test").unwrap();
        let name = name.build();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        b.sign(&key, MessageDigest::sha256()).unwrap();
        let der = b.build().to_der().unwrap();
        let mut top = der.as_slice();
        let seq = expect_tlv(&mut top, 0x30).unwrap();
        let mut inner = seq.value;
        let tbs = expect_tlv(&mut inner, 0x30).unwrap();
        let _old_alg = expect_tlv(&mut inner, 0x30).unwrap();
        let sig = expect_tlv(&mut inner, 0x03).unwrap();
        let mut rebuilt = Vec::new();
        rebuilt.extend_from_slice(tbs.raw);
        rebuilt.extend_from_slice(sig_alg_der);
        rebuilt.extend_from_slice(sig.raw);
        X509::from_der(&encode_tlv(0x30, &rebuilt)).unwrap()
    }

    #[test]
    fn rsa_pss_params_require_sha2_256_or_stronger_for_hash_and_mgf1() {
        for h in [OID_SHA256, OID_SHA384, OID_SHA512] {
            for m in [OID_SHA256, OID_SHA384, OID_SHA512] {
                for with_null in [false, true] {
                    let params = pss_params(Some(h), Some(m), with_null, Some(32), None);
                    assert!(valid_rsa_pss_params_der(&params));
                }
            }
        }
        assert!(valid_rsa_pss_params_der(&pss_params(
            Some(OID_SHA256),
            Some(OID_SHA256),
            false,
            None,
            Some(1),
        )));

        // Omitted (defaults to SHA-1), SHA-1, SHA-224, wrong trailer, trailing bytes, non-MGF1.
        for bad in [
            pss_params(None, None, false, None, None),
            pss_params(Some(OID_SHA256), None, false, None, None),
            pss_params(None, Some(OID_SHA256), false, None, None),
            pss_params(Some(OID_SHA1), Some(OID_SHA1), false, None, None),
            pss_params(Some(OID_SHA256), Some(OID_SHA1), false, Some(32), None),
            pss_params(Some(OID_SHA1), Some(OID_SHA256), false, Some(32), None),
            pss_params(Some(OID_SHA224), Some(OID_SHA224), false, Some(28), None),
            pss_params(Some(OID_SHA256), Some(OID_SHA224), false, Some(32), None),
            pss_params(Some(OID_SHA224), Some(OID_SHA256), false, Some(32), None),
            pss_params(Some(OID_SHA256), Some(OID_SHA256), false, Some(32), Some(2)),
        ] {
            assert!(!valid_rsa_pss_params_der(&bad));
        }

        let mut trailing = pss_params(Some(OID_SHA256), Some(OID_SHA256), false, Some(32), None);
        trailing.push(0);
        assert!(!valid_rsa_pss_params_der(&trailing));

        // Verify through OpenSSL's X509_ALGOR_get0 path as well.
        let good_cert = cert_with_outer_sig_alg(&alg_id(
            OID_RSASSA_PSS,
            Some(&pss_params(
                Some(OID_SHA256),
                Some(OID_SHA256),
                true,
                Some(32),
                None,
            )),
        ));
        assert!(modern_signature(&good_cert));

        for bad_alg in [
            alg_id(OID_RSASSA_PSS, None),
            alg_id(OID_RSASSA_PSS, Some(&[0x05, 0x00])),
            alg_id(
                OID_RSASSA_PSS,
                Some(&pss_params(None, None, false, None, None)),
            ),
            alg_id(
                OID_RSASSA_PSS,
                Some(&pss_params(
                    Some(OID_SHA256),
                    Some(OID_SHA1),
                    false,
                    Some(32),
                    None,
                )),
            ),
            alg_id(
                OID_RSASSA_PSS,
                Some(&pss_params(
                    Some(OID_SHA224),
                    Some(OID_SHA224),
                    false,
                    Some(28),
                    None,
                )),
            ),
        ] {
            assert!(!modern_signature(&cert_with_outer_sig_alg(&bad_alg)));
        }
    }

    #[test]
    fn ec_public_keys_restricted_to_nist_curves() {
        let ec_pub = |nid| {
            let group = EcGroup::from_curve_name(nid).unwrap();
            let key = EcKey::generate(&group).unwrap();
            let der = PKey::from_ec_key(key).unwrap().public_key_to_der().unwrap();
            PKey::public_key_from_der(&der).unwrap()
        };
        for allowed in [Nid::X9_62_PRIME256V1, Nid::SECP384R1, Nid::SECP521R1] {
            assert!(strong_public_key(&ec_pub(allowed)));
        }
        if let Ok(group) = EcGroup::from_curve_name(Nid::SECP256K1) {
            let key = EcKey::generate(&group).unwrap();
            let der = PKey::from_ec_key(key).unwrap().public_key_to_der().unwrap();
            assert!(!strong_public_key(
                &PKey::public_key_from_der(&der).unwrap()
            ));
        }
        if let Ok(group) = EcGroup::from_curve_name(Nid::BRAINPOOL_P256R1) {
            let key = EcKey::generate(&group).unwrap();
            let der = PKey::from_ec_key(key).unwrap().public_key_to_der().unwrap();
            assert!(!strong_public_key(
                &PKey::public_key_from_der(&der).unwrap()
            ));
        }
    }

    #[test]
    fn connector_builds_with_hardened_tls_options() {
        let conn = connector_with_roots(X509StoreBuilder::new().unwrap()).unwrap();
        let ctx = conn.ssl.context();
        // SAFETY: `conn` is uniquely owned in this test; `SSL_CTX_set_session_cache_mode`
        // returns the previously configured mode without leaving it changed.
        let (prev_mode, opts) = unsafe {
            (
                ffi::SSL_CTX_set_session_cache_mode(ctx.as_ptr(), ffi::SSL_SESS_CACHE_OFF),
                SslOptions::from_bits_retain(ffi::SSL_CTX_get_options(ctx.as_ptr())),
            )
        };
        assert_eq!(prev_mode, ffi::SSL_SESS_CACHE_OFF);
        assert!(opts.contains(SslOptions::NO_RENEGOTIATION));
        assert!(opts.contains(SslOptions::NO_TICKET));
        let _ = Web::new().unwrap();
    }
}
