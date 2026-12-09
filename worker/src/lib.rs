//! Cloudflare Worker for the wake registry and hibernatable relay rooms.

#[cfg(target_arch = "wasm32")]
mod fcm;
#[cfg(target_arch = "wasm32")]
mod relay;
#[cfg(target_arch = "wasm32")]
mod store;

#[cfg(target_arch = "wasm32")]
use fcm::{Delivery, Fcm, Payload, SendError};
#[cfg(target_arch = "wasm32")]
use futures_util::StreamExt;
#[cfg(target_arch = "wasm32")]
use passhkey_crypto::random_bytes;
#[cfg(target_arch = "wasm32")]
use passhkey_protocol::wake::{
    self, AndroidConfig, Confirmation, Registration, Revocation, TTL, WakeRequest, valid_prefix,
};
#[cfg(target_arch = "wasm32")]
use serde::de::DeserializeOwned;
#[cfg(target_arch = "wasm32")]
use sha2::{Digest, Sha256};
#[cfg(any(target_arch = "wasm32", test))]
use std::net::{IpAddr, Ipv6Addr};
#[cfg(target_arch = "wasm32")]
use store::Store;
#[cfg(target_arch = "wasm32")]
use worker::{
    Context, DurableObject, Env, Headers, Method, Request, RequestInit, Response, ResponseBody,
    SqlStorage, SqlStorageValue, State, durable_object, event,
    js_sys::{self, futures::JsFuture},
};
#[cfg(target_arch = "wasm32")]
use zeroize::Zeroizing;

#[cfg(target_arch = "wasm32")]
const LIMIT: usize = 64 * 1024;
#[cfg(target_arch = "wasm32")]
const MAX_INTERNAL_RESPONSE: usize = 1024;
#[cfg(target_arch = "wasm32")]
const CHALLENGE_TTL: u64 = 120;

// Neither parse errors nor upstream/SQL diagnostics may echo secrets.
#[cfg(target_arch = "wasm32")]
struct Rejected(u16);
#[cfg(target_arch = "wasm32")]
type Result<T> = std::result::Result<T, Rejected>;

#[cfg(target_arch = "wasm32")]
impl From<worker::Error> for Rejected {
    fn from(_: worker::Error) -> Self {
        Self(500)
    }
}

#[cfg(target_arch = "wasm32")]
fn now() -> u64 {
    js_sys::Date::now() as u64 / 1000
}

#[cfg(target_arch = "wasm32")]
fn hash(data: &str) -> String {
    hex::encode(Sha256::digest(data.as_bytes()))
}

#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn read_schema_version(
    sql: &SqlStorage,
    label: &str,
) -> std::result::Result<Option<i64>, String> {
    let row = sql
        .exec("SELECT value FROM meta WHERE key='schema_version'", None)
        .map_err(|_| format!("failed to read {label} schema version"))?
        .raw()
        .next()
        .transpose()
        .map_err(|_| format!("failed to read {label} schema version"))?;
    match row.as_deref() {
        None => Ok(None),
        Some([SqlStorageValue::Integer(v)]) => Ok(Some(*v)),
        Some(_) => Err(format!("{label} schema_version is not an integer")),
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn sqlite_objects(
    sql: &SqlStorage,
) -> std::result::Result<Vec<(String, String)>, String> {
    let cursor = sql
        .exec(
            "SELECT name, type FROM sqlite_master
             WHERE type IN ('table', 'view')
               AND substr(name, 1, 7) <> 'sqlite_'
               AND substr(name, 1, 4) <> '_cf_'",
            None,
        )
        .map_err(|_| "failed to inspect SQLite schema".to_string())?;
    let mut objects = Vec::new();
    for row in cursor.raw() {
        let row = row.map_err(|_| "failed to read SQLite schema".to_string())?;
        match row.as_slice() {
            [SqlStorageValue::String(name), SqlStorageValue::String(kind)] => {
                objects.push((name.clone(), kind.clone()));
            }
            _ => return Err("invalid SQLite schema object".into()),
        }
    }
    Ok(objects)
}

#[cfg(target_arch = "wasm32")]
fn broker_id(env: &Env) -> Result<[u8; 32]> {
    // Always derive the audience from configured BASE_URL, never the Host header.
    let raw = env.var("BASE_URL").map_err(|_| Rejected(500))?.to_string();
    let canonical = wake::base_url(&raw).map_err(|_| Rejected(500))?;
    Ok(wake::service_id(&canonical))
}

#[cfg(target_arch = "wasm32")]
fn response(status: u16) -> worker::Result<Response> {
    let mut response = Response::empty()?.with_status(status);
    response.headers_mut().set("Cache-Control", "no-store")?;
    Ok(response)
}

#[cfg(any(target_arch = "wasm32", test))]
fn is_browser_request(origin: Option<&str>, sec_fetch_site: Option<&str>) -> bool {
    origin.is_some() || sec_fetch_site.is_some_and(|value| value.trim() != "none")
}

#[cfg(any(target_arch = "wasm32", test))]
fn is_json_content_type(value: Option<&str>) -> bool {
    value.is_some_and(|v| {
        v.split_once(';')
            .map_or(v, |(mime, _)| mime)
            .trim()
            .eq_ignore_ascii_case("application/json")
    })
}

#[cfg(target_arch = "wasm32")]
#[event(fetch)]
pub async fn fetch(req: Request, env: Env, _: Context) -> worker::Result<Response> {
    let Ok(url) = req.url() else {
        return response(400);
    };
    if url.scheme() != "https" {
        return response(403);
    }
    let headers = req.headers();
    let (Ok(origin), Ok(fetch_site)) = (headers.get("Origin"), headers.get("Sec-Fetch-Site"))
    else {
        return response(400);
    };
    if is_browser_request(origin.as_deref(), fetch_site.as_deref()) {
        return response(403);
    }
    // Cloudflare routes select this Worker but do not remove the mount point.
    // Strip it exactly once, before dispatching either HTTP or WebSocket traffic.
    let Ok(prefix) = env.var("API_PREFIX").map(|v| v.to_string()) else {
        return response(503);
    };
    if !valid_prefix(&prefix) {
        return response(503);
    }
    let broker = match broker_id(&env) {
        Ok(id) => id,
        Err(Rejected(status)) => return response(status),
    };
    let public_path = req.path();
    let Some(path) = public_path.strip_prefix(&prefix) else {
        return response(404);
    };
    if path == "/relay" {
        return relay::upgrade(req, &env)
            .await
            .or_else(|Rejected(status)| relay::rejection(status));
    }
    route(req, &env, path, &broker)
        .await
        .or_else(|Rejected(status)| response(status))
}

/// Mask IPv6 clients to their `/64` prefix so `/128` rotation cannot evade ingress limits.
#[cfg(any(target_arch = "wasm32", test))]
fn normalize_ip(raw: &str) -> String {
    match raw.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Ok(IpAddr::V6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.to_string()
            } else {
                let [a, b, c, d, _, _, _, _] = v6.segments();
                format!("{}/64", Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
            }
        }
        Err(_) => "unknown".into(),
    }
}

#[cfg(target_arch = "wasm32")]
fn ingress_key(req: &Request) -> Result<String> {
    Ok(req
        .headers()
        .get("CF-Connecting-IP")?
        .as_deref()
        .map(normalize_ip)
        .unwrap_or_else(|| "unknown".into()))
}

#[cfg(target_arch = "wasm32")]
async fn limit_binding(env: &Env, binding: &str, key: &str) -> Result<()> {
    if !env
        .rate_limiter(binding)?
        .limit(key.to_owned())
        .await?
        .success
    {
        return Err(Rejected(429));
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
async fn limit_ingress(req: &Request, env: &Env) -> Result<()> {
    let key = ingress_key(req)?;
    limit_binding(env, "INGRESS", &key).await
}

#[cfg(any(target_arch = "wasm32", test))]
fn ready_pair(path: &str) -> Option<(&str, &str)> {
    let (phone, token) = path.strip_prefix("/ready/")?.split_once('/')?;
    [phone, token]
        .iter()
        .all(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some((phone, token))
}

#[cfg(target_arch = "wasm32")]
fn public_android_config(env: &Env) -> Result<Response> {
    // Only these four client fields may leave the Worker, never sender credentials.
    let secret = |name| {
        env.secret(name)
            .map(|s| s.to_string())
            .map_err(|_| Rejected(503))
    };
    let config = AndroidConfig {
        project_id: secret("FCM_PROJECT_ID")?,
        app_id: secret("FCM_APP_ID")?,
        sender_id: secret("FCM_PROJECT_NUMBER")?,
        api_key: secret("FCM_API_KEY")?,
    };
    let json = config.google_services().map_err(|_| Rejected(503))?;
    let mut res = Response::from_json(&json)?;
    res.headers_mut().set("Cache-Control", "no-store")?;
    res.headers_mut().set("X-Content-Type-Options", "nosniff")?;
    Ok(res)
}

#[cfg(target_arch = "wasm32")]
fn content_length_within(headers: &Headers, limit: usize) -> worker::Result<bool> {
    Ok(headers
        .get("Content-Length")?
        .is_none_or(|length| length.trim().parse::<usize>().unwrap_or(usize::MAX) <= limit))
}

#[cfg(target_arch = "wasm32")]
async fn read_bounded_body(req: &mut Request) -> Result<Vec<u8>> {
    if !content_length_within(req.headers(), LIMIT)? {
        return Err(Rejected(413));
    }
    let mut body = Vec::new();
    let mut stream = req.stream().map_err(|_| Rejected(400))?;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| Rejected(400))?;
        if chunk.len() > LIMIT - body.len() {
            return Err(Rejected(413));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn read_bounded_response(
    res: &mut Response,
    limit: usize,
) -> worker::Result<Zeroizing<Vec<u8>>> {
    let within_limit = content_length_within(res.headers(), limit)?;
    match res.body() {
        ResponseBody::Empty => return Ok(Zeroizing::new(Vec::new())),
        ResponseBody::Body(bytes) => {
            if !within_limit || bytes.len() > limit {
                return Err("response body too large".into());
            }
            return Ok(Zeroizing::new(bytes.clone()));
        }
        ResponseBody::Stream(raw) if !within_limit => {
            let _ = JsFuture::from(raw.cancel()).await;
            return Err("response body too large".into());
        }
        ResponseBody::Stream(_) => {}
    }
    // Pre-allocate to avoid leaving unzeroized copies behind on reallocation.
    let mut body = Zeroizing::new(Vec::with_capacity(limit));
    let mut stream = res.stream()?;
    while let Some(chunk) = stream.next().await {
        let chunk = Zeroizing::new(chunk?);
        if chunk.len() > limit - body.len() {
            return Err("response body too large".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(target_arch = "wasm32")]
async fn route(mut req: Request, env: &Env, path: &str, broker: &[u8; 32]) -> Result<Response> {
    if req.url()?.query().is_some() {
        return Err(Rejected(404));
    }
    let method = match path {
        "/register" | "/confirm" | "/revoke" | "/wake" => Method::Post,
        "/google-services.json" => Method::Get,
        p if ready_pair(p).is_some() => Method::Get,
        _ => return Err(Rejected(404)),
    };
    if req.method() != method {
        return Err(Rejected(405));
    }
    // Validate cheap request headers before charging per-IP ingress quota.
    if method == Method::Post {
        if !is_json_content_type(req.headers().get("Content-Type")?.as_deref()) {
            return Err(Rejected(415));
        }
        if !content_length_within(req.headers(), LIMIT)? {
            return Err(Rejected(413));
        }
    }
    let key = ingress_key(&req)?;
    // Keep /register on its own limiter so registration floods cannot drain INGRESS.
    let limiter = if path == "/register" {
        "REGISTER_INGRESS"
    } else {
        "INGRESS"
    };
    limit_binding(env, limiter, &key).await?;
    if path == "/google-services.json" {
        return public_android_config(env);
    }
    // Forward only the validated path and bounded bytes, not client headers.
    let mut init = RequestInit::new();
    if method == Method::Post {
        let body = read_bounded_body(&mut req).await?;
        verify_edge(path, &body, broker)?;
        init.with_body(Some(js_sys::Uint8Array::from(body.as_slice()).into()));
    }
    init.with_method(method);
    let internal = Request::new_with_init(&format!("https://registry.internal{path}"), &init)?;
    let stub = env.durable_object("REGISTRY")?.get_by_name("registry")?;
    let mut res = stub
        .fetch_with_request(internal)
        .await
        .map_err(|_| Rejected(503))?;
    let status = res.status_code();
    let _ = read_bounded_response(&mut res, MAX_INTERNAL_RESPONSE).await;
    Ok(response(status)?)
}

#[cfg(target_arch = "wasm32")]
#[durable_object(fetch)]
pub struct WakeRegistry {
    store: Option<Store>,
    broker: Option<[u8; 32]>,
    fcm: Option<Fcm>,
}

#[cfg(target_arch = "wasm32")]
impl DurableObject for WakeRegistry {
    fn new(state: State, env: Env) -> Self {
        let store = match Store::new(state.storage()) {
            Ok(store) => Some(store),
            Err(err) => {
                worker::console_error!("{err}");
                None
            }
        };
        Self {
            store,
            broker: broker_id(&env).ok(),
            fcm: Fcm::new(&env),
        }
    }

    async fn fetch(&self, mut req: Request) -> worker::Result<Response> {
        let (Some(store), Some(broker)) = (&self.store, self.broker) else {
            return response(500);
        };
        let Some(fcm) = &self.fcm else {
            return response(503);
        };
        let path = req.path();
        let body = if req.method() == Method::Post {
            match read_bounded_body(&mut req).await {
                Ok(body) => body,
                Err(Rejected(status)) => return response(status),
            }
        } else {
            Vec::new()
        };
        let delivery = match authorize(store, &broker, &path, &body) {
            Ok(None) => return response(204),
            Err(Rejected(status)) => return response(status),
            Ok(Some(delivery)) => delivery,
        };
        // Never issue a push before its quota and replay state are durable.
        let status = if store.sync().await.is_err() {
            500
        } else {
            match fcm.send(&delivery).await {
                Ok(()) => 202,
                Err(SendError::Unregistered) => {
                    if let Payload::Reconnect { phone, .. } = &delivery.payload {
                        let _ = store.unregister(phone, &hash(&delivery.token));
                        let _ = store.sync().await;
                    }
                    502
                }
                Err(SendError::Failed) => 502,
            }
        };
        if let Payload::Challenge(challenge) = &delivery.payload
            && store
                .finish_challenge(&hash(challenge), status == 202)
                .is_err()
        {
            return response(500);
        }
        response(status)
    }
}

#[cfg(target_arch = "wasm32")]
fn parse<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| Rejected(400))
}

#[cfg(target_arch = "wasm32")]
fn valid_token(token: &str) -> Result<()> {
    if !(1..=4096).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Rejected(400));
    }
    Ok(())
}

/// Reject malformed bodies and invalid self-contained PQ signatures at the stateless edge
/// before contending on the single WakeRegistry Durable Object.
#[cfg(target_arch = "wasm32")]
fn verify_edge(path: &str, body: &[u8], broker: &[u8; 32]) -> Result<()> {
    match path {
        "/register" => {
            let reg: Registration = parse(body)?;
            valid_token(&reg.token)?;
            reg.verify(broker, now()).map_err(|_| Rejected(403))?;
            store::sql_u64(reg.min_epoch)?;
        }
        "/confirm" => {
            let confirmation: Confirmation = parse(body)?;
            confirmation.verify(broker).map_err(|_| Rejected(403))?;
        }
        "/revoke" => {
            let revocation: Revocation = parse(body)?;
            revocation.verify(broker).map_err(|_| Rejected(403))?;
            store::sql_u64(revocation.min_epoch)?;
            store::sql_u64(revocation.grant_epoch)?;
            store::sql_u64(revocation.expires)?;
        }
        "/wake" => {
            let req: WakeRequest = parse(body)?;
            req.verify_self_contained(broker, now())
                .map_err(|_| Rejected(403))?;
            store::sql_u64(req.grant_epoch())?;
        }
        _ => return Err(Rejected(404)),
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
fn authorize(
    store: &Store,
    broker: &[u8; 32],
    path: &str,
    body: &[u8],
) -> Result<Option<Delivery>> {
    if let Some((phone, token)) = ready_pair(path) {
        store.ready(&phone.to_ascii_lowercase(), &token.to_ascii_lowercase())?;
        return Ok(None);
    }
    match path {
        "/register" => {
            let reg: Registration = parse(body)?;
            valid_token(&reg.token)?;
            if reg.broker != *broker {
                return Err(Rejected(403));
            }
            store::sql_u64(reg.min_epoch)?;
            let now = store.now()?;
            if reg.timestamp.abs_diff(now) > 120 {
                return Err(Rejected(403));
            }
            let phone = hex::encode(reg.phone.sha256_hash());
            if store.token_owned_by_other(&hash(&reg.token), &phone)? {
                return Err(Rejected(403));
            }
            reg.verify(broker, now).map_err(|_| Rejected(403))?;
            let challenge = hex::encode(random_bytes::<32>().map_err(|_| Rejected(500))?);
            let expires = store.register(&reg, &hash(&challenge))?;
            Ok(expires.map(|expires| Delivery {
                token: reg.token,
                expires,
                payload: Payload::Challenge(challenge),
            }))
        }
        "/confirm" => {
            let confirmation: Confirmation = parse(body)?;
            if confirmation.broker != *broker {
                return Err(Rejected(403));
            }
            let phone = hex::encode(confirmation.phone.sha256_hash());
            if !store.has_pending(
                &phone,
                &hash(&confirmation.challenge),
                &confirmation.token_hash,
                store.now()?,
            )? {
                return Err(Rejected(403));
            }
            confirmation.verify(broker).map_err(|_| Rejected(403))?;
            store.confirm(confirmation)?;
            Ok(None)
        }
        "/revoke" => {
            let revocation: Revocation = parse(body)?;
            if revocation.broker != *broker {
                return Err(Rejected(403));
            }
            let now = store.now()?;
            if revocation.grant_id.is_some()
                && revocation.expires > now.saturating_add(store::MAX_REVOCATION_FUTURE_SECS)
            {
                return Err(Rejected(400));
            }
            store::sql_u64(revocation.min_epoch)?;
            store::sql_u64(revocation.grant_epoch)?;
            store::sql_u64(revocation.expires)?;
            let phone = hex::encode(revocation.phone.sha256_hash());
            let expired_only = revocation.grant_id.is_some()
                && revocation.expires <= now
                && revocation.min_epoch == 0;
            if !expired_only {
                let key = store.key(&phone)?;
                if revocation.phone != key {
                    return Err(Rejected(403));
                }
            }
            revocation.verify(broker).map_err(|_| Rejected(403))?;
            store.revoke(revocation)?;
            Ok(None)
        }
        "/wake" => {
            let req: WakeRequest = parse(body)?;
            if req.broker() != *broker {
                return Err(Rejected(403));
            }
            let grant_epoch = store::sql_u64(req.grant_epoch())?;
            let now = store.now()?;
            if req.expires() <= now || req.expires() > now.saturating_add(TTL + 5) {
                return Err(Rejected(403));
            }
            let phone = hex::encode(req.phone_id());
            let grant = hex::encode(req.grant_id());
            let nonce = hex::encode(req.nonce());
            let (key, min_epoch) = store.active_phone(&phone)?;
            if req.phone() != &key || grant_epoch < min_epoch {
                return Err(Rejected(403));
            }
            if store.is_revoked(&phone, &grant, now)? {
                return Err(Rejected(403));
            }
            // Reject already-seen nonces before PQ verification; only insert after verify.
            if store.is_replayed(&phone, &nonce, now)? {
                return Err(Rejected(409));
            }
            let (verified_nonce, expires) =
                req.verify(&key, broker, now).map_err(|_| Rejected(403))?;
            let token = store.wake(
                &phone,
                &grant,
                grant_epoch,
                &hex::encode(verified_nonce),
                expires,
            )?;
            Ok(Some(Delivery {
                token,
                expires,
                payload: Payload::Reconnect {
                    phone,
                    interactive: req.interactive,
                },
            }))
        }
        _ => Err(Rejected(404)),
    }
}

#[cfg(test)]
mod tests {
    use super::{ct_eq, is_browser_request, is_json_content_type, normalize_ip, ready_pair};

    #[test]
    fn normalize_ip_masks_ipv6_to_slash_64() {
        assert_eq!(normalize_ip("203.0.113.42"), "203.0.113.42");
        assert_eq!(normalize_ip("  203.0.113.42  "), "203.0.113.42");
        assert_eq!(
            normalize_ip("2001:db8:abcd:0012:1111:2222:3333:4444"),
            "2001:db8:abcd:12::/64"
        );
        assert_eq!(
            normalize_ip("2001:db8:abcd:0012:aaaa:bbbb:cccc:dddd"),
            "2001:db8:abcd:12::/64"
        );
        assert_eq!(
            normalize_ip("2001:db8:abcd:0013::1"),
            "2001:db8:abcd:13::/64"
        );
        assert_eq!(normalize_ip("::ffff:192.0.2.5"), "192.0.2.5");
        assert_eq!(normalize_ip("not-an-ip"), "unknown");
    }

    #[test]
    fn ready_pair_validates_hex_lengths() {
        let hex = "0123456789abcdef".repeat(4);
        assert_eq!(
            ready_pair(&format!("/ready/{hex}/{hex}")),
            Some((hex.as_str(), hex.as_str()))
        );
        assert_eq!(ready_pair("/ready/short/short"), None);
    }

    #[test]
    fn browser_headers_and_content_type_checks() {
        assert!(!is_browser_request(None, None));
        assert!(!is_browser_request(None, Some("none")));
        assert!(!is_browser_request(None, Some(" none ")));
        assert!(is_browser_request(Some("https://evil.example"), None));
        assert!(is_browser_request(Some(""), Some("none")));
        assert!(is_browser_request(None, Some("cross-site")));
        assert!(is_browser_request(None, Some("same-site")));
        assert!(is_browser_request(None, Some("same-origin")));
        assert!(is_browser_request(None, Some("")));

        assert!(is_json_content_type(Some("application/json")));
        assert!(is_json_content_type(Some(
            "Application/JSON; charset=utf-8"
        )));
        assert!(!is_json_content_type(Some("text/plain")));
        assert!(!is_json_content_type(Some("application/json-patch+json")));
        assert!(!is_json_content_type(None));

        assert!(ct_eq(&[0x42; 32], &[0x42; 32]));
        let mut other = [0x42; 32];
        other[31] ^= 1;
        assert!(!ct_eq(&[0x42; 32], &other));
    }
}
