//! FCM HTTP v1. The RSA credential is only for Google OAuth assertions;
//! device signatures are verified by passhkey-protocol, not Web Crypto.
use crate::{CHALLENGE_TTL, ct_eq, now, read_bounded_response};
use base64::{
    Engine, decoded_len_estimate,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
};
use futures_util::future::{Either, FutureExt, LocalBoxFuture, WeakShared, select};
use passhkey_protocol::wake::TTL;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    pin::pin,
    rc::Rc,
    time::Duration,
};
use wasm_bindgen::JsCast;
use worker::{
    AbortSignal, Delay, Env, Fetch, Headers, Method, Request, RequestInit, RequestRedirect,
    Response, Result,
    js_sys::{self, Uint8Array, futures::JsFuture},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const OAUTH: &str = "https://oauth2.googleapis.com/token";
const SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
const REQUEST_TIMEOUT_MS: u32 = 5000;
const MAX_UPSTREAM_BODY: usize = 16 * 1024;

type RefreshBox = LocalBoxFuture<'static, std::result::Result<Zeroizing<String>, ()>>;

pub enum Payload {
    Challenge(String),
    Reconnect { phone: String, interactive: bool },
}

pub enum SendError {
    Unregistered,
    Failed,
}

#[derive(Deserialize)]
struct FcmErrorEnvelope {
    error: FcmErrorBody,
}

#[derive(Deserialize)]
struct FcmErrorBody {
    #[serde(default)]
    details: Vec<FcmErrorDetail>,
}

#[derive(Deserialize)]
struct FcmErrorDetail {
    #[serde(rename = "errorCode")]
    error_code: Option<String>,
}

fn is_unregistered(status: u16, body: &[u8]) -> bool {
    if status != 404 {
        return false;
    }
    serde_json::from_slice::<FcmErrorEnvelope>(body)
        .map(|e| {
            e.error
                .details
                .iter()
                .any(|d| d.error_code.as_deref() == Some("UNREGISTERED"))
        })
        .unwrap_or(false)
}

pub struct Delivery {
    pub token: String,
    pub expires: u64,
    pub payload: Payload,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct Access {
    access_token: String,
    expires_in: u64,
}

struct FcmInner {
    client_email: String,
    private_key: worker::Secret,
    signing_key: RefCell<Option<([u8; 32], web_sys::CryptoKey)>>,
    access: RefCell<Option<(Zeroizing<String>, u64)>>,
    refreshing: RefCell<Option<(u64, WeakShared<RefreshBox>)>>,
    next_refresh_id: Cell<u64>,
}

struct ClearRefresh {
    inner: Rc<FcmInner>,
    id: u64,
}

impl Drop for ClearRefresh {
    fn drop(&mut self) {
        self.inner
            .refreshing
            .borrow_mut()
            .take_if(|(id, _)| *id == self.id);
    }
}

impl FcmInner {
    async fn signing_key(&self, crypto: &web_sys::SubtleCrypto) -> Result<web_sys::CryptoKey> {
        let raw_pem = Zeroizing::new(self.private_key.to_string());
        let fingerprint: [u8; 32] = Sha256::digest(raw_pem.as_bytes()).into();
        if let Some((cached_fp, key)) = self.signing_key.borrow().as_ref()
            && ct_eq(cached_fp, &fingerprint)
        {
            return Ok(key.clone());
        }
        let mut pem = Zeroizing::new(String::with_capacity(raw_pem.len()));
        for line in raw_pem.lines() {
            if !line.starts_with("-----") {
                pem.push_str(line);
            }
        }
        drop(raw_pem);
        let mut der = Zeroizing::new(vec![0u8; decoded_len_estimate(pem.len())]);
        let len = STANDARD
            .decode_slice(pem.as_bytes(), &mut der)
            .map_err(|_| "invalid signing key")?;
        drop(pem);
        let algorithm = js_sys::JSON::parse(r#"{"name":"RSASSA-PKCS1-v1_5","hash":"SHA-256"}"#)?;
        let der_js = Uint8Array::from(&der[..len]);
        let imported = match crypto.import_key_with_object(
            "pkcs8",
            &der_js,
            algorithm.unchecked_ref(),
            false,
            &js_sys::Array::of1(&"sign".into()),
        ) {
            Ok(promise) => JsFuture::from(promise).await,
            Err(err) => Err(err),
        };
        der_js.fill(0, 0, der_js.length());
        drop(der);
        let key: web_sys::CryptoKey = imported?.dyn_into()?;
        self.signing_key.replace(Some((fingerprint, key.clone())));
        Ok(key)
    }

    async fn assertion(&self, time: u64) -> Result<Zeroizing<String>> {
        let crypto = js_sys::global()
            .unchecked_into::<web_sys::WorkerGlobalScope>()
            .crypto()?
            .subtle();
        let key = self.signing_key(&crypto).await?;
        let header = B64.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims_json = Zeroizing::new(
            json!({
                "iss": self.client_email,
                "scope": SCOPE,
                "aud": OAUTH,
                "iat": time,
                "exp": time + 3600
            })
            .to_string(),
        );
        let claims = Zeroizing::new(B64.encode(claims_json.as_bytes()));
        let mut unsigned = Zeroizing::new(String::with_capacity(header.len() + 1 + claims.len()));
        unsigned.push_str(&header);
        unsigned.push('.');
        unsigned.push_str(&claims);
        let signature = JsFuture::from(crypto.sign_with_str_and_u8_array(
            "RSASSA-PKCS1-v1_5",
            &key,
            unsigned.as_bytes(),
        )?)
        .await?;
        let sig_js = Uint8Array::new(&signature);
        let mut sig_bytes = Zeroizing::new(vec![0u8; sig_js.length() as usize]);
        sig_js.copy_to(&mut sig_bytes);
        sig_js.fill(0, 0, sig_js.length());
        let sig_b64 = Zeroizing::new(B64.encode(&*sig_bytes));
        let mut jwt = Zeroizing::new(String::with_capacity(unsigned.len() + 1 + sig_b64.len()));
        jwt.push_str(&unsigned);
        jwt.push('.');
        jwt.push_str(&sig_b64);
        Ok(jwt)
    }

    async fn refresh_bearer(&self) -> Result<Zeroizing<String>> {
        let time = now();
        let assertion = self.assertion(time).await?;
        let mut body = Zeroizing::new(String::with_capacity(96 + assertion.len()));
        url::form_urlencoded::Serializer::new(&mut *body)
            .append_pair("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
            .append_pair("assertion", &assertion)
            .finish();
        drop(assertion);
        // Use a dedicated timeout so one caller's nearly expired deadline
        // cannot abort a refresh shared with concurrent DO requests.
        let signal: AbortSignal = web_sys::AbortSignal::timeout_with_u32(REQUEST_TIMEOUT_MS).into();
        let mut response = post(OAUTH, &body, None, &signal).await?;
        drop(body);
        if !(200..300).contains(&response.status_code()) {
            let _ = read_bounded_response(&mut response, MAX_UPSTREAM_BODY).await;
            return Err("OAuth failed".into());
        }
        let resp_body = read_bounded_response(&mut response, MAX_UPSTREAM_BODY).await?;
        let mut access: Access = serde_json::from_slice(&resp_body)?;
        if access.access_token.is_empty() || access.expires_in <= 30 {
            return Err("invalid OAuth response".into());
        }
        let token = Zeroizing::new(std::mem::take(&mut access.access_token));
        self.access.replace(Some((
            token.clone(),
            time + access.expires_in.min(3600) - 30,
        )));
        Ok(token)
    }
}

pub struct Fcm {
    endpoint: String,
    inner: Rc<FcmInner>,
}

impl Fcm {
    pub fn new(env: &Env) -> Option<Self> {
        let project = env.secret("FCM_PROJECT_ID").ok()?.to_string();
        let client_email = env.secret("FCM_CLIENT_EMAIL").ok()?.to_string();
        let private_key = env.secret("FCM_PRIVATE_KEY").ok()?;
        if project.is_empty()
            || !project
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            || client_email.is_empty()
        {
            return None;
        }
        Some(Self {
            endpoint: format!("https://fcm.googleapis.com/v1/projects/{project}/messages:send"),
            inner: Rc::new(FcmInner {
                client_email,
                private_key,
                signing_key: RefCell::default(),
                access: RefCell::default(),
                refreshing: RefCell::default(),
                next_refresh_id: Cell::new(0),
            }),
        })
    }

    async fn bearer(&self, timeout: Duration) -> Result<Zeroizing<String>> {
        let time = now();
        if let Some((token, refresh)) = self.inner.access.borrow().as_ref()
            && *refresh > time
        {
            return Ok(token.clone());
        }
        let existing = self
            .inner
            .refreshing
            .borrow()
            .as_ref()
            .and_then(|(_, weak)| weak.upgrade());
        let shared = match existing {
            Some(fut) => fut,
            None => {
                let id = self.inner.next_refresh_id.get().wrapping_add(1);
                self.inner.next_refresh_id.set(id);
                let inner = Rc::clone(&self.inner);
                let fut = async move {
                    let _guard = ClearRefresh {
                        inner: Rc::clone(&inner),
                        id,
                    };
                    inner.refresh_bearer().await.map_err(|_| ())
                }
                .boxed_local()
                .shared();
                let weak = fut.downgrade().map(|w| (id, w));
                self.inner.refreshing.replace(weak);
                fut
            }
        };
        match select(shared, pin!(Delay::from(timeout))).await {
            Either::Left((Ok(token), _)) => Ok(token),
            _ => Err("OAuth failed".into()),
        }
    }

    pub async fn send(&self, delivery: &Delivery) -> std::result::Result<(), SendError> {
        let raw_signal = web_sys::AbortSignal::timeout_with_u32(REQUEST_TIMEOUT_MS);
        let signal: AbortSignal = raw_signal.clone().into();
        let deadline_ms = js_sys::Date::now() + f64::from(REQUEST_TIMEOUT_MS);
        let (data, high, limit) = match &delivery.payload {
            Payload::Challenge(proof) => {
                (json!({"passhkey_challenge": proof}), false, CHALLENGE_TTL)
            }
            Payload::Reconnect { interactive, .. } => {
                (json!({"passhkey_wake": "reconnect"}), *interactive, TTL + 5)
            }
        };
        // Only a definite authentication rejection is safe to retry.
        for _ in 0..2 {
            let remaining_ms = (deadline_ms - js_sys::Date::now())
                .clamp(0.0, f64::from(REQUEST_TIMEOUT_MS)) as u64;
            if raw_signal.aborted() || remaining_ms == 0 {
                return Err(SendError::Failed);
            }
            let bearer = self
                .bearer(Duration::from_millis(remaining_ms))
                .await
                .map_err(|_| SendError::Failed)?;
            if raw_signal.aborted() {
                return Err(SendError::Failed);
            }
            let ttl = delivery.expires.saturating_sub(now()).min(limit);
            if ttl == 0 {
                return Err(SendError::Failed);
            }
            let body = Zeroizing::new(
                json!({"message": {
                    "token": delivery.token,
                    "android": { "priority": if high { "HIGH" } else { "NORMAL" }, "ttl": format!("{ttl}s") },
                    "data": data
                }})
                .to_string(),
            );
            let mut response = post(&self.endpoint, &body, Some(&bearer), &signal)
                .await
                .map_err(|_| SendError::Failed)?;
            drop(body);
            let status = response.status_code();
            let resp_body = read_bounded_response(&mut response, MAX_UPSTREAM_BODY)
                .await
                .unwrap_or_default();
            if status == 401 {
                self.inner
                    .access
                    .borrow_mut()
                    .take_if(|(cached, _)| cached.as_str() == bearer.as_str());
                continue;
            }
            if (200..300).contains(&status) {
                return Ok(());
            }
            if is_unregistered(status, &resp_body) {
                return Err(SendError::Unregistered);
            }
            break;
        }
        Err(SendError::Failed)
    }
}

async fn post(
    url: &str,
    body: &str,
    bearer: Option<&str>,
    signal: &AbortSignal,
) -> Result<Response> {
    let headers = Headers::new();
    if let Some(token) = bearer {
        headers.set("Content-Type", "application/json")?;
        let auth = Zeroizing::new(format!("Bearer {token}"));
        headers.set("Authorization", &auth)?;
    } else {
        headers.set("Content-Type", "application/x-www-form-urlencoded")?;
    }
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_redirect(RequestRedirect::Manual)
        .with_headers(headers)
        .with_body(Some(body.into()));
    Fetch::Request(Request::new_with_init(url, &init)?)
        .send_with_signal(signal)
        .await
}
