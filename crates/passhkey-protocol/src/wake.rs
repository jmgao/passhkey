//! Authorization for reconnect pushes. The wake service receives no private
//! pairing ID, relay capability, or SSH data.
use crate::request_state::MAX_CLOCK_SKEW_SECS;
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use passhkey_crypto::{
    identity::{DeviceIdentityKeyPair as Identity, DeviceIdentityPublicKey as Public},
    random_bytes,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(test)]
mod tests;

mod android_config;
pub use android_config::AndroidConfig;

pub const DEFAULT_WAKE_URL: &str = "https://passhkey.jmgao.dev/api";
pub const TTL: u64 = 30;
pub const MAX_GRANT_LIFETIME_SECS: u64 = 365 * 86_400;
const DOMAIN: &[u8] = b"passhkey/wake/v1/";

/// Canonical broker audience identifier (`SHA-256(canonical_base_url)`).
pub fn service_id(canonical_base_url: &str) -> [u8; 32] {
    Sha256::digest(canonical_base_url.as_bytes()).into()
}

/// SHA-256 digest of an FCM registration token, bound into [`Confirmation`].
pub fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// A mount point is empty (root) or a sequence of unescaped path segments.
/// Check before URL parsing so dot segments cannot change which service is pinned.
pub fn valid_prefix(prefix: &str) -> bool {
    prefix.is_empty()
        || prefix.strip_prefix('/').is_some_and(|path| {
            path.split('/').all(|s| {
                !matches!(s, "" | "." | "..")
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
            })
        })
}

/// Canonical local configuration for both pairing commitments and endpoint URLs.
pub fn base_url(raw: &str) -> Result<String> {
    let rest = raw
        .split_once("://")
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("https"))
        .context("wake URL must use HTTPS")?
        .1;
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let prefix = path.strip_suffix('/').unwrap_or(path);
    ensure!(
        !authority.is_empty()
            && !authority.contains(['@', '\\', '?', '#', '%'])
            && !authority
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
            && valid_prefix(prefix),
        "expected an HTTPS base URL with an optional plain path, without credentials, query or fragment"
    );
    let url = url::Url::parse(raw)?;
    Ok(format!("{}{prefix}", url.origin().ascii_serialization()))
}

// All fields have fixed widths or are explicitly length framed.
fn digest(operation: &[u8], fields: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new().chain_update(DOMAIN).chain_update(operation);
    for bytes in fields {
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(bytes);
    }
    h.finalize().into()
}

fn serialize_bearer<S: serde::Serializer>(
    bytes: &[u8; 32],
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    if s.is_human_readable() {
        let encoded = Zeroizing::new(B64.encode(bytes));
        s.serialize_str(&encoded)
    } else {
        // Fixed-width binary encoding avoids variable-width MessagePack integer
        // arrays leaking the MSB-set byte count through sealed state length.
        s.serialize_bytes(bytes)
    }
}

fn deserialize_bearer<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<[u8; 32], D::Error> {
    struct BearerVisitor;
    impl serde::de::Visitor<'_> for BearerVisitor {
        type Value = [u8; 32];
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("32-byte relay bearer")
        }
        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> std::result::Result<Self::Value, E> {
            v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            let decoded = Zeroizing::new(B64.decode(v.as_bytes()).map_err(E::custom)?);
            decoded
                .as_slice()
                .try_into()
                .map_err(|_| E::invalid_length(decoded.len(), &self))
        }
    }
    if d.is_human_readable() {
        d.deserialize_str(BearerVisitor)
    } else {
        d.deserialize_bytes(BearerVisitor)
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// Phone-side routing capability. Cannot claim the desktop role.
    pub channel: [u8; 32],
    /// One-time QR rendezvous TLS PSK. Never shared with the relay.
    pub key: [u8; 32],
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Target(REDACTED)")
    }
}

/// The QR commits to a locally configured broker; it cannot supply an HTTP URL.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct Invite {
    pub broker: [u8; 32],
    pub target: Target,
}

impl Invite {
    fn hash(&self) -> [u8; 32] {
        digest(
            b"invite",
            &[&self.broker, &self.target.channel, &self.target.key],
        )
    }
}

/// Local endpoint state, never part of the pairing acknowledgement or wake API.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Routed<B> {
    pub credentials: Credentials,
    pub bearer: B,
}

impl<B> std::fmt::Debug for Routed<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Routed(REDACTED)")
    }
}

/// Desktop-side relay room capability, exported from the `passhkey/pair/1` TLS 1.3
/// handshake (never derived from the QR seed).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct DesktopBearer(pub(crate) [u8; 32]);

impl DesktopBearer {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Derive the phone-side bearer (`SHA-256(desktop_bearer)`) required by the
    /// Worker's stateless `RelayRoom` routing.
    pub fn phone_bearer(&self) -> PhoneBearer {
        PhoneBearer(Sha256::digest(self.0).into())
    }
}

impl std::fmt::Debug for DesktopBearer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DesktopBearer(REDACTED)")
    }
}

impl Serialize for DesktopBearer {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        serialize_bearer(&self.0, s)
    }
}

impl<'de> Deserialize<'de> for DesktopBearer {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        deserialize_bearer(d).map(Self)
    }
}

/// Phone-side relay room capability (`SHA-256(desktop_bearer)`).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PhoneBearer(pub(crate) [u8; 32]);

impl PhoneBearer {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl std::fmt::Debug for PhoneBearer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PhoneBearer(REDACTED)")
    }
}

impl Serialize for PhoneBearer {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        serialize_bearer(&self.0, s)
    }
}

impl<'de> Deserialize<'de> for PhoneBearer {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        deserialize_bearer(d).map(Self)
    }
}

/// Public pairing metadata. A wake still requires the paired desktop's signature.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    pub broker: [u8; 32],
    grant: Grant,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credentials(REDACTED)")
    }
}

/// Public, phone-signed authorization to request reconnect pushes.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    id: [u8; 16],
    broker: [u8; 32],
    phone: [u8; 32],
    desktop: [u8; 32],
    invite: [u8; 32],
    epoch: u64,
    issued_at: u64,
    expires: u64,
    signature: String,
}

impl Grant {
    fn digest(&self) -> [u8; 32] {
        digest(
            b"grant",
            &[
                &self.id,
                &self.broker,
                &self.phone,
                &self.desktop,
                &self.invite,
                &self.epoch.to_be_bytes(),
                &self.issued_at.to_be_bytes(),
                &self.expires.to_be_bytes(),
            ],
        )
    }

    pub fn check_lifetime(&self, now: u64) -> Result<()> {
        ensure!(
            self.issued_at <= now.saturating_add(MAX_CLOCK_SKEW_SECS),
            "wake grant issued in the future"
        );
        ensure!(self.expires > self.issued_at, "invalid wake grant lifetime");
        ensure!(
            self.expires - self.issued_at <= MAX_GRANT_LIFETIME_SECS,
            "wake grant lifetime exceeds maximum"
        );
        ensure!(self.expires > now, "expired wake grant");
        ensure!(
            self.expires
                <= now
                    .saturating_add(MAX_GRANT_LIFETIME_SECS)
                    .saturating_add(MAX_CLOCK_SKEW_SECS),
            "wake grant expiry exceeds maximum"
        );
        Ok(())
    }

    pub fn verify(&self, phone: &Public, broker: &[u8; 32], now: u64) -> Result<()> {
        ensure!(self.broker == *broker, "wrong wake broker");
        ensure!(self.phone == phone.sha256_hash(), "wrong wake grant phone");
        self.check_lifetime(now)?;
        let sig = B64.decode(&self.signature)?;
        Public::from_bytes(phone.bytes.clone())?.verify(&self.digest(), &sig)?;
        Ok(())
    }
}

impl Credentials {
    pub fn issue(
        phone: &Identity,
        desktop: &Public,
        invite: &Invite,
        epoch: u64,
        now: u64,
    ) -> Result<Self> {
        let mut grant = Grant {
            id: random_bytes()?,
            broker: invite.broker,
            phone: phone.public_key()?.sha256_hash(),
            desktop: desktop.sha256_hash(),
            invite: invite.hash(),
            epoch,
            issued_at: now,
            expires: now
                .checked_add(MAX_GRANT_LIFETIME_SECS)
                .context("invalid grant time")?,
            signature: String::new(),
        };
        grant.signature = B64.encode(phone.sign(&grant.digest())?);
        Ok(Self {
            broker: invite.broker,
            grant,
        })
    }

    pub fn validate(
        &self,
        phone: &Public,
        desktop: &Public,
        invite: &Invite,
        now: u64,
    ) -> Result<()> {
        ensure!(
            self.broker == invite.broker && self.grant.invite == invite.hash(),
            "wrong invitation"
        );
        ensure!(
            self.grant.desktop == desktop.sha256_hash(),
            "wrong wake grant identities"
        );
        self.grant.verify(phone, &invite.broker, now)
    }

    pub fn grant_id(&self) -> [u8; 16] {
        self.grant.id
    }

    pub fn epoch(&self) -> u64 {
        self.grant.epoch
    }

    pub fn issued_at(&self) -> u64 {
        self.grant.issued_at
    }

    pub fn expires(&self) -> u64 {
        self.grant.expires
    }

    pub fn for_desktop(self, bearer: DesktopBearer) -> Routed<DesktopBearer> {
        Routed {
            credentials: self,
            bearer,
        }
    }

    pub fn for_phone(self, bearer: PhoneBearer) -> Routed<PhoneBearer> {
        Routed {
            credentials: self,
            bearer,
        }
    }

    pub fn revoke(&self, phone: &Identity, min_epoch: u64) -> Result<Revocation> {
        ensure!(self.broker == self.grant.broker, "mismatched wake broker");
        let phone_pk = phone.public_key()?;
        ensure!(phone_pk.sha256_hash() == self.grant.phone, "wrong phone");
        let mut rev = Revocation {
            broker: self.grant.broker,
            phone: phone_pk,
            grant_id: Some(self.grant.id),
            grant_epoch: self.grant.epoch,
            min_epoch,
            expires: self.grant.expires,
            signature: String::new(),
        };
        rev.signature = B64.encode(phone.sign(&rev.digest())?);
        Ok(rev)
    }

    pub fn wake(
        &self,
        phone: &Public,
        desktop: &Identity,
        interactive: bool,
        now: u64,
    ) -> Result<WakeRequest> {
        ensure!(self.broker == self.grant.broker, "mismatched wake broker");
        self.grant.check_lifetime(now)?;
        let expires = now.checked_add(TTL).context("invalid wake time")?;
        ensure!(
            expires <= self.grant.expires,
            "wake grant expired; pair again"
        );
        ensure!(phone.sha256_hash() == self.grant.phone, "wrong phone");
        let phone_key = Public::from_bytes(phone.bytes.clone())?;
        let desktop_key = desktop.public_key()?;
        ensure!(
            desktop_key.sha256_hash() == self.grant.desktop,
            "wrong desktop"
        );
        let mut req = WakeRequest {
            grant: self.grant.clone(),
            phone: phone_key,
            desktop: desktop_key,
            interactive,
            nonce: random_bytes()?,
            expires,
            signature: String::new(),
        };
        req.signature = B64.encode(desktop.sign(&req.digest())?);
        Ok(req)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WakeRequest {
    grant: Grant,
    phone: Public,
    desktop: Public,
    pub interactive: bool,
    nonce: [u8; 12],
    expires: u64,
    signature: String,
}

impl WakeRequest {
    pub fn broker(&self) -> [u8; 32] {
        self.grant.broker
    }
    pub fn phone(&self) -> &Public {
        &self.phone
    }
    pub fn phone_id(&self) -> [u8; 32] {
        self.grant.phone
    }
    pub fn grant_id(&self) -> [u8; 16] {
        self.grant.id
    }
    pub fn grant_epoch(&self) -> u64 {
        self.grant.epoch
    }
    pub fn nonce(&self) -> [u8; 12] {
        self.nonce
    }
    pub fn expires(&self) -> u64 {
        self.expires
    }
    fn digest(&self) -> [u8; 32] {
        digest(
            b"request",
            &[
                &self.grant.digest(),
                &[self.interactive as u8],
                &self.nonce,
                &self.expires.to_be_bytes(),
            ],
        )
    }
    pub fn verify(&self, phone: &Public, broker: &[u8; 32], now: u64) -> Result<([u8; 12], u64)> {
        ensure!(
            self.expires > now && self.expires <= now.saturating_add(TTL + 5),
            "stale wake"
        );
        ensure!(self.expires <= self.grant.expires, "expired grant");
        ensure!(
            self.phone == *phone && self.grant.desktop == self.desktop.sha256_hash(),
            "wrong identities"
        );
        let req_sig = B64.decode(&self.signature)?;
        self.grant.verify(phone, broker, now)?;
        Public::from_bytes(self.desktop.bytes.clone())?.verify(&self.digest(), &req_sig)?;
        Ok((self.nonce, self.expires))
    }

    /// Stateless edge check verifying the embedded `phone` key against `grant.phone`,
    /// broker audience, grant lifetime/expiry, `grant.signature`, and `desktop` signature.
    pub fn verify_self_contained(&self, broker: &[u8; 32], now: u64) -> Result<([u8; 12], u64)> {
        self.verify(&self.phone, broker, now)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub broker: [u8; 32],
    pub phone: Public,
    pub token: String,
    pub min_epoch: u64,
    pub timestamp: u64,
    signature: String,
}
impl Registration {
    pub fn new(
        phone: &Identity,
        broker: [u8; 32],
        token: String,
        min_epoch: u64,
        timestamp: u64,
    ) -> Result<Self> {
        let mut r = Self {
            broker,
            phone: phone.public_key()?,
            token,
            min_epoch,
            timestamp,
            signature: String::new(),
        };
        r.signature = B64.encode(phone.sign(&r.digest())?);
        Ok(r)
    }
    fn digest(&self) -> [u8; 32] {
        digest(
            b"register",
            &[
                &self.broker,
                &self.phone.sha256_hash(),
                self.token.as_bytes(),
                &self.min_epoch.to_be_bytes(),
                &self.timestamp.to_be_bytes(),
            ],
        )
    }
    pub fn verify(&self, broker: &[u8; 32], now: u64) -> Result<()> {
        ensure!(self.broker == *broker, "wrong wake broker");
        ensure!(self.timestamp.abs_diff(now) <= 120, "stale registration");
        ensure!(
            (1..=4096).contains(&self.token.len())
                && self.token.bytes().all(|b| b.is_ascii_graphic()),
            "bad token"
        );
        let sig = B64.decode(&self.signature)?;
        Public::from_bytes(self.phone.bytes.clone())?.verify(&self.digest(), &sig)?;
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmation {
    pub broker: [u8; 32],
    pub phone: Public,
    pub token_hash: [u8; 32],
    pub challenge: String,
    signature: String,
}
impl Confirmation {
    pub fn new(
        phone: &Identity,
        broker: [u8; 32],
        token_hash: [u8; 32],
        challenge: String,
    ) -> Result<Self> {
        let mut r = Self {
            broker,
            phone: phone.public_key()?,
            token_hash,
            challenge,
            signature: String::new(),
        };
        r.signature = B64.encode(phone.sign(&r.digest()?)?);
        Ok(r)
    }
    fn digest(&self) -> Result<[u8; 32]> {
        ensure!(
            self.challenge.len() == 64 && self.challenge.bytes().all(|b| b.is_ascii_hexdigit()),
            "bad challenge"
        );
        Ok(digest(
            b"confirm",
            &[
                &self.broker,
                &self.phone.sha256_hash(),
                &self.token_hash,
                self.challenge.as_bytes(),
            ],
        ))
    }
    pub fn verify(&self, broker: &[u8; 32]) -> Result<()> {
        ensure!(self.broker == *broker, "wrong wake broker");
        let msg = self.digest()?;
        let sig = B64.decode(&self.signature)?;
        Public::from_bytes(self.phone.bytes.clone())?.verify(&msg, &sig)?;
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revocation {
    pub broker: [u8; 32],
    pub phone: Public,
    /// `None` for a standalone `min_epoch` floor advance (with `grant_epoch == 0` and `expires == 0`).
    pub grant_id: Option<[u8; 16]>,
    pub grant_epoch: u64,
    pub min_epoch: u64,
    pub expires: u64,
    signature: String,
}
impl Revocation {
    /// Sign a standalone monotonic `min_epoch` floor advance to collapse older
    /// grant revocations in O(1) broker storage.
    pub fn advance_min_epoch(phone: &Identity, broker: [u8; 32], min_epoch: u64) -> Result<Self> {
        let mut rev = Self {
            broker,
            phone: phone.public_key()?,
            grant_id: None,
            grant_epoch: 0,
            min_epoch,
            expires: 0,
            signature: String::new(),
        };
        rev.signature = B64.encode(phone.sign(&rev.digest())?);
        Ok(rev)
    }

    fn digest(&self) -> [u8; 32] {
        let grant_bytes = self.grant_id.as_ref().map_or(&[][..], |id| id.as_slice());
        digest(
            b"revoke",
            &[
                &self.broker,
                &self.phone.sha256_hash(),
                grant_bytes,
                &self.grant_epoch.to_be_bytes(),
                &self.min_epoch.to_be_bytes(),
                &self.expires.to_be_bytes(),
            ],
        )
    }

    pub fn verify(&self, broker: &[u8; 32]) -> Result<()> {
        ensure!(self.broker == *broker, "wrong wake broker");
        if self.grant_id.is_none() {
            ensure!(
                self.grant_epoch == 0 && self.expires == 0,
                "invalid epoch-only revocation"
            );
        }
        let sig = B64.decode(&self.signature)?;
        Public::from_bytes(self.phone.bytes.clone())?.verify(&self.digest(), &sig)?;
        Ok(())
    }
}
