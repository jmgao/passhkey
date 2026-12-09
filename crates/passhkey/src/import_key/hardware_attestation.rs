//! By default verification precedes delivery of wrapped private material and pairing completion.
//! Trust anchors are bundled from https://android.googleapis.com/attestation/root, never supplied
//! by peers.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use foreign_types::ForeignTypeRef;
use openssl::{
    asn1::{Asn1Object, Asn1OctetStringRef, Asn1Time},
    nid::Nid,
    pkey::{Id, PKey, Public},
    stack::Stack,
    x509::{
        X509, X509ExtendedKeyUsage, X509Ref, X509StoreContext, store::X509StoreBuilder,
        verify::X509VerifyParam,
    },
};
use openssl_sys as ffi;
use passhkey_crypto::keys::{HardwareSecurityLevel, SshKeyAlgorithm};
use passhkey_protocol::{https::Web, unix_now};
use ssh_key::{HashAlg, SshSig};
use std::{
    collections::{HashMap, HashSet},
    ffi::c_int,
    time::Duration,
};
use yasna::Tag;

type PublicKey = PKey<Public>;

const ROOTS: [&[u8]; 2] = [
    include_bytes!("roots/google-rsa.der"),
    include_bytes!("roots/google-ec.der"),
];
const KEY_DESCRIPTION: &str = "1.3.6.1.4.1.11129.2.1.17";
const TAG_ATTESTATION_APPLICATION_ID: u64 = 709;
const TAG_RSA_OAEP_MGF_DIGEST: u64 = 203;
const GOOGLE_REVOCATION_STATUS_URL: &str = "https://android.googleapis.com/attestation/status";
const GOOGLE_REVOCATION_MAX_BYTES: usize = 4 * 1024 * 1024;
const ATTESTATION_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Default Android package name expected in `attestationApplicationId` (tag 709).
pub const DEFAULT_APP_PACKAGE: &str = "dev.jmgao.passhkey";

/// DER certificate hashes in P-521, ML-DSA-87 order. Empty before release key generation.
pub const DEFAULT_APP_SIGNING_CERT_SHA256: &[[u8; 32]] = {
    let pins = include_bytes!("roots/apk-signing.sha256");
    assert!(
        matches!(pins.len(), 0 | 64),
        "expected both APK certificate pins"
    );
    pins.as_chunks::<32>().0
};

pub const GRAPHENEOS_ATTESTATION_URL: &str = "https://grapheneos.org/attestation.json";
pub const GRAPHENEOS_ATTESTATION_SIG_URL: &str = "https://grapheneos.org/attestation.json.sig";
pub const GRAPHENEOS_MIN_TIMESTAMP: u64 = 1_796_854_324;
pub const GRAPHENEOS_MAX_FUTURE_SKEW_SECS: u64 = 86_400;
const GRAPHENEOS_SSHSIG_NAMESPACE: &str = "attestation keys";
const GRAPHENEOS_MAX_JSON_BYTES: usize = 256 * 1024;
const GRAPHENEOS_MAX_SIG_BYTES: usize = 16 * 1024;
// Pinned from https://grapheneos.org/allowed_signers (contact@grapheneos.org):
// - SHA256:76bgcCAUVFSZK6VuQm/f1VyzoXGATL7R9ib+b8RIzDc (ecdsa-sha2-nistp521)
// - SHA256:AhgHif0mei+9aNyKLfMZBh2yptHdw/aN7Tlh/j2eFwM (ssh-ed25519)
const GRAPHENEOS_ALLOWED_SIGNERS: [&str; 2] = [
    "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAAFnz739xXfxQWo8zmkThz7ZTDoVm+tVR+6CVzeB1Z4WyFNgShqgOyOejb+UqXvfs8XgCteyy3qVKRxeMY4MCMhrgHKm9da+uK5dw6Vvdu8jgTIObdwYHs2oc1+RWnzIKsg+XlCGdIHwkJ4jIvUWXyFd/oFDtxRbbUSVTCyg1QtcQyhkw==",
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIUg/m5CoP83b0rfSCzYSVA4cw4ir49io5GPoxbgxdJE",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestedPackageInfo {
    pub package_name: String,
    pub version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationApplicationId {
    pub packages: Vec<AttestedPackageInfo>,
    pub signature_digests: Vec<[u8; 32]>,
}

/// Policy pinning the attested Android app package and signing certificate SHA-256 digests
/// parsed from `softwareEnforced` tag 709 (`attestationApplicationId`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedAppPolicy {
    pub package_name: String,
    pub signing_cert_sha256_digests: Vec<[u8; 32]>,
}

impl ExpectedAppPolicy {
    /// Validate that this policy is ready to enforce, failing closed with an actionable error
    /// when no signing certificate digest is configured.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.package_name.is_empty()
                && !self
                    .package_name
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace()),
            "invalid attestation app_package: must be non-empty without whitespace or control characters"
        );
        ensure!(
            !self.signing_cert_sha256_digests.is_empty(),
            "Android app signing certificate pinning is enabled, but no signing certificate SHA-256 digest is configured for this package; set [attestation] app_signing_cert_sha256 = [\"<64-hex>\"] or disable_app_pinning = true in config.toml (or pass the CLI override)"
        );
        Ok(())
    }

    pub fn verify(&self, app_id: Option<&AttestationApplicationId>) -> Result<()> {
        self.validate()?;
        let app_id = app_id.context(
            "missing attestationApplicationId (tag 709) in softwareEnforced authorization list",
        )?;
        ensure!(
            app_id.packages.len() == 1 && app_id.packages[0].package_name == self.package_name,
            "attested Android package does not match expected app policy"
        );
        ensure!(
            !app_id.signature_digests.is_empty()
                && app_id
                    .signature_digests
                    .iter()
                    .all(|digest| self.signing_cert_sha256_digests.contains(digest)),
            "attested Android app signing certificate digest does not match expected app policy"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationPolicy {
    /// `Some` enforces package and APK signing certificate pinning; `None` disables app pinning.
    pub expected_app: Option<ExpectedAppPolicy>,
    /// Allow `SelfSigned` locked devices whose `verifiedBootKey` is in GrapheneOS's signed list.
    pub trust_grapheneos: bool,
    /// User-configured 32-byte non-zero AVB `verifiedBootKey` SHA-256 digests for `SelfSigned`.
    pub allowed_verified_boot_keys: Vec<[u8; 32]>,
    /// Optional persisted monotonic floor for GrapheneOS `attestation.json` `timestamp`.
    pub min_grapheneos_timestamp: Option<u64>,
}

impl Default for AttestationPolicy {
    fn default() -> Self {
        Self {
            expected_app: Some(ExpectedAppPolicy {
                package_name: DEFAULT_APP_PACKAGE.to_owned(),
                signing_cert_sha256_digests: DEFAULT_APP_SIGNING_CERT_SHA256.to_vec(),
            }),
            trust_grapheneos: true,
            allowed_verified_boot_keys: Vec::new(),
            min_grapheneos_timestamp: None,
        }
    }
}

impl AttestationPolicy {
    pub fn validate(&self) -> Result<()> {
        if let Some(app) = &self.expected_app {
            app.validate()?;
        }
        ensure!(
            self.allowed_verified_boot_keys
                .iter()
                .all(|k| *k != [0u8; 32]),
            "allowed_verified_boot_keys must not contain an all-zero digest"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfSignedSource {
    Allowlist,
    GrapheneOs,
}

impl SelfSignedSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowlist => "allowlist",
            Self::GrapheneOs => "GrapheneOS",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedBootState {
    Verified,
    SelfSigned {
        source: SelfSignedSource,
        verified_boot_key: [u8; 32],
    },
}

impl VerifiedBootState {
    pub fn describe(&self) -> String {
        match self {
            Self::Verified => "Verified (locked)".to_owned(),
            Self::SelfSigned {
                source,
                verified_boot_key,
            } => format!(
                "SelfSigned ({}, locked, verified_boot_key={})",
                source.as_str(),
                hex::encode(verified_boot_key)
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAttestation {
    pub app_id: Option<AttestationApplicationId>,
    pub security_level: HardwareSecurityLevel,
    pub boot_state: VerifiedBootState,
    pub grapheneos_timestamp: Option<u64>,
}

impl VerifiedAttestation {
    /// Format sanitized, human-readable attestation lines for CLI display
    /// (aligned with `confirm_paired_phone`'s 18-column label layout).
    pub fn format_lines(&self, app_pinned: bool) -> String {
        use crate::util::sanitize_terminal_str_limited;
        use std::fmt::Write;

        let (pkgs, digests) = match &self.app_id {
            Some(app_id) => (
                app_id
                    .packages
                    .iter()
                    .map(|p| {
                        format!(
                            "{} (v{})",
                            sanitize_terminal_str_limited(&p.package_name, 128),
                            p.version
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
                app_id
                    .signature_digests
                    .iter()
                    .map(hex::encode)
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            None => ("(absent)".to_owned(), "(absent)".to_owned()),
        };
        let pinning = if app_pinned {
            "matched configured pin"
        } else {
            "DISABLED (not pinned)"
        };
        let mut out = String::new();
        writeln!(out, "  Security level    : {:?}", self.security_level).unwrap();
        writeln!(out, "  Boot state        : {}", self.boot_state.describe()).unwrap();
        writeln!(out, "  Attested app      : {pkgs}").unwrap();
        writeln!(out, "  App signing SHA256: {digests}").unwrap();
        writeln!(out, "  App pinning       : {pinning}").unwrap();
        out
    }
}

pub struct VerifiedWrappingKey {
    pub key: PublicKey,
    pub app_id: Option<AttestationApplicationId>,
    pub security_level: HardwareSecurityLevel,
    pub boot_state: VerifiedBootState,
    pub grapheneos_timestamp: Option<u64>,
}

impl VerifiedWrappingKey {
    pub fn attestation(&self) -> VerifiedAttestation {
        VerifiedAttestation {
            app_id: self.app_id.clone(),
            security_level: self.security_level,
            boot_state: self.boot_state,
            grapheneos_timestamp: self.grapheneos_timestamp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedKeyKind {
    WrappingRsa { key_bits: u32 },
    PairingEcP256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RawBootState {
    Verified,
    SelfSigned([u8; 32]),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedKeyDescription {
    app_id: Option<AttestationApplicationId>,
    security_level: HardwareSecurityLevel,
    boot_state: RawBootState,
}

fn parse_attestation_application_id(sw_der: &[u8]) -> Result<Option<AttestationApplicationId>> {
    let fields = yasna::parse_der(sw_der, |r| {
        r.collect_sequence_of(|v| Ok((v.lookahead_tag()?, v.read_der()?)))
    })
    .map_err(|_| anyhow::anyhow!("invalid softwareEnforced authorizations"))?;
    let mut it = fields
        .iter()
        .filter(|(tag, _)| *tag == Tag::context(TAG_ATTESTATION_APPLICATION_ID));
    let Some((_, tagged_der)) = it.next() else {
        return Ok(None);
    };
    ensure!(
        it.next().is_none(),
        "duplicate attestationApplicationId authorization"
    );
    let inner_der = yasna::parse_der(tagged_der, |r| {
        r.read_tagged(Tag::context(TAG_ATTESTATION_APPLICATION_ID), |v| {
            v.read_bytes()
        })
    })
    .map_err(|_| anyhow::anyhow!("invalid attestationApplicationId tag 709"))?;
    let (raw_packages, raw_digests) = yasna::parse_der(&inner_der, |r| {
        r.read_sequence(|s| {
            let pkgs = s.next().collect_set_of(|p| {
                p.read_sequence(|ps| {
                    let name = ps.next().read_bytes()?;
                    let version = ps.next().read_u64()?;
                    Ok((name, version))
                })
            })?;
            let digests = s.next().collect_set_of(|d| d.read_bytes())?;
            Ok((pkgs, digests))
        })
    })
    .map_err(|_| anyhow::anyhow!("invalid AttestationApplicationId DER structure"))?;
    ensure!(
        !raw_packages.is_empty(),
        "AttestationApplicationId has empty package_infos"
    );
    ensure!(
        !raw_digests.is_empty(),
        "AttestationApplicationId has empty signature_digests"
    );
    let mut packages = Vec::with_capacity(raw_packages.len());
    for (name_bytes, version) in raw_packages {
        let package_name = String::from_utf8(name_bytes)
            .map_err(|_| anyhow::anyhow!("non-UTF-8 package_name in AttestationApplicationId"))?;
        ensure!(
            !package_name.is_empty(),
            "empty package_name in AttestationApplicationId"
        );
        packages.push(AttestedPackageInfo {
            package_name,
            version,
        });
    }
    let mut signature_digests = Vec::with_capacity(raw_digests.len());
    for digest in raw_digests {
        let arr: [u8; 32] = digest.try_into().map_err(|_| {
            anyhow::anyhow!("AttestationApplicationId signature digest must be 32-byte SHA-256")
        })?;
        signature_digests.push(arr);
    }
    Ok(Some(AttestationApplicationId {
        packages,
        signature_digests,
    }))
}

fn hardware(
    data: &[u8],
    challenge: &[u8; 32],
    kind: ExpectedKeyKind,
    expected_app: Option<&ExpectedAppPolicy>,
) -> Result<ParsedKeyDescription> {
    let (att_version, att, km_version, km, nonce, sw, hw) = yasna::parse_der(data, |r| {
        r.read_sequence(|s| {
            let att_version = s.next().read_u64()?;
            let att = s.next().read_enum()?;
            let km_version = s.next().read_u64()?;
            let km = s.next().read_enum()?;
            let nonce = s.next().read_bytes()?;
            s.next().read_bytes()?;
            let sw = s.next().read_der()?;
            Ok((
                att_version,
                att,
                km_version,
                km,
                nonce,
                sw,
                s.next().read_der()?,
            ))
        })
    })
    .map_err(|_| anyhow::anyhow!("invalid Android KeyDescription"))?;
    // Keymaster 4.0 uses attestationVersion 3 and keymasterVersion 4 (4.1 = 41, KeyMint 1.0 = 100).
    ensure!(
        att_version >= 3 && km_version >= 4,
        "unsupported Android attestation/KeyMint version ({att_version}/{km_version})"
    );
    ensure!(
        att == km,
        "attestationSecurityLevel and keymintSecurityLevel must match"
    );
    let security_level = match km {
        1 => HardwareSecurityLevel::Tee,
        2 => HardwareSecurityLevel::StrongBox,
        _ => bail!("not a fresh hardware attestation"),
    };
    ensure!(nonce == challenge, "not a fresh hardware attestation");

    let app_id = parse_attestation_application_id(&sw)?;
    if let Some(policy) = expected_app {
        policy.verify(app_id.as_ref())?;
    }

    let fields = yasna::parse_der(&hw, |r| {
        r.collect_sequence_of(|v| Ok((v.lookahead_tag()?, v.read_der()?)))
    })
    .map_err(|_| anyhow::anyhow!("invalid hardware authorizations"))?;
    let opt_field = |t: u64| -> Result<Option<&[u8]>> {
        let mut it = fields.iter().filter(|(tag, _)| *tag == Tag::context(t));
        let Some((_, der)) = it.next() else {
            return Ok(None);
        };
        ensure!(it.next().is_none(), "duplicate hardware authorization {t}");
        Ok(Some(der.as_slice()))
    };
    let field = |t: u64| -> Result<&[u8]> {
        opt_field(t)?.with_context(|| format!("missing hardware authorization {t}"))
    };
    let int = |t| -> Result<u64> {
        yasna::parse_der(field(t)?, |r| {
            r.read_tagged(Tag::context(t), |v| v.read_u64())
        })
        .map_err(|_| anyhow::anyhow!("invalid authorization {t}"))
    };
    let parse_set = |t: u64, der: &[u8]| -> Result<Vec<u64>> {
        yasna::parse_der(der, |r| {
            r.read_tagged(Tag::context(t), |v| v.collect_set_of(|n| n.read_u64()))
        })
        .map_err(|_| anyhow::anyhow!("invalid authorization set {t}"))
    };
    let set = |t| -> Result<Vec<u64>> { parse_set(t, field(t)?) };

    match kind {
        ExpectedKeyKind::WrappingRsa { key_bits } => {
            ensure!(
                (key_bits >= 2048
                    || (key_bits == 1024 && security_level == HardwareSecurityLevel::Tee))
                    && set(1)? == [5]
                    && int(2)? == 1
                    && int(3)? == u64::from(key_bits)
                    && int(702)? == 0
                    && set(5)? == [4]
                    && set(6)? == [2],
                "not a hardware-generated RSA wrapping-only key with SHA-256 OAEP"
            );
            // SecureKeyWrapper uses OAEP-SHA256 with MGF1-SHA1 (KeyMint Digest::SHA1 = 2).
            if let Some(mgf_der) = opt_field(TAG_RSA_OAEP_MGF_DIGEST)? {
                let mgf_digests = parse_set(TAG_RSA_OAEP_MGF_DIGEST, mgf_der)?;
                ensure!(
                    mgf_digests.contains(&2),
                    "wrapping key RSA_OAEP_MGF_DIGEST does not permit MGF1-SHA1"
                );
            }
        }
        ExpectedKeyKind::PairingEcP256 => {
            ensure!(
                set(1)? == [2]
                    && int(2)? == 3
                    && int(3)? == 256
                    && set(5)? == [4]
                    && int(10)? == 1
                    && int(702)? == 0,
                "not a hardware-generated EC P-256 signing-only key with SHA-256"
            );
        }
    }

    let (boot_key_raw, locked, boot, boot_hash_raw) = yasna::parse_der(field(704)?, |r| {
        r.read_tagged(Tag::context(704), |v| {
            v.read_sequence(|s| {
                let boot_key = s.next().read_bytes()?;
                let lock = s.next().read_bool()?;
                let state = s.next().read_enum()?;
                // Mandatory in attestationVersion >= 3.
                let boot_hash = s.next().read_bytes()?;
                Ok((boot_key, lock, state, boot_hash))
            })
        })
    })
    .map_err(|_| anyhow::anyhow!("invalid verified boot evidence"))?;
    let verified_boot_key: [u8; 32] = boot_key_raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("verifiedBootKey must be 32 bytes"))?;
    ensure!(
        verified_boot_key != [0u8; 32],
        "verifiedBootKey must not be all-zero"
    );
    let verified_boot_hash: [u8; 32] = boot_hash_raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("verifiedBootHash must be 32 bytes"))?;
    ensure!(
        verified_boot_hash != [0u8; 32],
        "verifiedBootHash must not be all-zero"
    );
    ensure!(locked, "verified boot on a locked phone is required");
    let boot_state = match boot {
        0 => RawBootState::Verified,
        1 => RawBootState::SelfSigned(verified_boot_key),
        _ => bail!("verified boot on a locked phone is required"),
    };

    Ok(ParsedKeyDescription {
        app_id,
        security_level,
        boot_state,
    })
}

fn decode_cert(s: &str) -> Result<X509> {
    ensure!(s.len() <= 24000, "certificate too large");
    let der = STANDARD.decode(s)?;
    let cert = X509::from_der(&der)?;
    ensure!(
        cert.to_der()? == der,
        "non-canonical or trailing certificate data"
    );
    Ok(cert)
}

fn rsa_recipient(cert: &X509Ref, target: SshKeyAlgorithm) -> Result<PublicKey> {
    let pk = cert.public_key()?;
    ensure!(
        pk.id() == Id::RSA
            && ((2048..=8192).contains(&pk.bits())
                || (pk.bits() == 1024 && target == SshKeyAlgorithm::Rsa4096)),
        "invalid RSA wrapping key"
    );
    Ok(pk)
}

fn ec_p256_pairing_key(cert: &X509Ref) -> Result<PublicKey> {
    let pk = cert.public_key()?;
    ensure!(
        pk.id() == Id::EC
            && pk.bits() == 256
            && pk.ec_key()?.group().curve_name() == Some(Nid::X9_62_PRIME256V1),
        "invalid EC P-256 pairing attestation key"
    );
    Ok(pk)
}

/// Explicit CLI opt-out only. Parse the first certificate as a public-key container;
/// authenticity of this reply comes from pairing, not an independent hardware proof.
pub fn unverified_wrapping_key(chain: &[String], target: SshKeyAlgorithm) -> Result<PublicKey> {
    ensure!(
        (1..=10).contains(&chain.len()),
        "missing or invalid wrapping-key certificate"
    );
    let cert = decode_cert(&chain[0])?;
    let key = rsa_recipient(&cert, target)?;
    if key.bits() == 1024 {
        // SAFETY: OpenSSL queries the extension cache of this live certificate.
        let flags = unsafe { ffi::X509_get_extension_flags(cert.as_ptr()) };
        ensure!(
            flags & (ffi::EXFLAG_CA | ffi::EXFLAG_INVALID) == 0,
            "invalid RSA-1024 staging certificate"
        );
    }
    Ok(key)
}

fn modern_signature(cert: &X509Ref) -> bool {
    // `https::modern_signature` validates the signature OID and, for RSASSA-PSS,
    // strictly validates canonical DER `RSASSA-PSS-params` (SHA-2 hash & MGF1,
    // non-negative salt, trailer == 1). Here we also require `tbsCertificate.signature`
    // to match the outer `signatureAlgorithm` byte-for-byte.
    if !passhkey_protocol::https::modern_signature(cert) {
        return false;
    }
    if cert.signature_algorithm().object().nid() != Nid::RSASSAPSS {
        return true;
    }
    let Ok(der) = cert.to_der() else {
        return false;
    };
    let Ok((tbs_der, outer_alg_der)) = yasna::parse_der(&der, |r| {
        r.read_sequence(|s| {
            let tbs = s.next().read_der()?;
            let alg = s.next().read_der()?;
            let _sig = s.next().read_der()?;
            Ok((tbs, alg))
        })
    }) else {
        return false;
    };
    let Ok(tbs_fields) = yasna::parse_der(&tbs_der, |r| {
        r.collect_sequence_of(|v| Ok((v.lookahead_tag()?, v.read_der()?)))
    }) else {
        return false;
    };
    let sig_idx = if tbs_fields
        .first()
        .is_some_and(|(t, _)| *t == Tag::context(0))
    {
        2
    } else {
        1
    };
    let Some((_, tbs_alg_der)) = tbs_fields.get(sig_idx) else {
        return false;
    };
    *tbs_alg_der == outer_alg_der
}

// The safe bindings do not expose arbitrary certificate extensions.
fn extension_value<'a>(cert: &'a X509Ref, oid: &str) -> Result<Option<&'a [u8]>> {
    let object = Asn1Object::from_str(oid)?;
    // SAFETY: both objects live through these non-mutating calls. Only borrow a valid
    // extension and return a slice tied to the lifetime of the owning certificate.
    unsafe {
        let index = ffi::X509_get_ext_by_OBJ(cert.as_ptr(), object.as_ptr(), -1);
        if index < 0 {
            return Ok(None);
        }
        ensure!(
            ffi::X509_get_ext_by_OBJ(cert.as_ptr(), object.as_ptr(), index) < 0,
            "duplicate certificate extension {oid}"
        );
        let ext = ffi::X509_get_ext(cert.as_ptr(), index);
        ensure!(!ext.is_null(), "missing extension");
        let data = ffi::X509_EXTENSION_get_data(ext);
        ensure!(!data.is_null(), "missing extension data");
        Ok(Some(Asn1OctetStringRef::from_ptr(data).as_slice()))
    }
}

fn key_description(cert: &X509Ref) -> Result<Option<&[u8]>> {
    extension_value(cert, KEY_DESCRIPTION)
}

// openssl-sys does not expose the per-context verification callback.
unsafe extern "C" {
    fn X509_STORE_CTX_set_verify_cb(
        ctx: *mut ffi::X509_STORE_CTX,
        callback: unsafe extern "C" fn(c_int, *mut ffi::X509_STORE_CTX) -> c_int,
    );
}

unsafe extern "C" fn allow_small_wrapping_leaf(ok: c_int, ctx: *mut ffi::X509_STORE_CTX) -> c_int {
    // SAFETY: OpenSSL passes the live verification context for this callback.
    unsafe {
        if ok == 0
            && ffi::X509_STORE_CTX_get_error_depth(ctx) == 0
            && ffi::X509_STORE_CTX_get_error(ctx) == ffi::X509_V_ERR_EE_KEY_TOO_SMALL
        {
            // Do not leave a waivable error on the context for later callbacks.
            ffi::X509_STORE_CTX_set_error(ctx, ffi::X509_V_OK);
            return 1;
        }
    }
    ok
}

fn verify_path(
    leaf: &X509Ref,
    issuers: &[String],
    anchors: &[&[u8]],
    small_wrapping_leaf: bool,
) -> Result<Vec<X509>> {
    let mut store = X509StoreBuilder::new()?;
    let mut param = X509VerifyParam::new()?;
    // Standalone X509StoreContext defaults auth_level to -1 (disabled); enforce >= 112-bit security.
    param.set_auth_level(2);
    store.set_param(&param)?;
    for anchor in anchors {
        store.add_cert(X509::from_der(anchor)?)?;
    }
    let mut untrusted = Stack::new()?;
    for cert in issuers {
        untrusted.push(decode_cert(cert)?)?;
    }
    let path = X509StoreContext::new()?
        .init(&store.build(), leaf, &untrusted, |ctx| {
            if small_wrapping_leaf {
                // SAFETY: this context is initialized for the exact RSA-1024 leaf
                // selected by rsa_recipient. Keep auth_level=2 for CAs and signatures.
                unsafe { X509_STORE_CTX_set_verify_cb(ctx.as_ptr(), allow_small_wrapping_leaf) };
            }
            if !ctx.verify_cert()? {
                return Ok(None);
            }
            Ok(ctx
                .chain()
                .map(|chain| chain.iter().map(X509Ref::to_owned).collect::<Vec<_>>()))
        })?
        .context("untrusted Android certificate path")?;
    ensure!(
        path.len() >= 2 && anchors.contains(&path.last().unwrap().to_der()?.as_slice()),
        "missing pinned anchor"
    );
    let now = Asn1Time::days_from_now(0)?;
    for (i, cert) in path.iter().enumerate() {
        ensure!(
            !cert.not_before().compare(&now)?.is_gt() && !cert.not_after().compare(&now)?.is_lt(),
            "attestation certificate not currently valid"
        );
        // SAFETY: OpenSSL queries its extension cache on this live certificate.
        let flags = unsafe { ffi::X509_get_extension_flags(cert.as_ptr()) };
        ensure!(
            flags & ffi::EXFLAG_INVALID == 0 && (flags & ffi::EXFLAG_CA != 0) == (i != 0),
            "invalid attestation certificate constraints"
        );
        // OpenSSL's non-strict verifier can accept pathLenConstraint on a non-CA.
        // For the leaf, BasicConstraints may only contain the optional false cA flag.
        if i == 0
            && let Some(constraints) = extension_value(cert, "2.5.29.19")?
        {
            ensure!(
                yasna::parse_der(constraints, |r| r.read_sequence(|s| {
                    s.read_optional(|v| v.read_bool())
                        .map(|ca| !ca.unwrap_or(false))
                })) == Ok(true),
                "invalid leaf basic constraints"
            );
        }
        if i + 1 < path.len() {
            // Missing EKU is unconstrained; if present, require clientAuth without requiring
            // digitalSignature key usage (Android wrapping keys can use only keyEncipherment).
            ensure!(
                cert.extended_key_usage()
                    .is_none_or(|eku| eku.contains(X509ExtendedKeyUsage::SSL_CLIENT)),
                "invalid attestation EKU"
            );
            ensure!(modern_signature(cert), "unsupported attestation signature");
        }
        let pk = cert.public_key()?;
        ensure!(
            match pk.id() {
                Id::RSA => {
                    (2048..=8192).contains(&pk.bits())
                        || (i == 0 && small_wrapping_leaf && pk.bits() == 1024)
                }
                Id::EC => matches!(
                    pk.ec_key()?.group().curve_name(),
                    Some(Nid::X9_62_PRIME256V1 | Nid::SECP384R1 | Nid::SECP521R1)
                ),
                _ => false,
            },
            "unsupported attestation public key"
        );
    }
    Ok(path)
}

fn normalize_serial_hex(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let trimmed = lower.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".into()
    } else {
        trimmed.to_owned()
    }
}

fn check_revocation_status(serials: &[String], status_body: &[u8]) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct Status {
        entries: HashMap<String, serde_json::Value>,
    }
    let status: Status = serde_json::from_slice(status_body)?;
    let revoked: HashSet<String> = status
        .entries
        .keys()
        .map(|k| normalize_serial_hex(k))
        .collect();
    ensure!(
        !serials
            .iter()
            .any(|s| revoked.contains(&normalize_serial_hex(s))),
        "revoked or suspended Android attestation certificate"
    );
    Ok(())
}

fn parse_grapheneos_attestation(
    json_bytes: &[u8],
    sig_pem: &[u8],
    allowed_signers: &[&str],
    min_timestamp: Option<u64>,
    now: u64,
) -> Result<(HashSet<[u8; 32]>, u64)> {
    let sig = SshSig::from_pem(sig_pem).context("invalid GrapheneOS attestation SSH signature")?;
    ensure!(
        sig.version() == SshSig::VERSION,
        "unsupported GrapheneOS SSHSIG version"
    );
    ensure!(
        matches!(sig.hash_alg(), HashAlg::Sha256 | HashAlg::Sha512),
        "unsupported GrapheneOS SSHSIG hash algorithm"
    );
    ensure!(
        sig.namespace() == GRAPHENEOS_SSHSIG_NAMESPACE,
        "unexpected GrapheneOS SSHSIG namespace"
    );
    let mut verified = false;
    for raw_signer in allowed_signers {
        let signer = ssh_key::PublicKey::from_openssh(raw_signer)
            .context("invalid pinned GrapheneOS signer key")?;
        if signer.key_data() == sig.public_key() {
            signer
                .verify(GRAPHENEOS_SSHSIG_NAMESPACE, json_bytes, &sig)
                .context("GrapheneOS attestation.json signature verification failed")?;
            verified = true;
            break;
        }
    }
    ensure!(
        verified,
        "GrapheneOS attestation.json was not signed by a pinned GrapheneOS key"
    );

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct GrapheneOsAttestation {
        verified_boot_keys: Vec<String>,
        timestamp: u64,
    }
    let doc: GrapheneOsAttestation =
        serde_json::from_slice(json_bytes).context("invalid GrapheneOS attestation.json")?;
    let floor = min_timestamp.unwrap_or(0).max(GRAPHENEOS_MIN_TIMESTAMP);
    ensure!(
        doc.timestamp >= floor,
        "GrapheneOS attestation.json timestamp {} is older than minimum {floor}",
        doc.timestamp
    );
    ensure!(
        doc.timestamp <= now.saturating_add(GRAPHENEOS_MAX_FUTURE_SKEW_SECS),
        "GrapheneOS attestation.json timestamp {} is too far in the future",
        doc.timestamp
    );
    ensure!(
        !doc.verified_boot_keys.is_empty(),
        "GrapheneOS attestation.json contains no verifiedBootKeys"
    );

    let mut keys = HashSet::with_capacity(doc.verified_boot_keys.len());
    for raw in &doc.verified_boot_keys {
        ensure!(
            raw.len() == 64
                && raw
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "GrapheneOS attestation.json contains an invalid verifiedBootKey"
        );
        let mut key = [0u8; 32];
        hex::decode_to_slice(raw, &mut key).context("invalid hex in GrapheneOS verifiedBootKey")?;
        ensure!(
            key != [0u8; 32],
            "GrapheneOS attestation.json contains an all-zero verifiedBootKey"
        );
        keys.insert(key);
    }
    Ok((keys, doc.timestamp))
}

async fn fetch_grapheneos_attestation(web: &Web) -> Result<(Vec<u8>, Vec<u8>)> {
    tokio::try_join!(
        web.get(
            GRAPHENEOS_ATTESTATION_URL,
            GRAPHENEOS_MAX_JSON_BYTES,
            ATTESTATION_HTTP_TIMEOUT,
        ),
        web.get(
            GRAPHENEOS_ATTESTATION_SIG_URL,
            GRAPHENEOS_MAX_SIG_BYTES,
            ATTESTATION_HTTP_TIMEOUT,
        ),
    )
    .context("fetching GrapheneOS attestation keys")
}

struct VerifyEnv<'a, FCrl, FGraphene> {
    anchors: &'a [&'a [u8]],
    now: u64,
    fetch_crl: FCrl,
    fetch_graphene: FGraphene,
}

async fn verify_chain_with<FCrl, FGraphene>(
    chain: &[String],
    challenge: &[u8; 32],
    policy: &AttestationPolicy,
    extract_leaf: impl FnOnce(&X509Ref) -> Result<(PublicKey, ExpectedKeyKind)>,
    env: VerifyEnv<'_, FCrl, FGraphene>,
) -> Result<(PublicKey, VerifiedAttestation)>
where
    FCrl: AsyncFnOnce() -> Result<Vec<u8>>,
    FGraphene: AsyncFnOnce() -> Result<(Vec<u8>, Vec<u8>)>,
{
    policy.validate()?;
    ensure!(
        (2..=10).contains(&chain.len()),
        "missing or invalid attestation chain"
    );
    let leaf = decode_cert(&chain[0])?;
    let (key, kind) = extract_leaf(&leaf)?;
    let small_wrapping_leaf = kind == ExpectedKeyKind::WrappingRsa { key_bits: 1024 };
    let path = verify_path(&leaf, &chain[1..], env.anchors, small_wrapping_leaf)?;
    let parsed = hardware(
        key_description(&path[0])?.context("missing key attestation")?,
        challenge,
        kind,
        policy.expected_app.as_ref(),
    )?;
    let mut serials = Vec::with_capacity(path.len());
    for (i, cert) in path.iter().enumerate() {
        if i != 0 {
            ensure!(
                key_description(cert)?.is_none(),
                "unexpected additional key attestation extension"
            );
        }
        let serial = cert.serial_number().to_bn()?;
        ensure!(!serial.is_negative(), "negative attestation serial");
        serials.push(normalize_serial_hex(&serial.to_hex_str()?));
    }

    // Fail closed before network I/O when a SelfSigned key cannot possibly be trusted.
    let needs_graphene = match parsed.boot_state {
        RawBootState::Verified => false,
        RawBootState::SelfSigned(vbk) if policy.allowed_verified_boot_keys.contains(&vbk) => false,
        RawBootState::SelfSigned(vbk) => {
            ensure!(
                policy.trust_grapheneos,
                "untrusted self-signed verifiedBootKey {} (not in allowed_verified_boot_keys and trust_grapheneos is false)",
                hex::encode(vbk)
            );
            true
        }
    };

    // Always check Google's revocation list; fail closed if unreachable.
    let status_body = (env.fetch_crl)()
        .await
        .context("fetching Google Android attestation revocation list")?;
    check_revocation_status(&serials, &status_body)?;

    let (boot_state, grapheneos_timestamp) = match parsed.boot_state {
        RawBootState::Verified => (VerifiedBootState::Verified, None),
        RawBootState::SelfSigned(verified_boot_key) if !needs_graphene => (
            VerifiedBootState::SelfSigned {
                source: SelfSignedSource::Allowlist,
                verified_boot_key,
            },
            None,
        ),
        RawBootState::SelfSigned(verified_boot_key) => {
            let (json_bytes, sig_pem) = (env.fetch_graphene)().await?;
            let (keys, timestamp) = parse_grapheneos_attestation(
                &json_bytes,
                &sig_pem,
                &GRAPHENEOS_ALLOWED_SIGNERS,
                policy.min_grapheneos_timestamp,
                env.now,
            )?;
            ensure!(
                keys.contains(&verified_boot_key),
                "untrusted self-signed verifiedBootKey {} (not in allowed_verified_boot_keys or GrapheneOS attestation keys)",
                hex::encode(verified_boot_key)
            );
            (
                VerifiedBootState::SelfSigned {
                    source: SelfSignedSource::GrapheneOs,
                    verified_boot_key,
                },
                Some(timestamp),
            )
        }
    };

    Ok((
        key,
        VerifiedAttestation {
            app_id: parsed.app_id,
            security_level: parsed.security_level,
            boot_state,
            grapheneos_timestamp,
        },
    ))
}

async fn verify_live(
    chain: &[String],
    challenge: &[u8; 32],
    policy: &AttestationPolicy,
    extract_leaf: impl FnOnce(&X509Ref) -> Result<(PublicKey, ExpectedKeyKind)>,
) -> Result<(PublicKey, VerifiedAttestation)> {
    let web = std::sync::OnceLock::new();
    let get_web = || -> Result<&Web> {
        if let Some(w) = web.get() {
            return Ok(w);
        }
        let created = Web::new()?;
        let _ = web.set(created);
        Ok(web.get().unwrap())
    };
    verify_chain_with(
        chain,
        challenge,
        policy,
        extract_leaf,
        VerifyEnv {
            anchors: &ROOTS,
            now: unix_now(),
            fetch_crl: async || {
                get_web()?
                    .get(
                        GOOGLE_REVOCATION_STATUS_URL,
                        GOOGLE_REVOCATION_MAX_BYTES,
                        ATTESTATION_HTTP_TIMEOUT,
                    )
                    .await
            },
            fetch_graphene: async || fetch_grapheneos_attestation(get_web()?).await,
        },
    )
    .await
}

fn wrapping_leaf(leaf: &X509Ref, target: SshKeyAlgorithm) -> Result<(PublicKey, ExpectedKeyKind)> {
    let pk = rsa_recipient(leaf, target)?;
    let key_bits = pk.bits();
    Ok((pk, ExpectedKeyKind::WrappingRsa { key_bits }))
}

pub async fn wrapping_key(
    chain: &[String],
    challenge: &[u8; 32],
    policy: &AttestationPolicy,
    target: SshKeyAlgorithm,
) -> Result<VerifiedWrappingKey> {
    let (key, attestation) =
        verify_live(chain, challenge, policy, |leaf| wrapping_leaf(leaf, target)).await?;
    Ok(VerifiedWrappingKey {
        key,
        app_id: attestation.app_id,
        security_level: attestation.security_level,
        boot_state: attestation.boot_state,
        grapheneos_timestamp: attestation.grapheneos_timestamp,
    })
}

/// Verify a throwaway hardware-generated EC P-256 signing-key attestation chain presented during
/// pairing against the pinned Google roots, live CRL, `RootOfTrust`, and `policy`.
pub async fn verify_pairing_attestation(
    chain: &[String],
    challenge: &[u8; 32],
    policy: &AttestationPolicy,
) -> Result<VerifiedAttestation> {
    let (_, attestation) = verify_live(chain, challenge, policy, |leaf| {
        let pk = ec_p256_pairing_key(leaf)?;
        Ok((pk, ExpectedKeyKind::PairingEcP256))
    })
    .await?;
    Ok(attestation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{
        asn1::Asn1OctetString,
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        rsa::{Padding, Rsa},
        sign::{RsaPssSaltlen, Signer},
        x509::{
            X509Extension, X509NameBuilder,
            extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
        },
    };
    use yasna::models::ObjectIdentifier;

    // Live snapshot from https://grapheneos.org/attestation.json (no trailing newline) and .sig.
    const GRAPHENE_FIXTURE_JSON: &[u8] = br#"{"verifiedBootKeys":["a9c30aad5ed07dbc8b0b0d2acba0285c511bdc86830ab78d49334fcfd15ad43a","304c28314919ed32bf0aaccbe20b1c4ab88f5a46b3585ee09825946c8e74ef24","56593d128a1b547b22f325ac8c032cfc14defaaf60d27d5fcf002496a8e80d14","3d107a0d540a4bc50c2f20835138d00b7e9738ad29b09c95d9a26f18e8a8aeb1","d8f879d10419eddc9fcda6280718be763f6bf12299e1f72df3ea8ad8a8eb7f80","55a2d44103e56d5ec65496399c417987ba77730e6488fc60ba058d09fc3caee3","141d7fc32af7958a416f2661b37cf6f27bfb376fb5ce616aeaa27a82c7a04f74","4e8ee8f717754052198ca6d2d3aaa232e2461b4293c0d6f297e519cc778de093","3f7415ea26f5df5b14ea6d153256071a7a1af9ce7b0970b7311cc463c7ea02c7","0508de44ee00bfb49ece32c418af1896391abde0f05b64f41bc9a2dfb589445b","af4d2c6e62be0fec54f0271b9776ff061dd8392d9f51cf6ab1551d346679e24c","55d3c2323db91bb91f20d38d015e85112d038f6b6b5738fe352c1a80dba57023","f729cab861da1b83fdfab402fc9480758f2ae78ee0b61c1f2137dd1ab7076e86","9e6a8f3e0d761a780179f93acd5721ba1ab7c8c537c7761073c0a754b0e932de","096b8bd6d44527a24ac1564b308839f67e78202185cbff9cfdcb10e63250bc5e","896db2d09d84e1d6bb747002b8a114950b946e5825772a9d48ba7eb01d118c1c","cd7479653aa88208f9f03034810ef9b7b0af8a9d41e2000e458ac403a2acb233","ee0c9dfef6f55a878538b0dbf7e78e3bc3f1a13c8c44839b095fe26dd5fe2842","94df136e6c6aa08dc26580af46f36419b5f9baf46039db076f5295b91aaff230","508d75dea10c5cbc3e7632260fc0b59f6055a8a49dd84e693b6d8899edbb01e4","bc1c0dd95664604382bb888412026422742eb333071ea0b2d19036217d49182f","3efe5392be3ac38afb894d13de639e521675e62571a8a9b3ef9fc8c44fd17fa1","08c860350a9600692d10c8512f7b8e80707757468e8fbfeea2a870c0a83d6031","439b76524d94c40652ce1bf0d8243773c634d2f99ba3160d8d02aa5e29ff925c","f0a890375d1405e62ebfd87e8d3f475f948ef031bbf9ddd516d5f600a23677e8"],"timestamp":1796854324}"#;
    const GRAPHENE_FIXTURE_SIG: &[u8] = b"-----BEGIN SSH SIGNATURE-----\n\
U1NIU0lHAAAAAQAAAKwAAAATZWNkc2Etc2hhMi1uaXN0cDUyMQAAAAhuaXN0cDUyMQAAAI\n\
UEAAWfPvf3Fd/FBajzOaROHPtlMOhWb61VH7oJXN4HVnhbIU2BKGqA7I56Nv5Spe9+zxeA\n\
K17LLepUpHF4xjgwIyGuAcqb11r64rl3DpW927yOBMg5t3BgezahzX5FafMgqyD5eUIZ0g\n\
fCQniMi9RZfIV3+gUO3FFttRJVMLKDVC1xDKGTAAAAEGF0dGVzdGF0aW9uIGtleXMAAAAA\n\
AAAABnNoYTUxMgAAAKcAAAATZWNkc2Etc2hhMi1uaXN0cDUyMQAAAIwAAABCAVo4K+368m\n\
nG+PtKxGYvZQYY7Jqw1bNLIzi496a50EsCu2SXE6kUD7e1UFjSRE8/CCXR9V86hwfgpzYp\n\
snU99kyoAAAAQgHTw+FKTF4bVXl+YftN8+9lU/dyQRNwq9MG84IAeh8BtP/NEKUTq8vrl4\n\
ZgI5VZjRz7YfOGvySg7SJTgaGladk1dg==\n\
-----END SSH SIGNATURE-----\n";

    const OID_RSASSA_PSS: &[u64] = &[1, 2, 840, 113549, 1, 1, 10];
    const OID_MGF1: &[u64] = &[1, 2, 840, 113549, 1, 1, 8];
    const OID_SHA1: &[u64] = &[1, 3, 14, 3, 2, 26];
    const OID_SHA224: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 4];
    const OID_SHA256: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 1];
    const OID_SHA384: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 2];
    const OID_SHA512: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 3];

    fn unpinned_policy() -> AttestationPolicy {
        AttestationPolicy {
            expected_app: None,
            ..Default::default()
        }
    }

    fn encode_app_id(packages: &[(&str, u64)], digests: &[&[u8]]) -> Vec<u8> {
        yasna::construct_der(|w| {
            w.write_sequence(|s| {
                s.next().write_set_of(|pkgs| {
                    for (name, version) in packages {
                        pkgs.next().write_sequence(|ps| {
                            ps.next().write_bytes(name.as_bytes());
                            ps.next().write_u64(*version);
                        });
                    }
                });
                s.next().write_set_of(|ds| {
                    for digest in digests {
                        ds.next().write_bytes(digest);
                    }
                });
            })
        })
    }

    #[derive(Clone)]
    struct DescSpec {
        att_version: u64,
        att_level: i64,
        km_version: u64,
        km_level: i64,
        challenge: Vec<u8>,
        app_id_der: Option<Vec<u8>>,
        purposes: Vec<u64>,
        algorithm: u64,
        key_size: u64,
        digests: Vec<u64>,
        paddings: Option<Vec<u64>>,
        ec_curve: Option<u64>,
        mgf_digests: Option<Vec<u64>>,
        origin: u64,
        boot_key: Vec<u8>,
        locked: bool,
        boot_state: i64,
        boot_hash: Option<Vec<u8>>,
    }

    impl DescSpec {
        fn wrapping() -> Self {
            Self {
                att_version: 100,
                att_level: 1,
                km_version: 100,
                km_level: 1,
                challenge: vec![7; 32],
                app_id_der: None,
                purposes: vec![5],
                algorithm: 1,
                key_size: 2048,
                digests: vec![4],
                paddings: Some(vec![2]),
                ec_curve: None,
                mgf_digests: None,
                origin: 0,
                boot_key: vec![1; 32],
                locked: true,
                boot_state: 0,
                boot_hash: Some(vec![2; 32]),
            }
        }

        fn pairing_p256() -> Self {
            Self {
                purposes: vec![2],
                algorithm: 3,
                key_size: 256,
                digests: vec![4],
                paddings: None,
                ec_curve: Some(1),
                ..Self::wrapping()
            }
        }

        fn encode(&self) -> Vec<u8> {
            yasna::construct_der(|w| {
                w.write_sequence(|s| {
                    s.next().write_u64(self.att_version);
                    s.next().write_enum(self.att_level);
                    s.next().write_u64(self.km_version);
                    s.next().write_enum(self.km_level);
                    s.next().write_bytes(&self.challenge);
                    s.next().write_bytes(&[]);
                    s.next().write_sequence(|sw| {
                        if let Some(der) = &self.app_id_der {
                            sw.next()
                                .write_tagged(Tag::context(TAG_ATTESTATION_APPLICATION_ID), |v| {
                                    v.write_bytes(der)
                                });
                        }
                    });
                    s.next().write_sequence(|hw| {
                        fn set(hw: &mut yasna::DERWriterSeq<'_>, tag: u64, values: &[u64]) {
                            hw.next().write_tagged(Tag::context(tag), |v| {
                                v.write_set_of(|s| {
                                    for n in values {
                                        s.next().write_u64(*n)
                                    }
                                })
                            })
                        }
                        fn int(hw: &mut yasna::DERWriterSeq<'_>, tag: u64, value: u64) {
                            hw.next()
                                .write_tagged(Tag::context(tag), |v| v.write_u64(value))
                        }
                        set(hw, 1, &self.purposes);
                        int(hw, 2, self.algorithm);
                        int(hw, 3, self.key_size);
                        set(hw, 5, &self.digests);
                        if let Some(paddings) = &self.paddings {
                            set(hw, 6, paddings);
                        }
                        if let Some(curve) = self.ec_curve {
                            int(hw, 10, curve);
                        }
                        if let Some(mgf) = &self.mgf_digests {
                            set(hw, TAG_RSA_OAEP_MGF_DIGEST, mgf);
                        }
                        int(hw, 702, self.origin);
                        hw.next().write_tagged(Tag::context(704), |v| {
                            v.write_sequence(|boot| {
                                boot.next().write_bytes(&self.boot_key);
                                boot.next().write_bool(self.locked);
                                boot.next().write_enum(self.boot_state);
                                if let Some(hash) = &self.boot_hash {
                                    boot.next().write_bytes(hash);
                                }
                            })
                        });
                    });
                })
            })
        }
    }

    fn raw_extension(oid: &str, value: &[u8]) -> Result<X509Extension> {
        let oid = Asn1Object::from_str(oid)?;
        let value = Asn1OctetString::new_from_bytes(value)?;
        Ok(X509Extension::new_from_der(&oid, false, &value)?)
    }

    fn make_root(signer: &PKey<openssl::pkey::Private>) -> Result<(X509, openssl::x509::X509Name)> {
        let mut issuer = X509NameBuilder::new()?;
        issuer.append_entry_by_text("CN", "Synthetic attestation root")?;
        let issuer = issuer.build();
        let mut root = X509::builder()?;
        root.set_version(2)?;
        let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
        root.set_serial_number(&serial)?;
        root.set_subject_name(&issuer)?;
        root.set_issuer_name(&issuer)?;
        let start = Asn1Time::days_from_now(0)?;
        let end = Asn1Time::days_from_now(1)?;
        root.set_not_before(&start)?;
        root.set_not_after(&end)?;
        root.set_pubkey(signer)?;
        root.append_extension(BasicConstraints::new().critical().ca().build()?)?;
        root.sign(signer, MessageDigest::sha256())?;
        Ok((root.build(), issuer))
    }

    fn make_leaf(
        signer: &PKey<openssl::pkey::Private>,
        issuer: &openssl::x509::X509NameRef,
        pubkey: &PKey<impl openssl::pkey::HasPublic>,
        key_desc: &[u8],
        extra_exts: Vec<X509Extension>,
        digest: MessageDigest,
    ) -> Result<X509> {
        let mut leaf = X509::builder()?;
        leaf.set_version(2)?;
        let serial = BigNum::from_u32(2)?.to_asn1_integer()?;
        leaf.set_serial_number(&serial)?;
        let mut subject = X509NameBuilder::new()?;
        subject.append_entry_by_text("CN", "Attested key")?;
        leaf.set_subject_name(&subject.build())?;
        leaf.set_issuer_name(issuer)?;
        leaf.set_pubkey(pubkey)?;
        let start = Asn1Time::days_from_now(0)?;
        let end = Asn1Time::days_from_now(1)?;
        leaf.set_not_before(&start)?;
        leaf.set_not_after(&end)?;
        leaf.append_extension(KeyUsage::new().critical().key_encipherment().build()?)?;
        leaf.append_extension(raw_extension(KEY_DESCRIPTION, key_desc)?)?;
        for extension in extra_exts {
            leaf.append_extension(extension)?;
        }
        leaf.sign(signer, digest)?;
        Ok(leaf.build())
    }

    fn encode_pss_params(
        hash: Option<(&[u64], bool)>,
        mgf_hash: Option<(&[u64], bool)>,
        salt_len: Option<u64>,
        trailer: Option<u64>,
    ) -> Vec<u8> {
        yasna::construct_der(|w| {
            w.write_sequence(|s| {
                if let Some((oid, with_null)) = hash {
                    s.next().write_tagged(Tag::context(0), |v| {
                        v.write_sequence(|a| {
                            a.next().write_oid(&ObjectIdentifier::from_slice(oid));
                            if with_null {
                                a.next().write_null();
                            }
                        })
                    });
                }
                if let Some((oid, with_null)) = mgf_hash {
                    s.next().write_tagged(Tag::context(1), |v| {
                        v.write_sequence(|m| {
                            m.next().write_oid(&ObjectIdentifier::from_slice(OID_MGF1));
                            m.next().write_sequence(|a| {
                                a.next().write_oid(&ObjectIdentifier::from_slice(oid));
                                if with_null {
                                    a.next().write_null();
                                }
                            });
                        })
                    });
                }
                if let Some(salt) = salt_len {
                    s.next()
                        .write_tagged(Tag::context(2), |v| v.write_u64(salt));
                }
                if let Some(tr) = trailer {
                    s.next().write_tagged(Tag::context(3), |v| v.write_u64(tr));
                }
            })
        })
    }

    fn resign_leaf_with_pss(
        template: &X509Ref,
        signer_key: &PKey<openssl::pkey::Private>,
        hash_md: MessageDigest,
        mgf_md: MessageDigest,
        salt_len: i32,
        params_der: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let alg_der = yasna::construct_der(|w| {
            w.write_sequence(|s| {
                s.next()
                    .write_oid(&ObjectIdentifier::from_slice(OID_RSASSA_PSS));
                if let Some(p) = params_der {
                    s.next().write_der(p);
                }
            })
        });
        let orig_der = template.to_der()?;
        let orig_tbs = yasna::parse_der(&orig_der, |r| {
            r.read_sequence(|s| {
                let tbs = s.next().read_der()?;
                let _ = s.next().read_der()?;
                let _ = s.next().read_der()?;
                Ok(tbs)
            })
        })
        .map_err(|e| anyhow::anyhow!("parse cert DER: {e:?}"))?;
        let mut tbs_fields =
            yasna::parse_der(&orig_tbs, |r| r.collect_sequence_of(|v| v.read_der()))
                .map_err(|e| anyhow::anyhow!("parse tbs DER: {e:?}"))?;
        tbs_fields[2] = alg_der.clone(); // v3 cert: [0]=version, 1=serial, 2=signature
        let new_tbs = yasna::construct_der(|w| {
            w.write_sequence(|s| {
                for f in &tbs_fields {
                    s.next().write_der(f);
                }
            })
        });
        let mut signer = Signer::new(hash_md, signer_key)?;
        signer.set_rsa_padding(Padding::PKCS1_PSS)?;
        signer.set_rsa_mgf1_md(mgf_md)?;
        signer.set_rsa_pss_saltlen(RsaPssSaltlen::custom(salt_len))?;
        let sig = signer.sign_oneshot_to_vec(&new_tbs)?;
        Ok(yasna::construct_der(|w| {
            w.write_sequence(|s| {
                s.next().write_der(&new_tbs);
                s.next().write_der(&alg_der);
                s.next().write_bitvec_bytes(&sig, sig.len() * 8);
            })
        }))
    }

    fn verified_path(chain: &[String], anchors: &[&[u8]]) -> Result<Vec<X509>> {
        let leaf = decode_cert(&chain[0])?;
        verify_path(&leaf, &chain[1..], anchors, false)
    }

    #[test]
    fn attestation_path_uses_only_pins_and_preserves_exact_extension() -> Result<()> {
        let signer = PKey::from_rsa(Rsa::generate(2048)?)?;
        let recipient = PKey::from_rsa(Rsa::generate(2048)?)?;
        let (root, issuer) = make_root(&signer)?;
        let pin = root.to_der()?;
        let leaf = |extensions: Vec<X509Extension>| {
            make_leaf(
                &signer,
                &issuer,
                &recipient,
                &[0x30, 0],
                extensions,
                MessageDigest::sha256(),
            )
        };
        let chain_for = |der: &[u8]| [STANDARD.encode(der), STANDARD.encode(&pin)];
        let mut der = leaf(vec![])?.to_der()?;
        assert!(verified_path(&chain_for(&der), &ROOTS).is_err());
        let path = verified_path(&chain_for(&der), &[&pin])?;
        assert_eq!(path.len(), 2);
        assert_eq!(key_description(&path[0])?, Some([0x30, 0].as_slice()));
        assert!(key_description(&path[1])?.is_none());
        assert!(rsa_recipient(&path[0], SshKeyAlgorithm::Ed25519)?.public_eq(&recipient));
        der.push(0);
        assert!(verified_path(&chain_for(&der), &[&pin]).is_err());

        let client = leaf(vec![
            ExtendedKeyUsage::new().client_auth().build()?,
            BasicConstraints::new().build()?,
        ])?;
        verified_path(&chain_for(&client.to_der()?), &[&pin])?;
        for forbidden in [
            ExtendedKeyUsage::new().server_auth().build()?,
            ExtendedKeyUsage::new().other("2.5.29.37.0").build()?, // anyExtendedKeyUsage
            BasicConstraints::new().critical().ca().build()?,
            raw_extension("2.5.29.19", &[0x30, 3, 2, 1, 0])?, // pathLenConstraint without cA
        ] {
            assert!(verified_path(&chain_for(&leaf(vec![forbidden])?.to_der()?), &[&pin]).is_err());
        }
        let duplicate = leaf(vec![raw_extension(KEY_DESCRIPTION, &[0x30, 0])?])?;
        assert!(key_description(&duplicate).is_err());

        // EC curves: P-256, P-384, P-521 allowed; P-224 rejected.
        for (nid, ok) in [
            (Nid::X9_62_PRIME256V1, true),
            (Nid::SECP384R1, true),
            (Nid::SECP521R1, true),
            (Nid::SECP224R1, false),
        ] {
            let group = EcGroup::from_curve_name(nid)?;
            let ec = PKey::from_ec_key(EcKey::generate(&group)?)?;
            let cert = make_leaf(
                &signer,
                &issuer,
                &ec,
                &[0x30, 0],
                vec![],
                MessageDigest::sha256(),
            )?;
            assert_eq!(
                verified_path(&chain_for(&cert.to_der()?), &[&pin]).is_ok(),
                ok,
                "curve {nid:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn rsa1024_wrapping_leaf_requires_a_tee_and_rsa4096_target() -> Result<()> {
        let signer = PKey::from_rsa(Rsa::generate(2048)?)?;
        let (root, issuer) = make_root(&signer)?;
        let pin = root.to_der()?;
        let recipient = PKey::from_rsa(Rsa::generate(1024)?)?;
        let tee = DescSpec {
            key_size: 1024,
            ..DescSpec::wrapping()
        };
        let chain_for = |spec: &DescSpec| -> Result<Vec<String>> {
            let leaf = make_leaf(
                &signer,
                &issuer,
                &recipient,
                &spec.encode(),
                vec![],
                MessageDigest::sha256(),
            )?;
            Ok(vec![STANDARD.encode(leaf.to_der()?), STANDARD.encode(&pin)])
        };
        let verify = async |chain: &[String], target| {
            verify_chain_with(
                chain,
                &[7; 32],
                &unpinned_policy(),
                |leaf| wrapping_leaf(leaf, target),
                VerifyEnv {
                    anchors: &[&pin],
                    now: unix_now(),
                    fetch_crl: async || Ok(br#"{"entries":{}}"#.to_vec()),
                    fetch_graphene: async || bail!("unexpected GrapheneOS fetch"),
                },
            )
            .await
        };
        let chain = chain_for(&tee)?;
        let target = SshKeyAlgorithm::Rsa4096;
        let (key, att) = verify(&chain, target).await?;
        assert!(key.public_eq(&recipient));
        assert_eq!(att.security_level, HardwareSecurityLevel::Tee);
        assert!(unverified_wrapping_key(&chain[..1], target)?.public_eq(&recipient));
        assert!(
            verify_pairing_attestation(&chain, &[7; 32], &unpinned_policy())
                .await
                .is_err()
        );
        for other in [
            SshKeyAlgorithm::Rsa3072,
            SshKeyAlgorithm::Ed25519,
            SshKeyAlgorithm::EcdsaP384,
            SshKeyAlgorithm::MlDsa44Ed25519,
            SshKeyAlgorithm::MlDsa87P384,
        ] {
            assert!(verify(&chain, other).await.is_err());
            assert!(unverified_wrapping_key(&chain[..1], other).is_err());
        }
        for bad in [
            DescSpec {
                att_level: 2,
                km_level: 2,
                ..tee.clone()
            },
            DescSpec::wrapping(), // attested size differs from the leaf
            DescSpec {
                challenge: vec![8; 32],
                ..tee.clone()
            },
            DescSpec {
                purposes: vec![5, 1],
                ..tee.clone()
            },
            DescSpec {
                mgf_digests: Some(vec![4]),
                ..tee
            },
        ] {
            assert!(verify(&chain_for(&bad)?, target).await.is_err());
        }
        let odd_size = PKey::from_rsa(Rsa::generate(1536)?)?;
        let leaf = make_leaf(
            &signer,
            &issuer,
            &odd_size,
            &[],
            vec![],
            MessageDigest::sha256(),
        )?;
        assert!(wrapping_leaf(&leaf, target).is_err());
        assert!(unverified_wrapping_key(&[STANDARD.encode(leaf.to_der()?)], target).is_err());
        Ok(())
    }

    #[test]
    fn rsa1024_exception_preserves_auth_level_and_signature_verification() -> Result<()> {
        let signer = PKey::from_rsa(Rsa::generate(2048)?)?;
        let weak_signer = PKey::from_rsa(Rsa::generate(1024)?)?;
        let recipient = PKey::from_rsa(Rsa::generate(1024)?)?;
        let (root, issuer) = make_root(&signer)?;
        let (weak_root, _) = make_root(&weak_signer)?;
        let pin = root.to_der()?;
        let weak_pin = weak_root.to_der()?;
        let make = |key, digest| make_leaf(key, &issuer, &recipient, &[], vec![], digest);
        let good = make(&signer, MessageDigest::sha256())?;
        verify_path(&good, &[], &[&pin], true)?;
        assert!(verify_path(&good, &[], &[&pin], false).is_err());
        for (leaf, anchor) in [
            (make(&weak_signer, MessageDigest::sha256())?, &weak_pin),
            (make(&signer, MessageDigest::sha1())?, &pin),
            (make(&weak_signer, MessageDigest::sha256())?, &pin),
        ] {
            let err = verify_path(&leaf, &[], &[anchor], true).unwrap_err();
            assert!(
                err.to_string()
                    .contains("untrusted Android certificate path"),
                "OpenSSL must reject weak CAs, weak digests and bad signatures: {err}"
            );
        }
        assert!(
            unverified_wrapping_key(&[STANDARD.encode(weak_pin)], SshKeyAlgorithm::Rsa4096)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn rsassa_pss_and_auth_level_reject_sha1_sha224_and_bad_params() -> Result<()> {
        use passhkey_protocol::https::valid_rsa_pss_params_der;

        // Direct RSASSA-PSS-params DER checks (delegated to passhkey_protocol::https).
        for hash in [OID_SHA256, OID_SHA384, OID_SHA512] {
            for with_null in [false, true] {
                let p = encode_pss_params(
                    Some((hash, with_null)),
                    Some((hash, !with_null)),
                    Some(32),
                    None,
                );
                assert!(valid_rsa_pss_params_der(&p));
            }
        }
        assert!(valid_rsa_pss_params_der(&encode_pss_params(
            Some((OID_SHA256, false)),
            Some((OID_SHA512, false)),
            None,
            Some(1),
        )));
        for bad in [
            encode_pss_params(None, None, None, None),
            encode_pss_params(None, Some((OID_SHA256, false)), Some(32), None),
            encode_pss_params(Some((OID_SHA256, false)), None, Some(32), None),
            encode_pss_params(
                Some((OID_SHA1, false)),
                Some((OID_SHA256, false)),
                Some(20),
                None,
            ),
            encode_pss_params(
                Some((OID_SHA224, false)),
                Some((OID_SHA256, false)),
                Some(28),
                None,
            ),
            encode_pss_params(
                Some((OID_SHA256, false)),
                Some((OID_SHA1, false)),
                Some(32),
                None,
            ),
            encode_pss_params(
                Some((OID_SHA256, false)),
                Some((OID_SHA224, false)),
                Some(32),
                None,
            ),
            encode_pss_params(
                Some((OID_SHA256, false)),
                Some((OID_SHA256, false)),
                Some(32),
                Some(2),
            ),
            encode_pss_params(
                Some((OID_SHA256, false)),
                Some((OID_SHA256, false)),
                Some(32),
                Some(0),
            ),
            vec![0x05, 0x00],
        ] {
            assert!(!valid_rsa_pss_params_der(&bad));
        }

        // End-to-end signed X.509 certificates through verified_path.
        let signer = PKey::from_rsa(Rsa::generate(2048)?)?;
        let recipient = PKey::from_rsa(Rsa::generate(2048)?)?;
        let (root, issuer) = make_root(&signer)?;
        let pin = root.to_der()?;
        let template = make_leaf(
            &signer,
            &issuer,
            &recipient,
            &[0x30, 0],
            vec![],
            MessageDigest::sha256(),
        )?;
        let chain_for = |der: &[u8]| [STANDARD.encode(der), STANDARD.encode(&pin)];

        let pss_sha256_ok = resign_leaf_with_pss(
            &template,
            &signer,
            MessageDigest::sha256(),
            MessageDigest::sha256(),
            32,
            Some(&encode_pss_params(
                Some((OID_SHA256, false)),
                Some((OID_SHA256, false)),
                Some(32),
                None,
            )),
        )?;
        assert!(verified_path(&chain_for(&pss_sha256_ok), &[&pin]).is_ok());

        let pss_omitted = resign_leaf_with_pss(
            &template,
            &signer,
            MessageDigest::sha1(),
            MessageDigest::sha1(),
            20,
            None,
        )?;
        assert!(verified_path(&chain_for(&pss_omitted), &[&pin]).is_err());

        let pss_sha1 = resign_leaf_with_pss(
            &template,
            &signer,
            MessageDigest::sha1(),
            MessageDigest::sha1(),
            20,
            Some(&encode_pss_params(None, None, None, None)),
        )?;
        let err = verified_path(&chain_for(&pss_sha1), &[&pin]).unwrap_err();
        assert!(
            err.to_string()
                .contains("untrusted Android certificate path"),
            "auth_level=2 must reject SHA-1 PSS inside X509StoreContext: {err}"
        );

        let pss_mgf1_sha1 = resign_leaf_with_pss(
            &template,
            &signer,
            MessageDigest::sha256(),
            MessageDigest::sha1(),
            32,
            Some(&encode_pss_params(
                Some((OID_SHA256, false)),
                None,
                Some(32),
                None,
            )),
        )?;
        assert!(verified_path(&chain_for(&pss_mgf1_sha1), &[&pin]).is_err());

        let pss_mgf1_sha224 = resign_leaf_with_pss(
            &template,
            &signer,
            MessageDigest::sha256(),
            MessageDigest::sha224(),
            32,
            Some(&encode_pss_params(
                Some((OID_SHA256, false)),
                Some((OID_SHA224, false)),
                Some(32),
                None,
            )),
        )?;
        assert!(verified_path(&chain_for(&pss_mgf1_sha224), &[&pin]).is_err());

        let sha1_leaf = make_leaf(
            &signer,
            &issuer,
            &recipient,
            &[0x30, 0],
            vec![],
            MessageDigest::sha1(),
        )?;
        assert!(verified_path(&chain_for(&sha1_leaf.to_der()?), &[&pin]).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn even_a_pinned_root_is_not_an_attested_wrapping_key() {
        let policy = unpinned_policy();
        for root in ROOTS {
            X509::from_der(root).unwrap();
            let chain = vec![STANDARD.encode(root); 2];
            assert!(
                wrapping_key(&chain, &[8; 32], &policy, SshKeyAlgorithm::Rsa4096)
                    .await
                    .is_err()
            );
            assert!(
                verify_pairing_attestation(&chain, &[8; 32], &policy)
                    .await
                    .is_err()
            );
        }
    }

    #[test]
    fn hardware_attestation_enforces_m3_key_description_and_root_of_trust() {
        let wrap = ExpectedKeyKind::WrappingRsa { key_bits: 2048 };
        let good = DescSpec::wrapping();
        let parsed = hardware(&good.encode(), &[7; 32], wrap, None).unwrap();
        assert_eq!(parsed.security_level, HardwareSecurityLevel::Tee);
        assert_eq!(parsed.boot_state, RawBootState::Verified);
        assert!(parsed.app_id.is_none());
        assert!(hardware(&good.encode(), &[8; 32], wrap, None).is_err());

        // Keymaster 4.0 (3/4), 4.1 (4/41), StrongBox (2/2), and tag 203 containing SHA-1 (2).
        for ok_spec in [
            DescSpec {
                att_version: 3,
                km_version: 4,
                ..good.clone()
            },
            DescSpec {
                att_version: 4,
                km_version: 41,
                att_level: 2,
                km_level: 2,
                mgf_digests: Some(vec![2]),
                ..good.clone()
            },
            DescSpec {
                mgf_digests: Some(vec![2, 4]),
                ..good.clone()
            },
            DescSpec {
                boot_state: 1,
                ..good.clone()
            },
        ] {
            let res = hardware(&ok_spec.encode(), &[7; 32], wrap, None).unwrap();
            if ok_spec.km_level == 2 {
                assert_eq!(res.security_level, HardwareSecurityLevel::StrongBox);
            }
            if ok_spec.boot_state == 1 {
                assert_eq!(res.boot_state, RawBootState::SelfSigned([1; 32]));
            }
        }

        let bad_specs = [
            (
                "software level",
                DescSpec {
                    att_level: 0,
                    km_level: 0,
                    ..good.clone()
                },
            ),
            (
                "mismatched att/km",
                DescSpec {
                    att_level: 1,
                    km_level: 2,
                    ..good.clone()
                },
            ),
            (
                "old att_version",
                DescSpec {
                    att_version: 2,
                    ..good.clone()
                },
            ),
            (
                "old km_version",
                DescSpec {
                    km_version: 3,
                    ..good.clone()
                },
            ),
            (
                "extra purpose",
                DescSpec {
                    purposes: vec![5, 1],
                    ..good.clone()
                },
            ),
            (
                "imported origin",
                DescSpec {
                    origin: 2,
                    ..good.clone()
                },
            ),
            (
                "key_size mismatch",
                DescSpec {
                    key_size: 4096,
                    ..good.clone()
                },
            ),
            (
                "extra digest",
                DescSpec {
                    digests: vec![0, 4],
                    ..good.clone()
                },
            ),
            (
                "extra padding",
                DescSpec {
                    paddings: Some(vec![2, 4]),
                    ..good.clone()
                },
            ),
            (
                "mgf without sha1",
                DescSpec {
                    mgf_digests: Some(vec![4]),
                    ..good.clone()
                },
            ),
            (
                "unlocked",
                DescSpec {
                    locked: false,
                    ..good.clone()
                },
            ),
            (
                "unlocked self-signed",
                DescSpec {
                    locked: false,
                    boot_state: 1,
                    ..good.clone()
                },
            ),
            (
                "unverified boot",
                DescSpec {
                    boot_state: 2,
                    ..good.clone()
                },
            ),
            (
                "failed boot",
                DescSpec {
                    boot_state: 3,
                    ..good.clone()
                },
            ),
            (
                "zero boot key",
                DescSpec {
                    boot_key: vec![0; 32],
                    ..good.clone()
                },
            ),
            (
                "short boot key",
                DescSpec {
                    boot_key: vec![1; 16],
                    ..good.clone()
                },
            ),
            (
                "missing boot hash",
                DescSpec {
                    boot_hash: None,
                    ..good.clone()
                },
            ),
            (
                "zero boot hash",
                DescSpec {
                    boot_hash: Some(vec![0; 32]),
                    ..good.clone()
                },
            ),
            (
                "short boot hash",
                DescSpec {
                    boot_hash: Some(vec![2; 31]),
                    ..good.clone()
                },
            ),
        ];
        for (label, spec) in bad_specs {
            assert!(
                hardware(&spec.encode(), &[7; 32], wrap, None).is_err(),
                "{label} must be rejected"
            );
        }
    }

    #[test]
    fn pairing_ec_p256_attestation_validates_key_attributes() {
        let kind = ExpectedKeyKind::PairingEcP256;
        let good = DescSpec::pairing_p256();
        let parsed = hardware(&good.encode(), &[7; 32], kind, None).unwrap();
        assert_eq!(parsed.security_level, HardwareSecurityLevel::Tee);

        for (label, spec) in [
            (
                "wrong purpose",
                DescSpec {
                    purposes: vec![2, 3],
                    ..good.clone()
                },
            ),
            (
                "rsa alg",
                DescSpec {
                    algorithm: 1,
                    ..good.clone()
                },
            ),
            (
                "wrong size",
                DescSpec {
                    key_size: 384,
                    ..good.clone()
                },
            ),
            (
                "wrong curve",
                DescSpec {
                    ec_curve: Some(2),
                    ..good.clone()
                },
            ),
            (
                "missing curve",
                DescSpec {
                    ec_curve: None,
                    ..good.clone()
                },
            ),
            (
                "extra digest",
                DescSpec {
                    digests: vec![4, 5],
                    ..good.clone()
                },
            ),
            (
                "imported",
                DescSpec {
                    origin: 2,
                    ..good.clone()
                },
            ),
        ] {
            assert!(
                hardware(&spec.encode(), &[7; 32], kind, None).is_err(),
                "{label} must be rejected"
            );
        }
    }

    #[test]
    fn revocation_status_normalizes_leading_zeros_and_uppercase_serials() {
        let status_json = br#"{
            "entries": {
                "00A1B2C3": { "status": "REVOKED" },
                "DEADBEEF": { "status": "SUSPENDED" },
                "0000": { "status": "REVOKED" }
            }
        }"#;
        assert!(check_revocation_status(&["a1b2c3".into()], status_json).is_err());
        assert!(check_revocation_status(&["000a1b2c3".into()], status_json).is_err());
        assert!(check_revocation_status(&["deadbeef".into()], status_json).is_err());
        assert!(check_revocation_status(&["0".into()], status_json).is_err());
        assert!(
            check_revocation_status(&["12345678".into(), "abcdef".into()], status_json).is_ok()
        );
    }

    #[test]
    fn attestation_application_id_and_expected_app_policy() {
        let wrap = ExpectedKeyKind::WrappingRsa { key_bits: 2048 };
        let expected_digest = [0xAA; 32];
        let wrong_digest = [0xBB; 32];
        let policy = ExpectedAppPolicy {
            package_name: "dev.jmgao.passhkey".into(),
            signing_cert_sha256_digests: vec![expected_digest],
        };
        let with_app = |der: Option<Vec<u8>>| {
            DescSpec {
                app_id_der: der,
                ..DescSpec::wrapping()
            }
            .encode()
        };

        let unpinned = ExpectedAppPolicy {
            package_name: DEFAULT_APP_PACKAGE.into(),
            signing_cert_sha256_digests: Vec::new(),
        };
        let matching_app = encode_app_id(&[("dev.jmgao.passhkey", 42)], &[&expected_digest]);
        let matching_desc = with_app(Some(matching_app));
        let err = hardware(&matching_desc, &[7; 32], wrap, Some(&unpinned)).unwrap_err();
        assert!(err.to_string().contains("app_signing_cert_sha256"), "{err}");
        assert!(err.to_string().contains("disable_app_pinning"), "{err}");

        // Matching single package and all signing cert digests passes.
        let parsed = hardware(&matching_desc, &[7; 32], wrap, Some(&policy))
            .unwrap()
            .app_id
            .expect("parsed app id");
        assert_eq!(parsed.packages.len(), 1);
        assert_eq!(parsed.packages[0].package_name, "dev.jmgao.passhkey");
        assert_eq!(parsed.packages[0].version, 42);
        assert_eq!(parsed.signature_digests, vec![expected_digest]);

        // Multiple packages (even sharing the expected name) are rejected.
        let multi_pkg = encode_app_id(
            &[("dev.jmgao.passhkey", 1), ("dev.jmgao.passhkey", 2)],
            &[&expected_digest],
        );
        assert!(hardware(&with_app(Some(multi_pkg)), &[7; 32], wrap, Some(&policy)).is_err());

        // Mixed pinned + unpinned signing cert digests are rejected (requires .all()).
        let mixed_sig = encode_app_id(
            &[("dev.jmgao.passhkey", 42)],
            &[&expected_digest, &wrong_digest],
        );
        assert!(hardware(&with_app(Some(mixed_sig)), &[7; 32], wrap, Some(&policy)).is_err());

        // Empty signature_digests directly passed to verify() is rejected.
        assert!(
            policy
                .verify(Some(&AttestationApplicationId {
                    packages: vec![AttestedPackageInfo {
                        package_name: "dev.jmgao.passhkey".into(),
                        version: 1,
                    }],
                    signature_digests: Vec::new(),
                }))
                .is_err()
        );

        // Wrong package or wrong signing cert digest is rejected.
        let wrong_pkg = encode_app_id(&[("com.evil.app", 42)], &[&expected_digest]);
        assert!(hardware(&with_app(Some(wrong_pkg)), &[7; 32], wrap, Some(&policy)).is_err());
        let wrong_sig = encode_app_id(&[("dev.jmgao.passhkey", 42)], &[&wrong_digest]);
        assert!(hardware(&with_app(Some(wrong_sig)), &[7; 32], wrap, Some(&policy)).is_err());

        // Missing tag 709 is rejected when pinned, allowed when pinning is disabled.
        let missing = with_app(None);
        assert!(hardware(&missing, &[7; 32], wrap, Some(&policy)).is_err());
        assert!(
            hardware(&missing, &[7; 32], wrap, None)
                .unwrap()
                .app_id
                .is_none()
        );

        // Malformed tag 709 is rejected even when pinning is disabled.
        assert!(hardware(&with_app(Some(vec![1, 2, 3])), &[7; 32], wrap, None).is_err());
    }

    #[test]
    fn grapheneos_live_fixture_sshsig_and_downgrade_checks() -> Result<()> {
        let now = GRAPHENEOS_MIN_TIMESTAMP + 3600;
        let (keys, ts) = parse_grapheneos_attestation(
            GRAPHENE_FIXTURE_JSON,
            GRAPHENE_FIXTURE_SIG,
            &GRAPHENEOS_ALLOWED_SIGNERS,
            None,
            now,
        )?;
        assert_eq!(ts, GRAPHENEOS_MIN_TIMESTAMP);
        assert_eq!(keys.len(), 25);
        let mut expected = [0u8; 32];
        hex::decode_to_slice(
            "a9c30aad5ed07dbc8b0b0d2acba0285c511bdc86830ab78d49334fcfd15ad43a",
            &mut expected,
        )?;
        assert!(keys.contains(&expected));

        // Persisted floor above fixture timestamp rejects downgrade.
        assert!(
            parse_grapheneos_attestation(
                GRAPHENE_FIXTURE_JSON,
                GRAPHENE_FIXTURE_SIG,
                &GRAPHENEOS_ALLOWED_SIGNERS,
                Some(GRAPHENEOS_MIN_TIMESTAMP + 1),
                now,
            )
            .is_err()
        );

        // Future timestamp beyond +86400s is rejected.
        assert!(
            parse_grapheneos_attestation(
                GRAPHENE_FIXTURE_JSON,
                GRAPHENE_FIXTURE_SIG,
                &GRAPHENEOS_ALLOWED_SIGNERS,
                None,
                GRAPHENEOS_MIN_TIMESTAMP - GRAPHENEOS_MAX_FUTURE_SKEW_SECS - 1,
            )
            .is_err()
        );

        // Tampered JSON fails signature check.
        let mut tampered = GRAPHENE_FIXTURE_JSON.to_vec();
        tampered.push(b'\n');
        assert!(
            parse_grapheneos_attestation(
                &tampered,
                GRAPHENE_FIXTURE_SIG,
                &GRAPHENEOS_ALLOWED_SIGNERS,
                None,
                now,
            )
            .is_err()
        );

        // Synthetic Ed25519 signer tests: wrong namespace, below compiled-in floor, uppercase/zero key.
        let sk = ssh_key::PrivateKey::new(
            ssh_key::private::Ed25519Keypair::from_seed(&[42; 32]).into(),
            "",
        )?;
        let pk_line = sk.public_key().to_openssh()?;
        let sign = |ns: &str, body: &[u8]| -> Vec<u8> {
            SshSig::sign(&sk, ns, HashAlg::Sha512, body)
                .unwrap()
                .to_pem(ssh_key::LineEnding::LF)
                .unwrap()
                .into_bytes()
        };
        let valid_body = format!(
            r#"{{"verifiedBootKeys":["{}"],"timestamp":{GRAPHENEOS_MIN_TIMESTAMP}}}"#,
            "ab".repeat(32)
        );
        // Untrusted signer rejected against pinned GrapheneOS keys.
        assert!(
            parse_grapheneos_attestation(
                valid_body.as_bytes(),
                &sign(GRAPHENEOS_SSHSIG_NAMESPACE, valid_body.as_bytes()),
                &GRAPHENEOS_ALLOWED_SIGNERS,
                None,
                now,
            )
            .is_err()
        );
        // Wrong namespace rejected.
        assert!(
            parse_grapheneos_attestation(
                valid_body.as_bytes(),
                &sign("file", valid_body.as_bytes()),
                &[pk_line.as_str()],
                None,
                now,
            )
            .is_err()
        );
        for bad_body in [
            format!(
                r#"{{"verifiedBootKeys":["{}"],"timestamp":{}}}"#,
                "ab".repeat(32),
                GRAPHENEOS_MIN_TIMESTAMP - 1
            ),
            format!(
                r#"{{"verifiedBootKeys":["{}"],"timestamp":{GRAPHENEOS_MIN_TIMESTAMP}}}"#,
                "AB".repeat(32)
            ),
            format!(
                r#"{{"verifiedBootKeys":["{}"],"timestamp":{GRAPHENEOS_MIN_TIMESTAMP}}}"#,
                "00".repeat(32)
            ),
            format!(r#"{{"verifiedBootKeys":[],"timestamp":{GRAPHENEOS_MIN_TIMESTAMP}}}"#),
        ] {
            let sig = sign(GRAPHENEOS_SSHSIG_NAMESPACE, bad_body.as_bytes());
            assert!(
                parse_grapheneos_attestation(
                    bad_body.as_bytes(),
                    &sig,
                    &[pk_line.as_str()],
                    None,
                    now,
                )
                .is_err(),
                "{bad_body}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn self_signed_boot_uses_allowlist_or_on_demand_grapheneos_and_always_checks_crl()
    -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let signer = PKey::from_rsa(Rsa::generate(2048)?)?;
        let (root, issuer) = make_root(&signer)?;
        let pin = root.to_der()?;
        let p256_group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
        let p256 = PKey::from_ec_key(EcKey::generate(&p256_group)?)?;
        let mut graphene_key = [0u8; 32];
        hex::decode_to_slice(
            "a9c30aad5ed07dbc8b0b0d2acba0285c511bdc86830ab78d49334fcfd15ad43a",
            &mut graphene_key,
        )?;
        let now = GRAPHENEOS_MIN_TIMESTAMP + 60;
        let chain_with_boot = |state: i64, key: [u8; 32]| -> Result<Vec<String>> {
            let desc = DescSpec {
                boot_state: state,
                boot_key: key.to_vec(),
                ..DescSpec::pairing_p256()
            }
            .encode();
            let leaf = make_leaf(
                &signer,
                &issuer,
                &p256,
                &desc,
                vec![],
                MessageDigest::sha256(),
            )?;
            Ok(vec![STANDARD.encode(leaf.to_der()?), STANDARD.encode(&pin)])
        };
        let extract_p256 = |leaf: &X509Ref| {
            let pk = ec_p256_pairing_key(leaf)?;
            Ok((pk, ExpectedKeyKind::PairingEcP256))
        };

        // Verified(0) never fetches GrapheneOS, and fails closed if CRL fetch fails.
        let verified_chain = chain_with_boot(0, [9; 32])?;
        let g_calls = AtomicUsize::new(0);
        let (_, att) = verify_chain_with(
            &verified_chain,
            &[7; 32],
            &unpinned_policy(),
            extract_p256,
            VerifyEnv {
                anchors: &[&pin],
                now,
                fetch_crl: async || Ok(br#"{"entries":{}}"#.to_vec()),
                fetch_graphene: async || {
                    g_calls.fetch_add(1, Ordering::SeqCst);
                    bail!("must not fetch GrapheneOS for Verified boot")
                },
            },
        )
        .await?;
        assert_eq!(att.boot_state, VerifiedBootState::Verified);
        assert_eq!(att.grapheneos_timestamp, None);
        assert_eq!(g_calls.load(Ordering::SeqCst), 0);

        assert!(
            verify_chain_with(
                &verified_chain,
                &[7; 32],
                &unpinned_policy(),
                extract_p256,
                VerifyEnv {
                    anchors: &[&pin],
                    now,
                    fetch_crl: async || bail!("offline"),
                    fetch_graphene: async || bail!("unused"),
                },
            )
            .await
            .is_err()
        );

        // SelfSigned(1) in allowlist succeeds without fetching GrapheneOS.
        let custom_key = [0x55; 32];
        let custom_chain = chain_with_boot(1, custom_key)?;
        let allow_policy = AttestationPolicy {
            expected_app: None,
            trust_grapheneos: true,
            allowed_verified_boot_keys: vec![custom_key],
            min_grapheneos_timestamp: None,
        };
        let (_, att) = verify_chain_with(
            &custom_chain,
            &[7; 32],
            &allow_policy,
            extract_p256,
            VerifyEnv {
                anchors: &[&pin],
                now,
                fetch_crl: async || Ok(br#"{"entries":{}}"#.to_vec()),
                fetch_graphene: async || {
                    g_calls.fetch_add(1, Ordering::SeqCst);
                    bail!("must not fetch GrapheneOS for allowlisted key")
                },
            },
        )
        .await?;
        assert_eq!(
            att.boot_state,
            VerifiedBootState::SelfSigned {
                source: SelfSignedSource::Allowlist,
                verified_boot_key: custom_key,
            }
        );
        assert_eq!(g_calls.load(Ordering::SeqCst), 0);

        // SelfSigned(1) matching GrapheneOS fetches and verifies once, and returns timestamp.
        let graphene_chain = chain_with_boot(1, graphene_key)?;
        let (_, att) = verify_chain_with(
            &graphene_chain,
            &[7; 32],
            &unpinned_policy(),
            extract_p256,
            VerifyEnv {
                anchors: &[&pin],
                now,
                fetch_crl: async || Ok(br#"{"entries":{}}"#.to_vec()),
                fetch_graphene: async || {
                    g_calls.fetch_add(1, Ordering::SeqCst);
                    Ok((
                        GRAPHENE_FIXTURE_JSON.to_vec(),
                        GRAPHENE_FIXTURE_SIG.to_vec(),
                    ))
                },
            },
        )
        .await?;
        assert_eq!(
            att.boot_state,
            VerifiedBootState::SelfSigned {
                source: SelfSignedSource::GrapheneOs,
                verified_boot_key: graphene_key,
            }
        );
        assert_eq!(att.grapheneos_timestamp, Some(GRAPHENEOS_MIN_TIMESTAMP));
        assert_eq!(g_calls.load(Ordering::SeqCst), 1);

        // SelfSigned(1) rejected when trust_grapheneos is false (and not in allowlist).
        let no_graphene = AttestationPolicy {
            expected_app: None,
            trust_grapheneos: false,
            ..Default::default()
        };
        assert!(
            verify_chain_with(
                &graphene_chain,
                &[7; 32],
                &no_graphene,
                extract_p256,
                VerifyEnv {
                    anchors: &[&pin],
                    now,
                    fetch_crl: async || bail!("should fail before CRL fetch"),
                    fetch_graphene: async || bail!("should not fetch GrapheneOS"),
                },
            )
            .await
            .is_err()
        );

        // Unknown SelfSigned(1) key not in GrapheneOS list is rejected.
        assert!(
            verify_chain_with(
                &custom_chain,
                &[7; 32],
                &unpinned_policy(),
                extract_p256,
                VerifyEnv {
                    anchors: &[&pin],
                    now,
                    fetch_crl: async || Ok(br#"{"entries":{}}"#.to_vec()),
                    fetch_graphene: async || {
                        Ok((
                            GRAPHENE_FIXTURE_JSON.to_vec(),
                            GRAPHENE_FIXTURE_SIG.to_vec(),
                        ))
                    },
                },
            )
            .await
            .is_err()
        );
        Ok(())
    }
}
