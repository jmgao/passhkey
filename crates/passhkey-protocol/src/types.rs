//! Wire message payload types shared between `passhkey` and `passhkey-mobile`.

use passhkey_crypto::keys::{
    ALG_RSA_SHA2_256, ALG_RSA_SHA2_512, BiometricAuthPolicy, HardwareSecurityLevel, ProtectionTier,
    SshKeyAlgorithm,
};
use passhkey_crypto::openssh::UserCertificate;
use passhkey_crypto::serde_b64;
use passhkey_crypto::ssh_request::SessionBindProof;
use serde::{Deserialize, Serialize};

use crate::{ProtocolError, Result};

mod serde_opt_b64 {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        opt: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match opt {
            Some(bytes) => serializer.serialize_some(&URL_SAFE_NO_PAD.encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        match Option::<String>::deserialize(deserializer)? {
            Some(s) => URL_SAFE_NO_PAD
                .decode(s.as_bytes())
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

pub const PROTOCOL_VERSION: u16 = 1;

/// Authenticated message type tag carried inside every encrypted post-pairing envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum MsgType {
    SignRequest = 0x01,
    SignResponse = 0x02,
    CancelRequest = 0x03,
    KeySync = 0x05,
    KeyImport = 0x06,
}

impl MsgType {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x01 => Ok(Self::SignRequest),
            0x02 => Ok(Self::SignResponse),
            0x03 => Ok(Self::CancelRequest),
            0x05 => Ok(Self::KeySync),
            0x06 => Ok(Self::KeyImport),
            other => Err(ProtocolError::Envelope(format!(
                "unknown message type 0x{other:02x}"
            ))),
        }
    }
}

/// Public metadata for one SSH key held on the phone and cached on the desktop agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeySummary {
    pub key_id: String,
    pub label: String,
    pub algorithm: SshKeyAlgorithm,
    #[serde(with = "serde_b64")]
    pub ssh_public_key_blob: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<UserCertificate>,
    pub fingerprint_sha256: String,
    pub protection_tier: ProtectionTier,
    pub security_level: HardwareSecurityLevel,
    pub auth_policy: BiometricAuthPolicy,
    pub invalidate_on_biometric_enrollment: bool,
}

impl PublicKeySummary {
    pub fn active_certificates(&self, now: u64) -> impl Iterator<Item = &UserCertificate> {
        self.certificates
            .iter()
            .filter(move |c| c.subject() == self.ssh_public_key_blob && c.valid_at(now))
    }
    pub fn matches_identity(&self, blob: &[u8], now: u64) -> bool {
        self.ssh_public_key_blob == blob || self.active_certificates(now).any(|c| c.blob() == blob)
    }
    /// OpenSSH can ask the raw agent identity to sign a userauth request containing its certificate.
    pub fn matches_userauth(
        &self,
        requested: &[u8],
        embedded: &[u8],
        algorithm: &str,
        now: u64,
    ) -> bool {
        if requested == self.ssh_public_key_blob && requested == embedded {
            return match self.algorithm {
                SshKeyAlgorithm::Rsa3072 | SshKeyAlgorithm::Rsa4096 => {
                    matches!(algorithm, ALG_RSA_SHA2_256 | ALG_RSA_SHA2_512)
                }
                other => algorithm == other.ssh_name(),
            };
        }
        self.active_certificates(now).any(|c| {
            c.blob() == embedded
                && (requested == embedded || requested == self.ssh_public_key_blob)
                && if c.algorithm() == "ssh-rsa-cert-v01@openssh.com" {
                    matches!(
                        algorithm,
                        "rsa-sha2-256-cert-v01@openssh.com" | "rsa-sha2-512-cert-v01@openssh.com"
                    )
                } else {
                    algorithm == c.algorithm()
                }
        })
    }
}

/// Unverified local context reported by the desktop agent (always verified against the phone's
/// local `known_hosts` store when `session-bind@openssh.com` is present).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnverifiedDesktopContext {
    pub peer_process_name: Option<String>,
    pub peer_pid: Option<u32>,
    /// Target host alias reported by the desktop SSH client (e.g. `atlas` from `ssh user@atlas`).
    #[serde(default)]
    pub target_host: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignRequestPayload {
    #[serde(with = "serde_b64")]
    pub key_blob: Vec<u8>,
    #[serde(with = "serde_b64")]
    pub ssh_data: Vec<u8>,
    pub flags: u32,
    pub session_bind: Option<SessionBindProof>,
    /// Prior `session-bind@openssh.com` proofs on this agent connection that had
    /// `is_forwarding = true` (e.g. jump hosts along an `ssh -A` chain).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwarding_binds: Vec<SessionBindProof>,
    pub desktop_hostname: String,
    pub unverified_context: UnverifiedDesktopContext,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SignResponsePayload {
    Approved {
        #[serde(with = "serde_b64")]
        ssh_signature_blob: Vec<u8>,
    },
    Denied {
        reason: String,
    },
}

impl SignResponsePayload {
    /// Reserved for an explicit Deny action. Automatic policy rejections also
    /// use Denied, but must not suppress retries with a different SSH identity.
    pub const USER_DENIED: &'static str = "denied by user";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelRequestPayload {
    pub target_request_id: [u8; 16],
    pub reason: String,
}

/// Pairing confirmation reconstructed from the verified transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairCompletePayload {
    pub pairing_id: [u8; 16],
    #[serde(with = "serde_b64")]
    pub pair_transcript_hash: Vec<u8>,
    pub desktop_hostname: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySyncPayload {
    /// Monotonic phone-side key-list revision so desktops reject older snapshots
    /// when concurrent syncs complete out of order.
    pub revision: u64,
    pub page: u32,
    pub snapshot: [u8; 32],
    pub more: bool,
    #[serde(with = "serde_b64")]
    pub data: Vec<u8>,
}

/// Operation-specific payload carried inside a paired TLS channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InnerPayload {
    SignRequest(SignRequestPayload),
    SignResponse(SignResponsePayload),
    CancelRequest(CancelRequestPayload),
    KeySyncRequest { page: u32 },
    KeySyncResponse(KeySyncPayload),
    KeyImportRequest(KeyImportRequest),
    KeyImportReply(KeyImportReply),
}

/// Management messages carry only public metadata or encrypted key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum KeyImportRequest {
    /// Install this certificate and remove other certificates from the same CA for its subject.
    ReplaceCertificate { certificate: UserCertificate },
    PrepareImport {
        /// Only affects evidence generation; the CLI independently selects its verification policy.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        skip_attestation: bool,
        challenge: [u8; 32],
        #[serde(with = "serde_b64")]
        public_blob: Vec<u8>,
    },
    InstallSplitHybrid {
        grant: [u8; 16],
        #[serde(with = "serde_b64")]
        signing_wrapper: Vec<u8>,
        #[serde(with = "serde_b64")]
        aes_wrapper: Vec<u8>,
        /// Nonce || encrypted ML-DSA seed || tag (exactly 60 bytes).
        #[serde(with = "serde_b64")]
        sealed_seed: Vec<u8>,
    },
    InstallWrapped {
        grant: [u8; 16],
        #[serde(with = "serde_b64")]
        wrapper: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum KeyImportReply {
    HardwareApproved {
        grant: [u8; 16],
        invalidate_on_biometric_enrollment: bool,
        /// Leaf-first standard base64 DER certificates; may be just the wrapping-key certificate if attestation was skipped.
        chain: Vec<String>,
        /// `phone_id_pk` signature over `key_import::hardware_approved_digest`.
        #[serde(with = "serde_b64")]
        signature: Vec<u8>,
    },
    Stored {
        key: PublicKeySummary,
    },
    Rejected,
}

/// Decrypted application message, with authenticated request and routing metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InnerEnvelope {
    pub msg_type: MsgType,
    pub pairing_id: [u8; 16],
    pub msg_id: [u8; 16],
    /// Little-endian u128 per-pairing operation counter. Replies and cancellation
    /// echo the original ID.
    pub request_id: [u8; 16],
    pub created_at: u64,
    pub expires_at: u64,
    /// One-use opaque reply routing handle chosen by the desktop for requests.
    /// The phone echoes this as the reply's outer `route_handle`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_handle: Option<[u8; 16]>,
    /// Domain-separated SHA-512 digest of the request envelope's authenticated header + ciphertext.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_opt_b64"
    )]
    pub req_digest: Option<Vec<u8>>,
    pub payload: InnerPayload,
}
