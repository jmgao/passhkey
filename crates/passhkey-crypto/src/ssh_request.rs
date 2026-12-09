//! Strict parsing of OpenSSH signing payloads (`SSH_MSG_USERAUTH_REQUEST`, including
//! `publickey-hostbound-v00@openssh.com`, and `SSHSIG`) and verification of OpenSSH
//! `session-bind@openssh.com` proofs.
//!
//! Fails closed on unrecognized or malformed payloads so the phone never prompts to sign opaque bytes.

use serde::{Deserialize, Serialize};

use crate::keys::SshPublicKey;
use crate::ssh_wire::{SshReader, ssh_fingerprint_sha256};
use crate::{CryptoError, Result, sanitize_error_str};

const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
const SSHSIG_MAGIC: &[u8; 6] = b"SSHSIG";
const METHOD_PUBLICKEY: &str = "publickey";
const METHOD_PUBLICKEY_HOSTBOUND: &str = "publickey-hostbound-v00@openssh.com";
const MAX_ERROR_FIELD_BYTES: usize = 64;

pub const MAX_SESSION_ID_BYTES: usize = 128;
/// Fits the largest supported host key and signature (`ssh-mldsa87-p384`, ~7.6 KiB) with margin.
pub const MAX_SESSION_BIND_BYTES: usize = 16 * 1024;
pub const MAX_USERNAME_BYTES: usize = 256;
pub const MAX_NAMESPACE_BYTES: usize = 256;
pub const MAX_ALGORITHM_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ParsedSignPayload {
    UserAuth(UserAuthPayload),
    SshSig(SshSigPayload),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserAuthPayload {
    pub session_id: Vec<u8>,
    pub username: String,
    pub service: String,
    pub method: String,
    pub algorithm: String,
    pub public_key_blob: Vec<u8>,
    /// Server host key bound into the signed payload by `publickey-hostbound-v00@openssh.com`.
    pub hostbound_server_key_blob: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSigPayload {
    pub namespace: String,
    pub hash_algorithm: String,
    pub message_hash: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBindProof {
    #[serde(with = "crate::serde_b64")]
    pub host_key_blob: Vec<u8>,
    #[serde(with = "crate::serde_b64")]
    pub session_id: Vec<u8>,
    #[serde(with = "crate::serde_b64")]
    pub signature_blob: Vec<u8>,
    /// Client-reported; OpenSSH's host signature covers `session_id` only, not this flag.
    pub is_forwarding_reported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSessionBind {
    pub host_key_algorithm: String,
    pub host_key_fingerprint: String,
    pub host_key_blob: Vec<u8>,
    /// Client-reported; not covered by the host signature.
    pub is_forwarding_reported_by_client: bool,
}

fn sign_payload_err(field: &str) -> impl FnOnce(CryptoError) -> CryptoError + '_ {
    move |e| CryptoError::UnrecognizedSignPayload(format!("{field}: {e}"))
}

fn session_bind_err(field: &str) -> impl FnOnce(CryptoError) -> CryptoError + '_ {
    move |e| CryptoError::InvalidSessionBind(format!("{field}: {e}"))
}

/// Parse an `SSH_AGENTC_SIGN_REQUEST` data buffer as either `SSH_MSG_USERAUTH_REQUEST`
/// (RFC 4252 §7) or OpenSSH `SSHSIG`, failing closed on any other payload.
pub fn parse_sign_payload(data: &[u8]) -> Result<ParsedSignPayload> {
    if let Some(rest) = data.strip_prefix(SSHSIG_MAGIC) {
        return parse_sshsig(rest).map(ParsedSignPayload::SshSig);
    }
    parse_userauth(data).map(ParsedSignPayload::UserAuth)
}

fn parse_userauth(data: &[u8]) -> Result<UserAuthPayload> {
    let mut r = SshReader::new(data);
    let session_id = r.read_bytes().map_err(sign_payload_err("session_id"))?;
    if !(1..=MAX_SESSION_ID_BYTES).contains(&session_id.len()) {
        return Err(CryptoError::UnrecognizedSignPayload(format!(
            "invalid session_id length: {} (expected 1..={MAX_SESSION_ID_BYTES})",
            session_id.len()
        )));
    }

    let msg_type = r.read_u8().map_err(sign_payload_err("msg_type"))?;
    if msg_type != SSH_MSG_USERAUTH_REQUEST {
        return Err(CryptoError::UnrecognizedSignPayload(format!(
            "unexpected SSH message type {msg_type}"
        )));
    }

    let username = r.read_str().map_err(sign_payload_err("username"))?;
    if username.len() > MAX_USERNAME_BYTES {
        return Err(CryptoError::UnrecognizedSignPayload(format!(
            "username exceeds {MAX_USERNAME_BYTES} bytes"
        )));
    }
    let service = r.read_str().map_err(sign_payload_err("service"))?;
    if service != "ssh-connection" {
        return Err(CryptoError::UnrecognizedSignPayload(format!(
            "unexpected SSH service {}",
            sanitize_error_str(service, MAX_ERROR_FIELD_BYTES)
        )));
    }

    let method = r.read_str().map_err(sign_payload_err("method"))?;
    if method != METHOD_PUBLICKEY && method != METHOD_PUBLICKEY_HOSTBOUND {
        return Err(CryptoError::UnrecognizedSignPayload(format!(
            "unexpected auth method {}",
            sanitize_error_str(method, MAX_ERROR_FIELD_BYTES)
        )));
    }

    if !r.read_bool().map_err(sign_payload_err("has_sig"))? {
        return Err(CryptoError::UnrecognizedSignPayload(
            "publickey boolean must be true".into(),
        ));
    }

    let algorithm = r.read_str().map_err(sign_payload_err("algorithm"))?;
    if algorithm.is_empty() || algorithm.len() > MAX_ALGORITHM_BYTES {
        return Err(CryptoError::UnrecognizedSignPayload(format!(
            "invalid algorithm length: {}",
            algorithm.len()
        )));
    }
    let public_key_blob = r
        .read_bytes()
        .map_err(sign_payload_err("public_key_blob"))?;

    let hostbound_server_key_blob = if method == METHOD_PUBLICKEY_HOSTBOUND {
        let host_blob = r
            .read_bytes()
            .map_err(sign_payload_err("hostbound server key"))?;
        if host_blob.is_empty() {
            return Err(CryptoError::UnrecognizedSignPayload(
                "empty hostbound server key".into(),
            ));
        }
        Some(host_blob.to_vec())
    } else {
        None
    };

    r.ensure_eof()
        .map_err(sign_payload_err("userauth trailing"))?;

    Ok(UserAuthPayload {
        session_id: session_id.to_vec(),
        username: username.to_string(),
        service: service.to_string(),
        method: method.to_string(),
        algorithm: algorithm.to_string(),
        public_key_blob: public_key_blob.to_vec(),
        hostbound_server_key_blob,
    })
}

fn parse_sshsig(body: &[u8]) -> Result<SshSigPayload> {
    let mut r = SshReader::new(body);
    let namespace = r.read_str().map_err(sign_payload_err("sshsig namespace"))?;
    if namespace.is_empty() {
        return Err(CryptoError::UnrecognizedSignPayload(
            "empty SSHSIG namespace".into(),
        ));
    }
    if namespace.len() > MAX_NAMESPACE_BYTES {
        return Err(CryptoError::UnrecognizedSignPayload(format!(
            "SSHSIG namespace exceeds {MAX_NAMESPACE_BYTES} bytes"
        )));
    }
    let reserved = r
        .read_bytes()
        .map_err(sign_payload_err("sshsig reserved"))?;
    if !reserved.is_empty() {
        return Err(CryptoError::UnrecognizedSignPayload(
            "SSHSIG reserved field must be empty".into(),
        ));
    }
    let hash_algorithm = r.read_str().map_err(sign_payload_err("sshsig hash_alg"))?;
    let expected_len = match hash_algorithm {
        "sha256" => 32,
        "sha512" => 64,
        other => {
            return Err(CryptoError::UnrecognizedSignPayload(format!(
                "unsupported SSHSIG hash algorithm: {}",
                sanitize_error_str(other, MAX_ERROR_FIELD_BYTES)
            )));
        }
    };
    let message_hash = r.read_bytes().map_err(sign_payload_err("sshsig hash"))?;
    if message_hash.len() != expected_len {
        return Err(CryptoError::UnrecognizedSignPayload(format!(
            "SSHSIG {hash_algorithm} digest length mismatch: got {}, expected {expected_len}",
            message_hash.len()
        )));
    }
    r.ensure_eof()
        .map_err(sign_payload_err("sshsig trailing"))?;

    Ok(SshSigPayload {
        namespace: namespace.to_string(),
        hash_algorithm: hash_algorithm.to_string(),
        message_hash: message_hash.to_vec(),
    })
}

/// Parse an OpenSSH `session-bind@openssh.com` agent extension payload (`PROTOCOL.agent` §4.7).
pub fn parse_session_bind_extension(ext_data: &[u8]) -> Result<SessionBindProof> {
    if ext_data.len() > MAX_SESSION_BIND_BYTES {
        return Err(CryptoError::InvalidSessionBind(format!(
            "session-bind payload exceeds {MAX_SESSION_BIND_BYTES} bytes"
        )));
    }
    let mut r = SshReader::new(ext_data);
    let host_key_blob = r.read_bytes().map_err(session_bind_err("hostkey"))?;
    let session_id = r.read_bytes().map_err(session_bind_err("session_id"))?;
    if !(1..=MAX_SESSION_ID_BYTES).contains(&session_id.len()) {
        return Err(CryptoError::InvalidSessionBind(format!(
            "invalid session_id length: {} (expected 1..={MAX_SESSION_ID_BYTES})",
            session_id.len()
        )));
    }
    let signature_blob = r.read_bytes().map_err(session_bind_err("signature"))?;
    let is_forwarding_reported = r.read_bool().map_err(session_bind_err("is_forwarding"))?;
    r.ensure_eof().map_err(session_bind_err("trailing bytes"))?;

    Ok(SessionBindProof {
        host_key_blob: host_key_blob.to_vec(),
        session_id: session_id.to_vec(),
        signature_blob: signature_blob.to_vec(),
        is_forwarding_reported,
    })
}

/// Verify a `session-bind@openssh.com` proof against the userauth session and optional
/// hostbound server key. `is_forwarding_reported` is not covered by the host signature.
pub fn verify_session_bind(
    proof: &SessionBindProof,
    expected_session_id: &[u8],
    hostbound_server_key_blob: Option<&[u8]>,
) -> Result<VerifiedSessionBind> {
    if !(1..=MAX_SESSION_ID_BYTES).contains(&proof.session_id.len()) {
        return Err(CryptoError::InvalidSessionBind(format!(
            "invalid session_id length: {} (expected 1..={MAX_SESSION_ID_BYTES})",
            proof.session_id.len()
        )));
    }
    if proof.session_id != expected_session_id {
        return Err(CryptoError::InvalidSessionBind(
            "session_id mismatch between session-bind proof and userauth payload".into(),
        ));
    }
    if let Some(hb_key) = hostbound_server_key_blob
        && hb_key != proof.host_key_blob.as_slice()
    {
        return Err(CryptoError::InvalidSessionBind(
            "hostbound server key in userauth payload does not match session-bind host key".into(),
        ));
    }
    let host_key = SshPublicKey::from_ssh_blob(&proof.host_key_blob)
        .map_err(session_bind_err("host key parse"))?;
    host_key
        .verify_ssh_signature(&proof.session_id, &proof.signature_blob)
        .map_err(session_bind_err("host signature invalid"))?;

    Ok(VerifiedSessionBind {
        host_key_algorithm: host_key.algorithm_name().to_string(),
        host_key_fingerprint: ssh_fingerprint_sha256(&proof.host_key_blob),
        host_key_blob: proof.host_key_blob.clone(),
        is_forwarding_reported_by_client: proof.is_forwarding_reported,
    })
}
