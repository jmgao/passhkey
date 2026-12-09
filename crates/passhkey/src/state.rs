//! Persistent desktop agent state with exclusive writer locking, candidate-then-commit
//! atomic persistence, single-paired-phone invariant, and pairing generation tracking
//! (to invalidate in-flight requests on replacement).

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use passhkey_crypto::identity::{DeviceIdentityKeyPair, DeviceIdentityPublicKey};
use passhkey_protocol::pairing::{PairingPsk, identity_fingerprint};
use passhkey_protocol::types::PublicKeySummary;
use passhkey_protocol::wake::{DesktopBearer, Routed};
use serde::{Deserialize, Serialize};
use tokio::sync::{RwLock, watch};
use zeroize::{Zeroize, Zeroizing};

pub const STATE_VERSION: u32 = 1;
const MAX_STATE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// The single active paired phone for this desktop agent. Never serialize this
/// runtime type: persistence and IPC explicitly select separate representations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedPhone {
    pub pairing_id: [u8; 16],
    pub phone_name: String,
    pub phone_id_pk: DeviceIdentityPublicKey,
    pub psk: PairingPsk,
    pub wake: Option<Routed<DesktopBearer>>,
    pub cached_keys: Vec<PublicKeySummary>,
    pub cached_keys_revision: u64,
}

/// Public pairing metadata safe to return over status IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedPhoneStatus {
    pub pairing_id: [u8; 16],
    pub phone_name: String,
    pub phone_id_pk: DeviceIdentityPublicKey,
    pub cached_keys: Vec<PublicKeySummary>,
}

impl PairedPhone {
    pub fn status(&self) -> PairedPhoneStatus {
        PairedPhoneStatus {
            pairing_id: self.pairing_id,
            phone_name: self.phone_name.clone(),
            phone_id_pk: self.phone_id_pk.clone(),
            cached_keys: self.cached_keys.clone(),
        }
    }
}

/// Outcome of attempting to persist a synced key snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheUpdate {
    Applied,
    Stale,
    PairingChanged,
}

#[derive(Clone)]
struct PersistedState {
    identity: DeviceIdentityKeyPair,
    paired_phone: Option<PairedPhone>,
    /// Highest logical request number reserved for the current pairing.
    request_counter: u128,
    /// Monotonic floor for GrapheneOS's signed `attestation.json` timestamp.
    min_grapheneos_timestamp: Option<u64>,
}

#[derive(Deserialize)]
struct VersionProbe {
    version: u32,
}

/// On Windows the entire serialized [`DiskState`] is sealed with user-scoped DPAPI
/// so metadata (`phone_name`, `phone_id_pk`, `cached_keys`, `request_counter`) is
/// authenticated alongside the secrets.
#[cfg(windows)]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WindowsDiskEnvelope {
    version: u32,
    dpapi_b64: String,
}

/// State JSON uses a strict `0600` file inside a `0700` directory on Unix, and is
/// wrapped inside `WindowsDiskEnvelope` on Windows.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskState {
    version: u32,
    #[serde(with = "secret_b64")]
    agent_mldsa87_seed: [u8; 32],
    #[serde(with = "secret_b64")]
    agent_p384_scalar: [u8; 48],
    paired_phone: Option<DiskPhone>,
    request_counter: u128,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_grapheneos_timestamp: Option<u64>,
}

/// Intentionally avoids `#[serde(flatten)]` so serde never buffers secrets inside
/// an unzeroized intermediate `Content` value.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskPhone {
    pairing_id: [u8; 16],
    phone_name: String,
    phone_id_pk: DeviceIdentityPublicKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wake: Option<Routed<DesktopBearer>>,
    tls_pairing_psk: PairingPsk,
    cached_keys: Vec<PublicKeySummary>,
    cached_keys_revision: u64,
}

mod secret_b64 {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde::{Deserializer, Serializer, de};
    use zeroize::Zeroizing;

    pub fn serialize<const N: usize, S: Serializer>(
        bytes: &[u8; N],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let encoded_len = base64::encoded_len(N, false).expect("fixed array length");
        let mut buf = Zeroizing::new(vec![0u8; encoded_len]);
        let n = URL_SAFE_NO_PAD
            .encode_slice(bytes, &mut buf)
            .map_err(serde::ser::Error::custom)?;
        let s = std::str::from_utf8(&buf[..n]).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(s)
    }

    pub fn deserialize<'de, const N: usize, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; N], D::Error> {
        struct FixedB64<const N: usize>;

        impl<const N: usize> de::Visitor<'_> for FixedB64<N> {
            type Value = [u8; N];

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{N}-byte URL-safe unpadded base64 value")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let expected_len = base64::encoded_len(N, false).expect("fixed array length");
                if v.len() != expected_len {
                    return Err(E::invalid_length(v.len(), &self));
                }
                let mut tmp = Zeroizing::new(vec![0u8; base64::decoded_len_estimate(v.len())]);
                let n = URL_SAFE_NO_PAD
                    .decode_slice(v.as_bytes(), &mut tmp)
                    .map_err(|_| E::custom("invalid base64 in secret field"))?;
                if n != N {
                    return Err(E::invalid_length(n, &self));
                }
                let mut out = [0u8; N];
                out.copy_from_slice(&tmp[..N]);
                Ok(out)
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                let v = Zeroizing::new(v);
                self.visit_str(&v)
            }
        }

        deserializer.deserialize_str(FixedB64::<N>)
    }
}

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

impl Drop for DiskState {
    fn drop(&mut self) {
        self.agent_mldsa87_seed.zeroize();
        self.agent_p384_scalar.zeroize();
    }
}

impl PersistedState {
    fn generate_fresh() -> Result<Self> {
        Ok(Self {
            identity: DeviceIdentityKeyPair::generate()?,
            paired_phone: None,
            request_counter: 0,
            min_grapheneos_timestamp: None,
        })
    }
}

/// Apply a candidate state after attempting to persist it. If `rename` already
/// succeeded and only the parent-directory `sync_all` failed, publish `candidate`
/// so RAM stays consistent with disk while still returning the durability error.
fn apply_persist(
    guard: &mut PersistedState,
    candidate: PersistedState,
    persist_result: Result<()>,
) -> (bool, Result<()>) {
    match persist_result {
        Ok(()) => {
            *guard = candidate;
            (true, Ok(()))
        }
        Err(err) if err.is::<crate::ipc_security::PostRenameSyncError>() => {
            tracing::warn!(
                "state file rename succeeded but parent directory sync failed; updating in-memory state to match disk: {err:#}"
            );
            *guard = candidate;
            (true, Err(err))
        }
        Err(err) => (false, Err(err)),
    }
}

/// Thread-safe runtime state shared across the SSH agent listener and pairing flow.
pub struct AgentState {
    path: Option<PathBuf>,
    /// Only `load_or_create_exclusive` and `in_memory` states may mutate/persist.
    writable: bool,
    /// Held for the lifetime of the sole state writer (daemon or standalone pairing/sync CLI).
    _lock_file: Option<File>,
    inner: RwLock<PersistedState>,
    /// Incremented atomically only after a new pairing is published to disk.
    /// In-flight signing tasks subscribe to this watch channel and abort immediately on change.
    pairing_gen_tx: watch::Sender<u64>,
}

impl AgentState {
    fn new(
        path: Option<PathBuf>,
        writable: bool,
        lock_file: Option<File>,
        persisted: PersistedState,
    ) -> Arc<Self> {
        let (pairing_gen_tx, _) = watch::channel(0u64);
        Arc::new(Self {
            path,
            writable,
            _lock_file: lock_file,
            inner: RwLock::new(persisted),
            pairing_gen_tx,
        })
    }

    /// Load or create state as the sole exclusive writer by holding an advisory OS lock on
    /// `<state>.lock`. Fails immediately if another writer (daemon or standalone CLI) holds it.
    pub fn load_or_create_exclusive(path: PathBuf) -> Result<Arc<Self>> {
        let path = std::path::absolute(&path)
            .with_context(|| format!("resolving state path {}", path.display()))?;
        let lock_file = acquire_state_lock(&path)?;
        let persisted = match read_existing_state_file(&path)? {
            Some(raw) => parse_state_bytes(&raw, &path)?,
            None => {
                let fresh = PersistedState::generate_fresh()?;
                write_atomic(&path, &fresh)?;
                fresh
            }
        };
        Ok(Self::new(Some(path), true, Some(lock_file), persisted))
    }

    /// Load an immutable read-only snapshot of `state.json` if it exists, without
    /// creating directories or files and without blocking on a writer lock.
    pub fn load_readonly_if_exists(path: PathBuf) -> Result<Option<Arc<Self>>> {
        let path = std::path::absolute(&path)
            .with_context(|| format!("resolving state path {}", path.display()))?;
        let Some(raw) = read_existing_state_file(&path)? else {
            return Ok(None);
        };
        let persisted = parse_state_bytes(&raw, &path)?;
        Ok(Some(Self::new(Some(path), false, None, persisted)))
    }

    /// Load an immutable read-only snapshot of an existing `state.json` (never blocks behind a
    /// running daemon's exclusive lock and refuses all mutating operations).
    pub fn load_readonly(path: PathBuf) -> Result<Arc<Self>> {
        let display = path.display().to_string();
        Self::load_readonly_if_exists(path)?
            .with_context(|| format!("state file {display} does not exist"))
    }

    /// Create an ephemeral in-memory `AgentState` for automated tests.
    pub fn in_memory() -> Result<Arc<Self>> {
        Ok(Self::new(
            None,
            true,
            None,
            PersistedState::generate_fresh()?,
        ))
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn ensure_writable(&self) -> Result<()> {
        ensure!(
            self.writable,
            "cannot persist changes through a read-only AgentState snapshot"
        );
        Ok(())
    }

    pub fn subscribe_pairing_gen(&self) -> watch::Receiver<u64> {
        self.pairing_gen_tx.subscribe()
    }

    pub fn current_pairing_gen(&self) -> u64 {
        *self.pairing_gen_tx.borrow()
    }

    pub async fn agent_identity(&self) -> Result<DeviceIdentityKeyPair> {
        Ok(self.inner.read().await.identity.clone())
    }

    pub async fn identity_and_phone(&self) -> (DeviceIdentityKeyPair, Option<PairedPhone>) {
        let guard = self.inner.read().await;
        (guard.identity.clone(), guard.paired_phone.clone())
    }

    pub async fn pairing_start_snapshot(&self) -> (u64, DeviceIdentityKeyPair, bool) {
        let guard = self.inner.read().await;
        (
            self.current_pairing_gen(),
            guard.identity.clone(),
            guard.paired_phone.is_some(),
        )
    }

    /// Read desktop identity fingerprint, paired phone status, and GrapheneOS
    /// timestamp floor under a single lock to prevent torn status responses.
    pub async fn status_snapshot(&self) -> (String, Option<PairedPhoneStatus>, Option<u64>) {
        let guard = self.inner.read().await;
        let fingerprint = guard
            .identity
            .public_key()
            .map(|pk| identity_fingerprint(&pk))
            .unwrap_or_default();
        (
            fingerprint,
            guard.paired_phone.as_ref().map(PairedPhone::status),
            guard.min_grapheneos_timestamp,
        )
    }

    pub async fn paired_phone(&self) -> Option<PairedPhone> {
        self.inner.read().await.paired_phone.clone()
    }

    pub async fn cached_keys(&self) -> Vec<PublicKeySummary> {
        self.inner
            .read()
            .await
            .paired_phone
            .as_ref()
            .map(|p| p.cached_keys.clone())
            .unwrap_or_default()
    }

    pub async fn min_grapheneos_timestamp(&self) -> Option<u64> {
        self.inner.read().await.min_grapheneos_timestamp
    }

    /// Persist a monotonically non-decreasing GrapheneOS attestation metadata timestamp.
    pub async fn record_grapheneos_timestamp(&self, timestamp: u64) -> Result<u64> {
        self.ensure_writable()?;
        let mut guard = self.inner.write().await;
        if let Some(current) = guard.min_grapheneos_timestamp
            && current >= timestamp
        {
            return Ok(current);
        }
        if let Some(path) = &self.path {
            let mut candidate = guard.clone();
            candidate.min_grapheneos_timestamp = Some(timestamp);
            let persist = write_atomic(path, &candidate);
            let (_, res) = apply_persist(&mut guard, candidate, persist);
            res?;
        } else {
            guard.min_grapheneos_timestamp = Some(timestamp);
        }
        Ok(timestamp)
    }

    /// Atomically commit a new paired phone: persist the candidate state to disk first, and only
    /// publish it in memory and increment `pairing_gen` once the rename succeeds.
    pub async fn commit_pairing(&self, new_phone: PairedPhone) -> Result<Option<PairedPhone>> {
        self.commit_pairing_inner(new_phone, None, None, true).await
    }

    /// Atomically commit a new paired phone (and optional rotated desktop identity) while
    /// enforcing that the pairing generation observed when the invitation was created is still
    /// current. Idempotent re-completion for the still-current `pairing_id` is allowed.
    pub async fn commit_pairing_checked(
        &self,
        new_phone: PairedPhone,
        new_identity: Option<DeviceIdentityKeyPair>,
        expected_start_gen: u64,
        replace_allowed: bool,
    ) -> Result<Option<PairedPhone>> {
        self.commit_pairing_inner(
            new_phone,
            new_identity,
            Some(expected_start_gen),
            replace_allowed,
        )
        .await
    }

    async fn commit_pairing_inner(
        &self,
        mut new_phone: PairedPhone,
        new_identity: Option<DeviceIdentityKeyPair>,
        expected_start_gen: Option<u64>,
        replace_allowed: bool,
    ) -> Result<Option<PairedPhone>> {
        self.ensure_writable()?;
        let mut guard = self.inner.write().await;

        let is_idempotent_same = if let Some(current) = guard
            .paired_phone
            .as_ref()
            .filter(|p| p.pairing_id == new_phone.pairing_id)
        {
            ensure!(
                current.psk == new_phone.psk,
                "PSK changed for an existing pairing ID"
            );
            ensure!(
                current.phone_id_pk == new_phone.phone_id_pk,
                "phone identity changed for an existing pairing ID"
            );
            if let Some(ref id) = new_identity {
                ensure!(
                    id.public_key()? == guard.identity.public_key()?,
                    "desktop identity changed for an existing pairing ID"
                );
            }
            if current.cached_keys_revision > new_phone.cached_keys_revision {
                new_phone.cached_keys = current.cached_keys.clone();
                new_phone.cached_keys_revision = current.cached_keys_revision;
            }
            true
        } else {
            false
        };

        if let Some(start_gen) = expected_start_gen
            && !is_idempotent_same
            && self.current_pairing_gen() != start_gen
        {
            bail!(
                "pairing state changed since this invitation was started; start a new pairing session"
            );
        }
        if !is_idempotent_same && guard.paired_phone.is_some() && !replace_allowed {
            bail!("already paired; pass --replace to replace the active phone");
        }

        let mut candidate = guard.clone();
        if !is_idempotent_same {
            candidate.request_counter = 0;
            if let Some(id) = new_identity {
                candidate.identity = id;
            }
        }
        let previous = candidate.paired_phone.replace(new_phone);

        let persist = match &self.path {
            Some(path) => write_atomic(path, &candidate),
            None => Ok(()),
        };
        let (published, res) = apply_persist(&mut guard, candidate, persist);
        if published && !is_idempotent_same {
            self.pairing_gen_tx.send_modify(|g| *g = g.wrapping_add(1));
        }
        res?;
        Ok(previous)
    }

    /// Reserve once, before sealing a request. Both transports, retries and
    /// cancellation use this same ID. A crash may skip a number, never reuse it.
    pub async fn next_request_id(&self, pairing_id: [u8; 16]) -> Result<[u8; 16]> {
        self.ensure_writable()?;
        let mut guard = self.inner.write().await;
        ensure!(
            guard.paired_phone.as_ref().map(|p| p.pairing_id) == Some(pairing_id),
            "phone pairing changed before request"
        );
        let next = guard
            .request_counter
            .checked_add(1)
            .context("request counter exhausted")?;
        if let Some(path) = &self.path {
            let mut candidate = guard.clone();
            candidate.request_counter = next;
            let persist = write_atomic(path, &candidate);
            let (_, res) = apply_persist(&mut guard, candidate, persist);
            res?;
        } else {
            guard.request_counter = next;
        }
        Ok(next.to_le_bytes())
    }

    /// Update the cached public keys from an authenticated `KeySync` snapshot.
    /// Rejects older revisions without writing, and skips disk writes when unchanged.
    pub async fn update_cached_keys(
        &self,
        pairing_id: [u8; 16],
        revision: u64,
        keys: Vec<PublicKeySummary>,
    ) -> Result<CacheUpdate> {
        self.ensure_writable()?;
        let mut guard = self.inner.write().await;
        let Some(ref phone) = guard.paired_phone else {
            return Ok(CacheUpdate::PairingChanged);
        };
        if phone.pairing_id != pairing_id {
            return Ok(CacheUpdate::PairingChanged);
        }
        if revision < phone.cached_keys_revision {
            return Ok(CacheUpdate::Stale);
        }
        if revision == phone.cached_keys_revision && phone.cached_keys == keys {
            return Ok(CacheUpdate::Applied);
        }
        if let Some(path) = &self.path {
            let mut candidate = guard.clone();
            if let Some(ref mut p) = candidate.paired_phone {
                p.cached_keys = keys;
                p.cached_keys_revision = revision;
            }
            let persist = write_atomic(path, &candidate);
            let (_, res) = apply_persist(&mut guard, candidate, persist);
            res?;
        } else if let Some(ref mut p) = guard.paired_phone {
            p.cached_keys = keys;
            p.cached_keys_revision = revision;
        }
        Ok(CacheUpdate::Applied)
    }
}

fn normalize_state_path(path: &Path) -> Result<PathBuf> {
    let abs = std::path::absolute(path)
        .with_context(|| format!("resolving state path {}", path.display()))?;
    let mut tail = Vec::new();
    let mut cur = abs.as_path();
    let mut resolved = loop {
        match std::fs::canonicalize(cur) {
            Ok(canon) => break canon,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = cur.file_name() else {
                    break cur.to_path_buf();
                };
                tail.push(name.to_os_string());
                let Some(parent) = cur.parent() else {
                    break cur.to_path_buf();
                };
                cur = parent;
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("canonicalizing state path {}", path.display()));
            }
        }
    };
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

/// Compare two state file paths after resolving symlinks on the longest existing ancestor.
pub fn same_state_path(a: &Path, b: &Path) -> Result<bool> {
    let a = normalize_state_path(a)?;
    let b = normalize_state_path(b)?;
    #[cfg(windows)]
    {
        fn canonical_key(path: &Path) -> String {
            let s = path.to_string_lossy();
            let stripped = match s.strip_prefix(r"\\?\UNC\") {
                Some(rest) => format!(r"\\{rest}"),
                None => s.strip_prefix(r"\\?\").unwrap_or(&s).to_owned(),
            };
            stripped.to_lowercase()
        }
        Ok(canonical_key(&a) == canonical_key(&b))
    }
    #[cfg(not(windows))]
    {
        Ok(a == b)
    }
}

fn ensure_private_parent_dir(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(unix)]
    crate::ipc_security::ensure_private_dir(parent)?;
    #[cfg(windows)]
    crate::ipc_security::windows_ipc::ensure_private_dir(parent)?;
    #[cfg(not(any(unix, windows)))]
    std::fs::create_dir_all(parent)?;
    Ok(())
}

fn lock_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Returns `true` if no active writer currently holds the exclusive state lock for `path`.
/// Never creates directories or lock files.
pub fn is_state_lock_free(path: &Path) -> bool {
    let lp = lock_path_for(path);
    let file = match crate::ipc_security::open_existing_private_file_readonly(&lp) {
        Ok(Some(f)) => f,
        Ok(None) => return true,
        Err(_) => return false,
    };
    file.try_lock_shared().is_ok()
}

fn acquire_state_lock(path: &Path) -> Result<File> {
    ensure_private_parent_dir(path)?;
    let lp = lock_path_for(path);
    let file = crate::ipc_security::open_private_lock_file(&lp)
        .with_context(|| format!("opening state lock file {}", lp.display()))?;
    file.try_lock().map_err(|_| {
        anyhow::anyhow!(
            "another passhkey process (daemon or CLI) holds the state lock at {}",
            lp.display()
        )
    })?;
    Ok(file)
}

impl DiskPhone {
    fn from_runtime(phone: &PairedPhone) -> Self {
        Self {
            pairing_id: phone.pairing_id,
            phone_name: phone.phone_name.clone(),
            phone_id_pk: phone.phone_id_pk.clone(),
            wake: phone.wake.clone(),
            tls_pairing_psk: phone.psk.clone(),
            cached_keys: phone.cached_keys.clone(),
            cached_keys_revision: phone.cached_keys_revision,
        }
    }

    fn into_runtime(self) -> Result<PairedPhone> {
        ensure!(
            !is_all_zero(self.tls_pairing_psk.as_bytes()),
            "all-zero tls_pairing_psk in state file"
        );
        Ok(PairedPhone {
            pairing_id: self.pairing_id,
            phone_name: self.phone_name,
            phone_id_pk: self.phone_id_pk,
            psk: self.tls_pairing_psk,
            wake: self.wake,
            cached_keys: self.cached_keys,
            cached_keys_revision: self.cached_keys_revision,
        })
    }
}

impl DiskState {
    fn from_runtime(state: &PersistedState) -> Self {
        let (ml_seed, p384_scalar) = state.identity.to_seeds();
        Self {
            version: STATE_VERSION,
            agent_mldsa87_seed: *ml_seed,
            agent_p384_scalar: *p384_scalar,
            paired_phone: state.paired_phone.as_ref().map(DiskPhone::from_runtime),
            request_counter: state.request_counter,
            min_grapheneos_timestamp: state.min_grapheneos_timestamp,
        }
    }

    fn into_runtime(mut self) -> Result<PersistedState> {
        ensure!(
            self.version == STATE_VERSION,
            "unsupported desktop state version {} (expected {STATE_VERSION})",
            self.version
        );
        ensure!(
            !is_all_zero(&self.agent_mldsa87_seed),
            "missing or all-zero agent_mldsa87_seed in state file"
        );
        let mut seed = self.agent_mldsa87_seed;
        let mut scalar = self.agent_p384_scalar;
        let identity = DeviceIdentityKeyPair::from_seeds(seed, scalar);
        seed.zeroize();
        scalar.zeroize();
        let identity = identity.context("invalid stored desktop identity keypair")?;
        let paired_phone = self
            .paired_phone
            .take()
            .map(DiskPhone::into_runtime)
            .transpose()?;
        let request_counter = if paired_phone.is_some() {
            self.request_counter
        } else {
            0
        };
        Ok(PersistedState {
            identity,
            paired_phone,
            request_counter,
            min_grapheneos_timestamp: self.min_grapheneos_timestamp,
        })
    }
}

fn check_state_version(raw: &[u8], path: &Path) -> Result<()> {
    let probe: VersionProbe = serde_json::from_slice(raw)
        .with_context(|| format!("parsing state version from {}", path.display()))?;
    ensure!(
        probe.version == STATE_VERSION,
        "unsupported desktop state version {} in {} (expected {STATE_VERSION})",
        probe.version,
        path.display()
    );
    Ok(())
}

fn parse_state_bytes(raw: &[u8], path: &Path) -> Result<PersistedState> {
    check_state_version(raw, path)?;
    #[cfg(windows)]
    let inner = {
        let envelope: WindowsDiskEnvelope = serde_json::from_slice(raw)
            .with_context(|| format!("parsing state envelope from {}", path.display()))?;
        let inner = windows_dpapi::unseal_state(&envelope.dpapi_b64)
            .with_context(|| format!("unsealing state from {}", path.display()))?;
        check_state_version(&inner, path)?;
        inner
    };
    #[cfg(windows)]
    let body: &[u8] = &inner;
    #[cfg(not(windows))]
    let body: &[u8] = raw;
    let parsed: DiskState = serde_json::from_slice(body)
        .with_context(|| format!("parsing state from {}", path.display()))?;
    parsed.into_runtime()
}

fn read_existing_state_file(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(mut file) = crate::ipc_security::open_existing_private_file_readonly(path)
        .with_context(|| format!("reading state from {}", path.display()))?
    else {
        return Ok(None);
    };
    let meta = file
        .metadata()
        .with_context(|| format!("inspecting state file {}", path.display()))?;
    ensure!(
        meta.len() <= MAX_STATE_FILE_BYTES,
        "state file {} exceeds maximum size ({} > {MAX_STATE_FILE_BYTES} bytes)",
        path.display(),
        meta.len()
    );
    let raw = crate::util::read_bounded_zeroizing(
        &mut file,
        meta.len() as usize,
        MAX_STATE_FILE_BYTES as usize,
    )
    .with_context(|| format!("reading state from {}", path.display()))?;
    Ok(Some(raw))
}

#[derive(Default)]
struct CountingWriter(usize);

impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serialize to pretty JSON in a single exact-sized `Zeroizing` allocation so
/// `Vec` growth cannot leave unzeroized copies of secret fields on the heap.
fn serialize_json_pretty_zeroizing(value: &impl Serialize) -> Result<Zeroizing<Vec<u8>>> {
    let mut counter = CountingWriter::default();
    serde_json::to_writer_pretty(&mut counter, value)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer_pretty(&mut *buf, value)?;
    Ok(buf)
}

fn write_atomic(path: &Path, state: &PersistedState) -> Result<()> {
    ensure_private_parent_dir(path)?;
    let on_disk = DiskState::from_runtime(state);
    let inner = serialize_json_pretty_zeroizing(&on_disk)?;
    #[cfg(windows)]
    {
        let envelope = WindowsDiskEnvelope {
            version: STATE_VERSION,
            dpapi_b64: windows_dpapi::seal_state(&inner)?,
        };
        drop(inner);
        let data = serde_json::to_vec_pretty(&envelope)?;
        crate::ipc_security::write_private_file_atomic(path, &data)
    }
    #[cfg(not(windows))]
    {
        crate::ipc_security::write_private_file_atomic(path, &inner)
    }
}

#[cfg(windows)]
mod windows_dpapi {
    use std::ffi::c_void;
    use std::ptr;

    use anyhow::{Context, Result, bail, ensure};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use zeroize::{Zeroize, Zeroizing};

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    const STATE_ENTROPY: &[u8] = b"passhkey/desktop-state/v1\0";

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(h: *mut c_void) -> *mut c_void;
    }

    fn dpapi_protect(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>> {
        ensure!(!plaintext.is_empty(), "DPAPI plaintext must not be empty");
        ensure!(!entropy.is_empty(), "DPAPI entropy must not be empty");
        let in_blob = DataBlob {
            cb_data: u32::try_from(plaintext.len()).context("DPAPI input too large")?,
            pb_data: plaintext.as_ptr() as *mut u8,
        };
        let entropy_blob = DataBlob {
            cb_data: u32::try_from(entropy.len()).context("DPAPI entropy too large")?,
            pb_data: entropy.as_ptr() as *mut u8,
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                &entropy_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            bail!("Windows DPAPI CryptProtectData failed");
        }
        let slice =
            unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) };
        let res = slice.to_vec();
        unsafe {
            let _ = LocalFree(out_blob.pb_data as *mut c_void);
        }
        Ok(res)
    }

    fn dpapi_unprotect(ciphertext: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        // Reject empty slices before FFI so a dangling non-null slice pointer is never passed.
        ensure!(!ciphertext.is_empty(), "DPAPI ciphertext must not be empty");
        ensure!(!entropy.is_empty(), "DPAPI entropy must not be empty");
        let in_blob = DataBlob {
            cb_data: u32::try_from(ciphertext.len()).context("DPAPI blob too large")?,
            pb_data: ciphertext.as_ptr() as *mut u8,
        };
        let entropy_blob = DataBlob {
            cb_data: u32::try_from(entropy.len()).context("DPAPI entropy too large")?,
            pb_data: entropy.as_ptr() as *mut u8,
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                &entropy_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            bail!("Windows DPAPI CryptUnprotectData failed");
        }
        let len = out_blob.cb_data as usize;
        let slice = unsafe { std::slice::from_raw_parts_mut(out_blob.pb_data, len) };
        let result = if (len as u64) > super::MAX_STATE_FILE_BYTES {
            Err(anyhow::anyhow!(
                "unsealed DPAPI state exceeds maximum size ({len} > {} bytes)",
                super::MAX_STATE_FILE_BYTES
            ))
        } else {
            Ok(Zeroizing::new(slice.to_vec()))
        };
        slice.zeroize();
        unsafe {
            let _ = LocalFree(out_blob.pb_data as *mut c_void);
        }
        result
    }

    pub(super) fn seal_state(plaintext: &[u8]) -> Result<String> {
        Ok(STANDARD.encode(dpapi_protect(plaintext, STATE_ENTROPY)?))
    }

    pub(super) fn unseal_state(sealed_b64: &str) -> Result<Zeroizing<Vec<u8>>> {
        ensure!(!sealed_b64.is_empty(), "empty DPAPI state payload");
        let ct = STANDARD
            .decode(sealed_b64)
            .context("invalid base64 in DPAPI state payload")?;
        dpapi_unprotect(&ct, STATE_ENTROPY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use passhkey_crypto::keys::{
        BiometricAuthPolicy, HardwareSecurityLevel, ProtectionTier, SoftwareKeyPair,
        SshKeyAlgorithm,
    };
    use passhkey_crypto::random_bytes;

    fn dummy_phone(name: &str) -> PairedPhone {
        let id = DeviceIdentityKeyPair::generate().unwrap();
        PairedPhone {
            pairing_id: random_bytes::<16>().unwrap(),
            phone_name: name.into(),
            phone_id_pk: id.public_key().unwrap(),
            psk: PairingPsk::from_bytes(random_bytes().unwrap()),
            wake: None,
            cached_keys: vec![],
            cached_keys_revision: 0,
        }
    }

    fn dummy_key(seed: u8, label: &str) -> PublicKeySummary {
        let pk = SoftwareKeyPair::Ed25519 {
            ed25519_seed: [seed; 32],
        }
        .public_key()
        .unwrap();
        PublicKeySummary {
            key_id: format!("k{seed}"),
            label: label.into(),
            algorithm: SshKeyAlgorithm::Ed25519,
            ssh_public_key_blob: pk.to_ssh_blob(),
            certificates: vec![],
            fingerprint_sha256: pk.fingerprint_sha256(),
            protection_tier: ProtectionTier::HardwareSigningKey,
            security_level: HardwareSecurityLevel::Tee,
            auth_policy: BiometricAuthPolicy::PerOperationCryptoObject,
            invalidate_on_biometric_enrollment: true,
        }
    }

    #[tokio::test]
    async fn exclusive_lock_blocks_concurrent_writer_and_failed_commit_leaves_ram_intact() {
        let dir = std::env::temp_dir().join(format!("passhkey_state_tx_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state_path = dir.join("state.json");

        assert!(is_state_lock_free(&state_path));
        assert!(
            AgentState::load_readonly_if_exists(state_path.clone())
                .unwrap()
                .is_none()
        );
        assert!(
            !dir.exists(),
            "load_readonly_if_exists must not create dirs"
        );

        let writer1 = AgentState::load_or_create_exclusive(state_path.clone()).unwrap();
        assert!(!is_state_lock_free(&state_path));
        assert!(AgentState::load_or_create_exclusive(state_path.clone()).is_err());

        let p1 = dummy_phone("phone-1");
        writer1.commit_pairing(p1.clone()).await.unwrap();
        assert_eq!(writer1.current_pairing_gen(), 1);
        assert_eq!(writer1.paired_phone().await.unwrap().phone_name, "phone-1");

        // Read-only snapshot must not block behind writer1 and must refuse writes.
        let ro = AgentState::load_readonly(state_path.clone()).unwrap();
        assert_eq!(ro.paired_phone().await.unwrap().phone_name, "phone-1");
        assert!(
            ro.update_cached_keys(p1.pairing_id, 1, vec![])
                .await
                .is_err()
        );
        assert!(ro.record_grapheneos_timestamp(10).await.is_err());
        assert!(ro.commit_pairing(dummy_phone("phone-x")).await.is_err());

        // Competing invitation started at gen 0 must be rejected now that gen is 1.
        let p_competing = dummy_phone("phone-competing");
        assert!(
            writer1
                .commit_pairing_checked(p_competing, None, 0, false)
                .await
                .is_err()
        );
        assert_eq!(writer1.paired_phone().await.unwrap().phone_name, "phone-1");
        // Idempotent re-completion for the still-current pairing_id succeeds without bumping gen.
        writer1
            .commit_pairing_checked(p1.clone(), None, 0, false)
            .await
            .unwrap();
        assert_eq!(writer1.current_pairing_gen(), 1);

        // A new secret for the same ID isn't an idempotent pairing, even with --replace.
        let mut conflicting = p1.clone();
        let mut bytes = *p1.psk.as_bytes();
        bytes[0] ^= 1;
        conflicting.psk = PairingPsk::from_bytes(bytes);
        assert!(writer1.commit_pairing(conflicting).await.is_err());
        assert_eq!(writer1.current_pairing_gen(), 1);
        assert_eq!(writer1.paired_phone().await.unwrap().psk, p1.psk);
        assert_eq!(
            AgentState::load_readonly(state_path.clone())
                .unwrap()
                .paired_phone()
                .await
                .unwrap()
                .psk,
            p1.psk
        );

        // Force a disk commit failure by replacing state_path with a directory.
        let orig_pk = writer1
            .agent_identity()
            .await
            .unwrap()
            .public_key()
            .unwrap();
        let rotated = DeviceIdentityKeyPair::generate().unwrap();
        std::fs::remove_file(&state_path).unwrap();
        std::fs::create_dir(&state_path).unwrap();

        let p2 = dummy_phone("phone-2");
        assert!(
            writer1
                .commit_pairing_checked(p2.clone(), Some(rotated.clone()), 1, true)
                .await
                .is_err()
        );

        assert_eq!(writer1.current_pairing_gen(), 1);
        assert_eq!(writer1.paired_phone().await.unwrap().phone_name, "phone-1");
        assert_eq!(
            writer1
                .agent_identity()
                .await
                .unwrap()
                .public_key()
                .unwrap(),
            orig_pk,
            "failed commit must not rotate desktop identity"
        );

        // Restoring the path allows atomic pairing + identity rotation.
        std::fs::remove_dir(&state_path).unwrap();
        let rotated_pk = rotated.public_key().unwrap();
        let prev = writer1
            .commit_pairing_checked(p2.clone(), Some(rotated), 1, true)
            .await
            .unwrap();
        assert_eq!(prev.unwrap().pairing_id, p1.pairing_id);
        assert_eq!(writer1.current_pairing_gen(), 2);
        assert_eq!(
            writer1
                .agent_identity()
                .await
                .unwrap()
                .public_key()
                .unwrap(),
            rotated_pk
        );
        // Conflicting identity for the same pairing_id is rejected.
        assert!(
            writer1
                .commit_pairing_checked(
                    p2,
                    Some(DeviceIdentityKeyPair::generate().unwrap()),
                    1,
                    true,
                )
                .await
                .is_err()
        );

        drop(writer1);
        assert!(is_state_lock_free(&state_path));
        let reloaded = AgentState::load_readonly(state_path).unwrap();
        assert_eq!(
            reloaded
                .agent_identity()
                .await
                .unwrap()
                .public_key()
                .unwrap(),
            rotated_pk
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn request_counters_are_durable_exclusive_and_scoped_to_the_pairing() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("passhkey_seq_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("state.json");
        let phone = dummy_phone("one");
        let pid = phone.pairing_id;
        let st = AgentState::load_or_create_exclusive(path.clone())?;
        st.commit_pairing(phone.clone()).await?;
        let (a, b) = tokio::try_join!(st.next_request_id(pid), st.next_request_id(pid))?;
        let mut ids = [a, b].map(u128::from_le_bytes);
        ids.sort();
        assert_eq!(ids, [1, 2]);
        st.commit_pairing(phone).await?;
        drop(st);

        let st = AgentState::load_or_create_exclusive(path.clone())?;
        assert_eq!(st.next_request_id(pid).await?, 3u128.to_le_bytes());
        let new_phone = dummy_phone("two");
        let new_pid = new_phone.pairing_id;
        st.commit_pairing(new_phone).await?;
        assert!(st.next_request_id(pid).await.is_err());
        assert_eq!(st.next_request_id(new_pid).await?, 1u128.to_le_bytes());

        std::fs::remove_file(&path)?;
        std::fs::create_dir(&path)?;
        assert!(st.next_request_id(new_pid).await.is_err());
        assert_eq!(st.inner.read().await.request_counter, 1);
        st.inner.write().await.request_counter = u128::MAX;
        assert!(st.next_request_id(new_pid).await.is_err());
        drop(st);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn pairing_secret_persists_but_is_absent_from_status_and_debug() -> Result<()> {
        use crate::control_ipc::ControlResponse;

        let dir = std::env::temp_dir().join(format!("passhkey_psk_state_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("state.json");
        let phone = dummy_phone("test phone");
        let state = AgentState::load_or_create_exclusive(path.clone())?;
        state.commit_pairing(phone.clone()).await?;
        drop(state);
        let reloaded = AgentState::load_readonly(path.clone())?
            .paired_phone()
            .await
            .unwrap();
        assert_eq!(reloaded.psk, phone.psk);
        assert_eq!(reloaded.status(), phone.status());
        let status = ControlResponse::Status {
            hostname: "desktop".into(),
            agent_id_fingerprint: String::new(),
            state_path: Some(path.clone()),
            wake_broker_id: None,
            min_grapheneos_timestamp: None,
            paired_phone: Some(reloaded.status()),
        };
        let wire = serde_json::to_value(&status)?;
        assert!(wire.get("cached_keys").is_none());
        assert_eq!(wire["paired_phone"]["phone_name"], "test phone");
        assert!(wire["paired_phone"].get("tls_pairing_psk").is_none());
        assert!(wire["paired_phone"].get("ble_rpa_key").is_none());
        assert!(wire["paired_phone"].get("wake").is_none());
        assert!(
            matches!(serde_json::from_value(wire)?, ControlResponse::Status { paired_phone: Some(p), .. } if p == phone.status())
        );
        let debug_str = format!("{reloaded:?}");
        assert!(debug_str.contains("PairingPsk(REDACTED)"));

        #[cfg(windows)]
        {
            let mut disk: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
            let obj = disk.as_object_mut().unwrap();
            assert_eq!(obj["version"], 1);
            assert!(obj.get("dpapi_b64").is_some_and(|v| v.is_string()));
            assert_eq!(obj.len(), 2, "Windows state must seal the entire DiskState");
            assert!(!String::from_utf8_lossy(&std::fs::read(&path)?).contains("test phone"));
            // Empty ciphertext must be rejected cleanly before FFI.
            assert!(windows_dpapi::unseal_state("").is_err());
            // Extra plaintext fields must be rejected by deny_unknown_fields.
            obj.insert("paired_phone".into(), serde_json::Value::Null);
            std::fs::write(&path, serde_json::to_vec(&disk)?)?;
            assert!(AgentState::load_readonly(path.clone()).is_err());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path)?.permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn version_is_checked_before_deserializing_and_credentials_are_validated() -> Result<()> {
        let path = Path::new("/nonexistent/state.json");
        for version in [0, 2, 3] {
            let unsupported = serde_json::json!({"version": version, "unknown_future_field": true});
            let raw = serde_json::to_vec(&unsupported)?;
            let err = parse_state_bytes(&raw, path).err().unwrap();
            assert!(
                err.to_string()
                    .contains(&format!("unsupported desktop state version {version}")),
                "unexpected error: {err:#}"
            );

            #[cfg(windows)]
            {
                let envelope = WindowsDiskEnvelope {
                    version: 1,
                    dpapi_b64: windows_dpapi::seal_state(&raw)?,
                };
                let sealed = serde_json::to_vec(&envelope)?;
                let inner_err = parse_state_bytes(&sealed, path).err().unwrap();
                assert_eq!(inner_err.to_string(), err.to_string());
            }
        }

        let mut state = PersistedState::generate_fresh()?;
        state.paired_phone = Some(dummy_phone("phone"));
        let disk = serde_json::to_value(DiskState::from_runtime(&state))?;
        assert_eq!(disk["version"], 1);

        // Exact-sized pretty serialization never reallocates.
        let encoded = serialize_json_pretty_zeroizing(&DiskState::from_runtime(&state))?;
        assert_eq!(encoded.len(), encoded.capacity());

        // Missing or all-zero PSK fails closed.
        let mut without_psk = disk.clone();
        without_psk["paired_phone"]
            .as_object_mut()
            .unwrap()
            .remove("tls_pairing_psk");
        assert!(serde_json::from_value::<DiskState>(without_psk).is_err());

        let mut zero_psk = disk.clone();
        zero_psk["paired_phone"]["tls_pairing_psk"] =
            serde_json::to_value(PairingPsk::from_bytes([0; 48]))?;
        assert!(
            serde_json::from_value::<DiskState>(zero_psk)?
                .into_runtime()
                .is_err()
        );

        // Unknown fields (such as removed ble_rpa_key) are rejected.
        let mut with_rpa = disk.clone();
        with_rpa["paired_phone"]["ble_rpa_key"] = serde_json::json!([1, 2, 3]);
        assert!(serde_json::from_value::<DiskState>(with_rpa).is_err());

        // Invalid P-384 scalars (zero and >= curve order) are rejected eagerly.
        for bad_scalar in [[0u8; 48], [0xffu8; 48]] {
            let mut bad = disk.clone();
            bad["agent_p384_scalar"] = URL_SAFE_NO_PAD.encode(bad_scalar).into();
            assert!(
                serde_json::from_value::<DiskState>(bad)?
                    .into_runtime()
                    .is_err()
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn cached_keys_revision_is_monotonic_and_skips_noop_writes() {
        let dir = std::env::temp_dir().join(format!("passhkey_state_noop_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state_path = dir.join("state.json");

        let st = AgentState::load_or_create_exclusive(state_path.clone()).unwrap();
        let p = dummy_phone("phone-1");
        let pid = p.pairing_id;
        st.commit_pairing(p).await.unwrap();

        let k1 = dummy_key(1, "one");
        let k2 = dummy_key(2, "two");
        assert_eq!(
            st.update_cached_keys(pid, 5, vec![k2.clone()])
                .await
                .unwrap(),
            CacheUpdate::Applied
        );
        assert_eq!(
            st.update_cached_keys([0xee; 16], 6, vec![]).await.unwrap(),
            CacheUpdate::PairingChanged
        );

        // Replace file with a directory so any attempted write fails.
        std::fs::remove_file(&state_path).unwrap();
        std::fs::create_dir(&state_path).unwrap();
        assert_eq!(
            st.update_cached_keys(pid, 5, vec![k2.clone()])
                .await
                .unwrap(),
            CacheUpdate::Applied
        );
        assert_eq!(
            st.update_cached_keys(pid, 4, vec![k1]).await.unwrap(),
            CacheUpdate::Stale
        );
        let phone = st.paired_phone().await.unwrap();
        assert_eq!(phone.cached_keys_revision, 5);
        assert_eq!(phone.cached_keys, vec![k2]);

        drop(st);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn grapheneos_timestamp_is_monotonic_and_survives_replace() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("passhkey_state_gos_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("state.json");

        let st = AgentState::load_or_create_exclusive(path.clone())?;
        assert_eq!(st.min_grapheneos_timestamp().await, None);
        assert_eq!(
            st.record_grapheneos_timestamp(1_750_000_000).await?,
            1_750_000_000
        );
        assert_eq!(
            st.record_grapheneos_timestamp(1_740_000_000).await?,
            1_750_000_000
        );
        st.commit_pairing(dummy_phone("p1")).await?;
        st.commit_pairing(dummy_phone("p2")).await?;
        drop(st);

        let ro = AgentState::load_readonly(path)?;
        assert_eq!(ro.min_grapheneos_timestamp().await, Some(1_750_000_000));
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn post_rename_sync_error_updates_ram_while_returning_error() -> Result<()> {
        let mut current = PersistedState::generate_fresh()?;
        let mut candidate = current.clone();
        candidate.request_counter = 7;

        let (published, res) = apply_persist(
            &mut current,
            candidate.clone(),
            Err(anyhow::anyhow!("rename failed")),
        );
        assert!(!published && res.is_err());
        assert_eq!(current.request_counter, 0);

        let (published, res) = apply_persist(
            &mut current,
            candidate,
            Err(crate::ipc_security::PostRenameSyncError(anyhow::anyhow!("fsync failed")).into()),
        );
        assert!(published && res.is_err());
        assert_eq!(current.request_counter, 7);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn refuses_existing_permissive_parent_dir_without_chmod() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("passhkey_perm_parent_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let state_path = dir.join("state.json");
        assert!(
            AgentState::load_or_create_exclusive(state_path.clone()).is_err(),
            "must reject pre-existing 0755 parent directory"
        );
        assert!(
            AgentState::load_readonly_if_exists(state_path).is_err(),
            "load_readonly must also reject pre-existing 0755 parent directory"
        );
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "must NOT chmod pre-existing directory");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_zero_seed_permissive_mode_symlink_and_oversized_state() -> Result<()> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let dir =
            std::env::temp_dir().join(format!("passhkey_state_hardening_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::ipc_security::ensure_private_dir(&dir)?;

        // 1. Missing / all-zero agent_mldsa87_seed must fail closed.
        let fresh = PersistedState::generate_fresh()?;
        let mut disk = serde_json::to_value(DiskState::from_runtime(&fresh))?;
        disk.as_object_mut().unwrap().remove("agent_mldsa87_seed");
        assert!(serde_json::from_value::<DiskState>(disk.clone()).is_err());
        disk["agent_mldsa87_seed"] = URL_SAFE_NO_PAD.encode([0u8; 32]).into();
        assert!(
            serde_json::from_value::<DiskState>(disk)?
                .into_runtime()
                .is_err()
        );

        // 2. Permissive mode (0644) on existing state.json must be rejected.
        let path = dir.join("state.json");
        let st = AgentState::load_or_create_exclusive(path.clone())?;
        drop(st);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        assert!(AgentState::load_readonly(path.clone()).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        assert!(AgentState::load_readonly(path.clone()).is_ok());

        // 3. Symlink state.json and symlink lock file must be rejected (O_NOFOLLOW).
        let link = dir.join("state_link.json");
        std::os::unix::fs::symlink(&path, &link)?;
        assert!(AgentState::load_readonly(link.clone()).is_err());
        std::os::unix::fs::symlink(lock_path_for(&path), lock_path_for(&link))?;
        assert!(!is_state_lock_free(&link));

        // 4. Oversized state.json (> 16 MiB) must be rejected before parsing.
        let big = dir.join("big.json");
        {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&big)?;
            f.set_len(MAX_STATE_FILE_BYTES + 1)?;
        }
        assert!(AgentState::load_readonly(big).is_err());

        // 5. same_state_path resolves symlinks on existing ancestors and handles missing leaves.
        let alias =
            std::env::temp_dir().join(format!("passhkey_state_alias_{}", std::process::id()));
        let _ = std::fs::remove_file(&alias);
        std::os::unix::fs::symlink(&dir, &alias)?;
        assert!(same_state_path(
            &dir.join("future.json"),
            &alias.join("future.json")
        )?);
        assert!(!same_state_path(&dir.join("a.json"), &dir.join("b.json"))?);
        let _ = std::fs::remove_file(&alias);

        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
