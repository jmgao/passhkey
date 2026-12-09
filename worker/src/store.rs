use crate::{CHALLENGE_TTL, Rejected, Result, ct_eq, hash, read_schema_version};
use passhkey_crypto::identity::DeviceIdentityPublicKey;
use passhkey_protocol::{
    request_state::MAX_CLOCK_SKEW_SECS,
    wake::{self, Confirmation, MAX_GRANT_LIFETIME_SECS, Registration, Revocation},
};
use wasm_bindgen::{JsCast, JsValue, closure::Closure, prelude::wasm_bindgen};
use worker::{SqlStorage, SqlStorageValue as Value, Storage, js_sys};

// workers-rs exposes transaction() for async KV operations, but not the
// synchronous SQL rollback boundary. Use the runtime method on that same storage.
#[wasm_bindgen]
extern "C" {
    type SqlTransactions;
    #[wasm_bindgen(method, catch, js_name = transactionSync)]
    fn transaction_sync(
        this: &SqlTransactions,
        callback: &js_sys::Function,
    ) -> std::result::Result<JsValue, JsValue>;
}

macro_rules! args {
    ($($v:expr),* $(,)?) => { vec![$(Value::from($v)),*] };
}

const SCHEMA_VERSION: i64 = 1;
const MAX_WAKES_PER_MIN: i64 = 120;
const MAX_WAKES_PER_TARGET: i64 = 6;
const MAX_CHALLENGES_PER_MIN: i64 = 60;
const MAX_CHALLENGES_PER_TARGET: i64 = 6;
/// Matches the largest `Grant.expires` accepted by `Grant::check_lifetime`.
pub const MAX_REVOCATION_FUTURE_SECS: u64 = MAX_GRANT_LIFETIME_SECS + MAX_CLOCK_SKEW_SECS;
const MAX_REVOKED_PER_PHONE: i64 = 128;
const MAX_REVOCATIONS_PER_MIN: i64 = 16;
const MAX_GLOBAL_REVOCATIONS_PER_MIN: i64 = 256;

/// Convert a client-supplied `u64` into an `i64` within JS safe-integer bounds
/// (`<= 2^53 - 1`) so `SqlStorageValue::Integer` never loses precision.
pub(crate) fn sql_u64(value: u64) -> Result<i64> {
    let signed = i64::try_from(value).map_err(|_| Rejected(400))?;
    Value::try_from_i64(signed).map_err(|_| Rejected(400))?;
    Ok(signed)
}

enum PushKind {
    Challenge,
    Wake,
}

enum RevokeOutcome {
    Applied,
    TableFull,
}

const REQUIRED_TABLES: &[&str] = &[
    "meta",
    "clock",
    "phones",
    "pending",
    "sending",
    "pushes",
    "challenges",
    "replays",
    "revoked",
    "revocations",
];
const REQUIRED_VIEWS: &[&str] = &["claims"];

fn validate_schema(sql: &SqlStorage) -> std::result::Result<(), String> {
    let objects = crate::sqlite_objects(sql)?;
    let has_meta = objects
        .iter()
        .any(|(name, kind)| name == "meta" && kind == "table");
    if !has_meta {
        if objects.is_empty() {
            return Ok(());
        }
        return Err(format!(
            "wake registry database is unversioned; expected schema version {SCHEMA_VERSION}"
        ));
    }

    let found = read_schema_version(sql, "wake registry")?;
    if found != Some(SCHEMA_VERSION) {
        return Err(format!(
            "wake registry schema version mismatch: expected {SCHEMA_VERSION}, found {found:?}"
        ));
    }

    for (name, kind) in &objects {
        let expected = (kind == "table" && REQUIRED_TABLES.contains(&name.as_str()))
            || (kind == "view" && REQUIRED_VIEWS.contains(&name.as_str()));
        if !expected {
            return Err(format!(
                "wake registry database contains unexpected {kind} {name}"
            ));
        }
    }
    for required in REQUIRED_TABLES {
        if !objects
            .iter()
            .any(|(name, kind)| name == required && kind == "table")
        {
            return Err(format!(
                "wake registry database is missing {required} table"
            ));
        }
    }
    for required in REQUIRED_VIEWS {
        if !objects
            .iter()
            .any(|(name, kind)| name == required && kind == "view")
        {
            return Err(format!("wake registry database is missing {required} view"));
        }
    }
    Ok(())
}

pub struct Store {
    storage: Storage,
    sql: SqlStorage,
}

impl Store {
    pub fn new(storage: Storage) -> std::result::Result<Self, String> {
        let sql = storage.sql();
        validate_schema(&sql)?;
        sql.exec(include_str!("schema.sql"), None)
            .map_err(|_| "wake registry schema initialization failed".to_string())?;
        validate_schema(&sql)?;
        let found = read_schema_version(&sql, "wake registry")?;
        if found != Some(SCHEMA_VERSION) {
            return Err(format!(
                "wake registry schema version mismatch: expected {SCHEMA_VERSION}, found {found:?}"
            ));
        }
        Ok(Self { storage, sql })
    }

    pub async fn sync(&self) -> worker::Result<()> {
        self.storage.sync().await
    }

    fn row(&self, query: &str, args: Vec<Value>) -> Result<Option<Vec<Value>>> {
        Ok(self.sql.exec(query, args)?.raw().next().transpose()?)
    }

    pub fn now(&self) -> Result<u64> {
        let row = self.row("SELECT time FROM clock WHERE id=1", args![])?;
        let Some([Value::Integer(floor)]) = row.as_deref() else {
            return Err(Rejected(500));
        };
        let floor = u64::try_from(*floor).map_err(|_| Rejected(500))?;
        let current = crate::now().max(floor);
        let signed = i64::try_from(current).map_err(|_| Rejected(500))?;
        Value::try_from_i64(signed).map_err(|_| Rejected(500))?;
        Ok(current)
    }

    // No awaits in a mutation: ownership, replay checks and quota reservations
    // must all commit together. A returned Err must throw inside transactionSync.
    fn write<T>(&self, apply: impl FnOnce(i64) -> Result<T>) -> Result<T> {
        let mut outcome = None;
        let mut operation = Some(|| {
            let now = self.now()? as i64;
            let value = apply(now)?;
            // Persist a floor so that clock rollback can't resurrect pruned nonces
            // or already-expired revocations.
            self.sql.exec(
                "UPDATE clock SET time=? WHERE id=1 AND time<?",
                args![now, now],
            )?;
            Ok(value)
        });
        let rollback_err: JsValue = js_sys::Error::new("rollback").into();
        let transaction: &SqlTransactions = self.storage.as_raw().unchecked_ref();
        let committed = {
            let mut run = || {
                let result = operation.take().ok_or_else(|| rollback_err.clone())?();
                let rollback = result.is_err();
                outcome = Some(result);
                if rollback {
                    Err(rollback_err.clone())
                } else {
                    Ok(())
                }
            };
            let callback = Closure::<dyn FnMut() -> std::result::Result<(), JsValue>>::borrow_mut_assert_unwind_safe(&mut run);
            transaction.transaction_sync(callback.as_ref().unchecked_ref())
        };
        match (committed, outcome) {
            (Ok(_), Some(Ok(value))) => Ok(value),
            (Err(err), Some(Err(reason))) if err == rollback_err => Err(reason),
            (Ok(_), Some(Err(_))) => {
                worker::console_error!("wake registry transaction committed despite rollback");
                Err(Rejected(500))
            }
            _ => Err(Rejected(500)),
        }
    }

    fn prune_tombstones(&self, now: i64) -> Result<()> {
        let cutoff = now.saturating_sub(MAX_REVOCATION_FUTURE_SECS as i64);
        self.sql.exec(
            "DELETE FROM phones WHERE token='' AND unregistered_at IS NOT NULL
             AND unregistered_at<=? AND signed_at<?
             AND NOT EXISTS (SELECT 1 FROM revoked WHERE revoked.phone=phones.phone)",
            args![cutoff, now - 120],
        )?;
        Ok(())
    }

    fn reserve(&self, kind: PushKind, phone: &str, token: &str, now: i64) -> Result<()> {
        let cutoff = now - 60;
        self.sql
            .exec("DELETE FROM pushes WHERE sent_at<=?", args![cutoff])?;
        self.sql
            .exec("DELETE FROM challenges WHERE sent_at<=?", args![cutoff])?;
        // Keep wake and challenge budgets separate both globally and per target
        // so neither unauthenticated /register floods nor a compromised desktop
        // spamming /wake can starve the other (including FCM token rotation).
        let (over_budget, insert) = match kind {
            PushKind::Challenge => (
                self.row(
                    "SELECT 1 WHERE (SELECT count(*) FROM challenges)>=?
                     OR (SELECT count(*) FROM challenges WHERE phone=?)>=?
                     OR (SELECT count(*) FROM challenges WHERE token_hash=?)>=?",
                    args![
                        MAX_CHALLENGES_PER_MIN,
                        phone,
                        MAX_CHALLENGES_PER_TARGET,
                        token,
                        MAX_CHALLENGES_PER_TARGET
                    ],
                )?
                .is_some(),
                "INSERT INTO challenges VALUES (?,?,?)",
            ),
            PushKind::Wake => (
                self.row(
                    "SELECT 1 WHERE (SELECT count(*) FROM pushes)>=?
                     OR (SELECT count(*) FROM pushes WHERE phone=?)>=?
                     OR (SELECT count(*) FROM pushes WHERE token_hash=?)>=?",
                    args![
                        MAX_WAKES_PER_MIN,
                        phone,
                        MAX_WAKES_PER_TARGET,
                        token,
                        MAX_WAKES_PER_TARGET
                    ],
                )?
                .is_some(),
                "INSERT INTO pushes VALUES (?,?,?)",
            ),
        };
        if over_budget {
            return Err(Rejected(429));
        }
        self.sql.exec(insert, args![phone, token, now])?;
        // Retain the superseding timestamp until older registrations are stale.
        self.sql.exec(
            "DELETE FROM pending WHERE expires<=? AND signed_at<?",
            args![now, now - 120],
        )?;
        self.sql
            .exec("DELETE FROM sending WHERE expires<=?", args![now])?;
        self.sql
            .exec("DELETE FROM replays WHERE expires<=?", args![now])?;
        self.sql
            .exec("DELETE FROM revoked WHERE expires<=?", args![now])?;
        self.sql
            .exec("DELETE FROM revocations WHERE sent_at<=?", args![cutoff])?;
        self.prune_tombstones(now)?;
        Ok(())
    }

    fn owner(&self, token: &str) -> Result<Option<String>> {
        match self
            .row("SELECT phone FROM phones WHERE token_hash=?", args![token])?
            .as_deref()
        {
            Some([Value::String(owner)]) => Ok(Some(owner.clone())),
            None => Ok(None),
            _ => Err(Rejected(500)),
        }
    }

    fn advance_min_epoch(&self, phone: &str, min_epoch: i64, now: i64) -> Result<()> {
        if min_epoch <= 0 {
            return Ok(());
        }
        let current = match self
            .row("SELECT min_epoch FROM phones WHERE phone=?", args![phone])?
            .as_deref()
        {
            None => return Ok(()),
            Some([Value::Integer(v)]) if *v >= 0 => *v,
            _ => return Err(Rejected(500)),
        };
        if min_epoch > current {
            self.sql.exec(
                "UPDATE phones SET min_epoch=?,
                     unregistered_at=CASE WHEN token='' THEN ? ELSE unregistered_at END
                 WHERE phone=? AND min_epoch<?",
                args![min_epoch, now, phone, min_epoch],
            )?;
            self.sql.exec(
                "DELETE FROM revoked WHERE phone=? AND grant_epoch<?",
                args![phone, min_epoch],
            )?;
        }
        Ok(())
    }

    pub fn ready(&self, phone: &str, token: &str) -> Result<()> {
        if self.owner(token)?.as_deref() != Some(phone) {
            return Err(Rejected(404));
        }
        Ok(())
    }

    pub fn key(&self, phone: &str) -> Result<DeviceIdentityPublicKey> {
        let row = self
            .row("SELECT key FROM phones WHERE phone=?", args![phone])?
            .ok_or(Rejected(403))?;
        match row.into_iter().next() {
            Some(Value::Blob(bytes)) => Ok(DeviceIdentityPublicKey { bytes }),
            _ => Err(Rejected(500)),
        }
    }

    pub fn active_phone(&self, phone: &str) -> Result<(DeviceIdentityPublicKey, i64)> {
        let mut row = self
            .row(
                "SELECT key, min_epoch FROM phones WHERE phone=? AND token!=''",
                args![phone],
            )?
            .ok_or(Rejected(403))?
            .into_iter();
        match (row.next(), row.next()) {
            (Some(Value::Blob(bytes)), Some(Value::Integer(min_epoch))) if min_epoch >= 0 => {
                Ok((DeviceIdentityPublicKey { bytes }, min_epoch))
            }
            _ => Err(Rejected(500)),
        }
    }

    /// Clear a dead FCM token without deleting the phone row so signed_at
    /// monotonicity, min_epoch and grant revocations stay intact until expiry.
    pub fn unregister(&self, phone: &str, token_hash: &str) -> Result<()> {
        let tombstone = format!("!{phone}");
        self.write(|now| {
            self.sql.exec(
                "UPDATE phones SET token='', token_hash=?, unregistered_at=?
                 WHERE phone=? AND token_hash=?",
                args![tombstone.as_str(), now, phone, token_hash],
            )?;
            Ok(())
        })
    }

    pub fn has_pending(
        &self,
        phone: &str,
        proof: &str,
        expected_token_hash: &[u8; 32],
        now: u64,
    ) -> Result<bool> {
        let row = self.row(
            "SELECT token FROM claims WHERE phone=? AND proof=? AND expires>?",
            args![phone, proof, now as i64],
        )?;
        match row.as_deref() {
            None => Ok(false),
            Some([Value::String(token)]) => {
                Ok(ct_eq(&wake::token_hash(token), expected_token_hash))
            }
            _ => Err(Rejected(500)),
        }
    }

    pub fn is_revoked(&self, phone: &str, grant: &str, now: u64) -> Result<bool> {
        Ok(self
            .row(
                "SELECT 1 FROM revoked WHERE phone=? AND grant_id=? AND expires>?",
                args![phone, grant, now as i64],
            )?
            .is_some())
    }

    pub fn is_replayed(&self, phone: &str, nonce: &str, now: u64) -> Result<bool> {
        Ok(self
            .row(
                "SELECT 1 FROM replays WHERE phone=? AND nonce=? AND expires>?",
                args![phone, nonce, now as i64],
            )?
            .is_some())
    }

    pub fn token_owned_by_other(&self, token_hash: &str, phone: &str) -> Result<bool> {
        Ok(self.owner(token_hash)?.is_some_and(|owner| owner != phone))
    }

    pub fn register(&self, reg: &Registration, proof: &str) -> Result<Option<u64>> {
        let phone = hex::encode(reg.phone.sha256_hash());
        let token_hash = hash(&reg.token);
        let min_epoch = sql_u64(reg.min_epoch)?;
        self.write(|now| {
            if reg.timestamp.abs_diff(now as u64) > 120 {
                return Err(Rejected(403));
            }
            if let Some(owner) = self.owner(&token_hash)? {
                if owner != phone {
                    return Err(Rejected(403));
                }
                self.advance_min_epoch(&phone, min_epoch, now)?;
                return Ok(None);
            }
            let signed_at = reg.timestamp as i64;
            if self
                .row(
                    "SELECT 1 FROM phones WHERE phone=? AND signed_at>=?
                     UNION ALL SELECT 1 FROM claims WHERE phone=? AND (signed_at>? OR (signed_at=? AND token_hash!=?))",
                    args![
                        phone.as_str(),
                        signed_at,
                        phone.as_str(),
                        signed_at,
                        signed_at,
                        token_hash.as_str()
                    ],
                )?
                .is_some()
            {
                return Err(Rejected(409));
            }
            self.reserve(PushKind::Challenge, &phone, &token_hash, now)?;
            // For an already-registered phone, apply the verified floor immediately;
            // new phones carry min_epoch in sending/pending until /confirm creates the row.
            self.advance_min_epoch(&phone, min_epoch, now)?;
            let expires = now + CHALLENGE_TTL as i64;
            self.sql.exec(
                "INSERT INTO sending (phone, token, token_hash, proof, expires, signed_at, min_epoch)
                 VALUES (?,?,?,?,?,?,?)",
                args![
                    phone,
                    reg.token.as_str(),
                    token_hash,
                    proof,
                    expires,
                    signed_at,
                    min_epoch
                ],
            )?;
            Ok(Some(expires as u64))
        })
    }

    pub fn finish_challenge(&self, proof: &str, accepted: bool) -> Result<()> {
        self.write(|_| {
            if !accepted {
                self.sql
                    .exec("DELETE FROM sending WHERE proof=?", args![proof])?;
                return Ok(());
            }
            // Admission order, not FCM response order, decides which proof wins.
            // A confirmation or newer success may already have removed this send.
            self.sql.exec(
                "INSERT OR REPLACE INTO pending
                 (phone, token, token_hash, proof, expires, signed_at, min_epoch)
                 SELECT phone, token, token_hash, proof, expires, signed_at, min_epoch
                 FROM sending WHERE proof=?",
                args![proof],
            )?;
            self.sql.exec(
                "DELETE FROM sending WHERE phone=(SELECT phone FROM pending WHERE proof=?)
                 AND id<=(SELECT id FROM sending WHERE proof=?)",
                args![proof, proof],
            )?;
            Ok(())
        })
    }

    pub fn confirm(&self, req: Confirmation) -> Result<()> {
        let phone = hex::encode(req.phone.sha256_hash());
        self.write(|now| {
            // The phone can receive and sign a challenge before FCM responds.
            let claim = self.row(
                "SELECT token, token_hash, signed_at, min_epoch FROM claims
                 WHERE phone=? AND proof=? AND expires>?",
                args![phone.as_str(), hash(&req.challenge), now],
            )?;
            let Some(
                [
                    Value::String(token),
                    Value::String(token_hash),
                    Value::Integer(signed_at),
                    Value::Integer(min_epoch),
                ],
            ) = claim.as_deref()
            else {
                return Err(Rejected(403));
            };
            if *min_epoch < 0 {
                return Err(Rejected(500));
            }
            if !ct_eq(&req.token_hash, &wake::token_hash(token)) {
                return Err(Rejected(403));
            }
            if self.owner(token_hash)?.is_some() {
                return Err(Rejected(403));
            }
            self.sql.exec(
                "INSERT INTO phones
                 (phone, key, token, token_hash, signed_at, min_epoch, unregistered_at)
                 VALUES (?,?,?,?,?,?,NULL)
                 ON CONFLICT(phone) DO UPDATE SET
                   token=excluded.token,
                   token_hash=excluded.token_hash,
                   signed_at=excluded.signed_at,
                   min_epoch=max(phones.min_epoch, excluded.min_epoch),
                   unregistered_at=NULL",
                args![
                    phone.as_str(),
                    req.phone.bytes,
                    token.as_str(),
                    token_hash.as_str(),
                    *signed_at,
                    *min_epoch
                ],
            )?;
            if *min_epoch > 0 {
                self.sql.exec(
                    "DELETE FROM revoked WHERE phone=? AND grant_epoch<?",
                    args![phone.as_str(), *min_epoch],
                )?;
            }
            self.sql.exec(
                "DELETE FROM sending WHERE (phone=? AND signed_at<=?) OR token_hash=?",
                args![phone.as_str(), *signed_at, token_hash.as_str()],
            )?;
            self.sql
                .exec("DELETE FROM pending WHERE phone=?", args![phone])?;
            // Invalidate competitors even if this phone later rotates away.
            self.sql.exec(
                "UPDATE pending SET token='', expires=0 WHERE token_hash=?",
                args![token_hash.as_str()],
            )?;
            Ok(())
        })
    }

    pub fn revoke(&self, req: Revocation) -> Result<()> {
        let phone = hex::encode(req.phone.sha256_hash());
        let grant = req.grant_id.map(hex::encode);
        let req_min_epoch = sql_u64(req.min_epoch)?;
        let req_grant_epoch = sql_u64(req.grant_epoch)?;
        let req_expires = sql_u64(req.expires)?;
        let outcome = self.write(|now| {
            let now_u64 = now as u64;
            if grant.is_some() && req.expires > now_u64.saturating_add(MAX_REVOCATION_FUTURE_SECS) {
                return Err(Rejected(400));
            }
            let current_min_epoch = match self
                .row(
                    "SELECT min_epoch FROM phones WHERE phone=?",
                    args![phone.as_str()],
                )?
                .as_deref()
            {
                Some([Value::Integer(v)]) if *v >= 0 => *v,
                None => {
                    if grant.is_some() && req.expires <= now_u64 && req_min_epoch == 0 {
                        return Ok(RevokeOutcome::Applied);
                    }
                    return Err(Rejected(403));
                }
                _ => return Err(Rejected(500)),
            };
            let advances_epoch = req_min_epoch > current_min_epoch;
            let new_min_epoch = current_min_epoch.max(req_min_epoch);
            let needs_grant_write = match &grant {
                Some(grant_id) if req.expires > now_u64 && req_grant_epoch >= new_min_epoch => {
                    match self
                        .row(
                            "SELECT expires FROM revoked WHERE phone=? AND grant_id=?",
                            args![phone.as_str(), grant_id.as_str()],
                        )?
                        .as_deref()
                    {
                        Some([Value::Integer(existing)]) => *existing < req_expires,
                        None => true,
                        _ => return Err(Rejected(500)),
                    }
                }
                _ => false,
            };
            // Free idempotent no-op: skip charging `revocations`, while still
            // letting `write` advance the monotonic clock floor on commit.
            if !advances_epoch && !needs_grant_write {
                return Ok(RevokeOutcome::Applied);
            }

            self.sql
                .exec("DELETE FROM revocations WHERE sent_at<=?", args![now - 60])?;
            if self
                .row(
                    "SELECT 1 WHERE (SELECT count(*) FROM revocations)>=?
                     OR (SELECT count(*) FROM revocations WHERE phone=?)>=?",
                    args![
                        MAX_GLOBAL_REVOCATIONS_PER_MIN,
                        phone.as_str(),
                        MAX_REVOCATIONS_PER_MIN
                    ],
                )?
                .is_some()
            {
                return Err(Rejected(429));
            }

            self.sql
                .exec("DELETE FROM revoked WHERE expires<=?", args![now])?;
            if advances_epoch {
                self.advance_min_epoch(&phone, new_min_epoch, now)?;
            }

            if let Some(grant_id) = grant.as_deref().filter(|_| needs_grant_write) {
                let at_cap = self
                    .row(
                        "SELECT 1 WHERE NOT EXISTS (
                             SELECT 1 FROM revoked WHERE phone=? AND grant_id=?
                         ) AND (SELECT count(*) FROM revoked WHERE phone=?)>=?",
                        args![
                            phone.as_str(),
                            grant_id,
                            phone.as_str(),
                            MAX_REVOKED_PER_PHONE
                        ],
                    )?
                    .is_some();
                if at_cap {
                    if advances_epoch {
                        self.sql.exec(
                            "INSERT INTO revocations VALUES (?,?)",
                            args![phone.as_str(), now],
                        )?;
                    }
                    // Return Ok so any min_epoch advance and pruning commit before 507.
                    return Ok(RevokeOutcome::TableFull);
                }
                self.sql.exec(
                    "INSERT INTO revoked (phone, grant_id, grant_epoch, expires) VALUES (?,?,?,?)
                     ON CONFLICT(phone, grant_id) DO UPDATE SET
                       expires=max(expires, excluded.expires),
                       grant_epoch=max(grant_epoch, excluded.grant_epoch)",
                    args![phone.as_str(), grant_id, req_grant_epoch, req_expires],
                )?;
            }

            self.sql.exec(
                "INSERT INTO revocations VALUES (?,?)",
                args![phone.as_str(), now],
            )?;
            self.prune_tombstones(now)?;
            Ok(RevokeOutcome::Applied)
        })?;
        match outcome {
            RevokeOutcome::Applied => Ok(()),
            RevokeOutcome::TableFull => Err(Rejected(507)),
        }
    }

    pub fn wake(
        &self,
        phone: &str,
        grant: &str,
        grant_epoch: i64,
        nonce: &str,
        expires: u64,
    ) -> Result<String> {
        let expires_sql = sql_u64(expires)?;
        self.write(|now| {
            if expires <= now as u64 {
                return Err(Rejected(403));
            }
            let binding = self.row(
                "SELECT token, token_hash, min_epoch FROM phones WHERE phone=? AND token!=''",
                args![phone],
            )?;
            let Some(
                [
                    Value::String(token),
                    Value::String(token_hash),
                    Value::Integer(min_epoch),
                ],
            ) = binding.as_deref()
            else {
                return Err(Rejected(403));
            };
            if *min_epoch < 0 {
                return Err(Rejected(500));
            }
            if grant_epoch < *min_epoch
                || self
                    .row(
                        "SELECT 1 FROM revoked WHERE phone=? AND grant_id=? AND expires>?",
                        args![phone, grant, now],
                    )?
                    .is_some()
            {
                return Err(Rejected(403));
            }
            if self
                .row(
                    "SELECT 1 FROM replays WHERE phone=? AND nonce=? AND expires>?",
                    args![phone, nonce, now],
                )?
                .is_some()
            {
                return Err(Rejected(409));
            }
            self.reserve(PushKind::Wake, phone, token_hash, now)?;
            self.sql.exec(
                "INSERT INTO replays VALUES (?,?,?)",
                args![phone, nonce, expires_sql],
            )?;
            Ok(token.clone())
        })
    }
}
