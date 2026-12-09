//! A room routes opaque, addressed messages between hibernatable sockets.

use crate::{Rejected, Result, limit_ingress, now, read_schema_version, response};
use serde::{Deserialize, Serialize, de::IgnoredAny};
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    time::Duration,
};
use worker::{
    DurableObject, Env, Headers, Method, Request, RequestInit, Response, SqlStorage,
    SqlStorageValue as Value, State, WebSocket, WebSocketIncomingMessage, WebSocketPair,
    durable_object,
};
use zeroize::Zeroizing;

const SCHEMA_VERSION: i64 = 1;
const ROLE: &str = "X-Passhkey-Role";
const STREAM: &str = "X-Passhkey-Stream";
const DESKTOP: &str = "desktop";
const PHONE: &str = "phone";
const STREAM_LEN: usize = 16;
const PERSISTENT_STREAM: &str = "00000000000000000000000000000000";
const MAX_MESSAGE: usize = 65_792;
const MAX_PHONES: usize = 16;
// Bound workerd's transport buffer too, so a slow reader does not absorb every
// sender's quota indefinitely. The relay itself never retains payloads.
const MAX_PENDING: u32 = 4 * MAX_MESSAGE as u32;

const WINDOW_SECONDS: usize = 10;
const CLEANUP_DELAY_SECS: u64 = (WINDOW_SECONDS + 1) as u64;
const BUCKETS: usize = WINDOW_SECONDS + 1;
// Enforced independently per role (`desktop` and aggregate `phone`) so neither
// role can starve the other or evict its closed-socket quota.
const MAX_FRAMES: u32 = 256;
const MAX_BYTES: u32 = 2 * 1024 * 1024;

fn lower_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut decoded = [0; N];
    hex::decode_to_slice(value, &mut decoded).ok()?;
    Some(decoded)
}

fn stream(headers: &Headers) -> Result<Option<String>> {
    match (headers.get(ROLE)?.as_deref(), headers.get(STREAM)?) {
        (Some(DESKTOP), None) => Ok(None),
        (Some(PHONE), Some(id)) if lower_hex::<STREAM_LEN>(&id).is_some() => Ok(Some(id)),
        _ => Err(Rejected(400)),
    }
}

pub(super) fn rejection(status: u16) -> worker::Result<Response> {
    let mut res = response(status)?;
    if status == 426 {
        res.headers_mut().set("Upgrade", "websocket")?;
    }
    Ok(res)
}

pub(super) async fn upgrade(req: Request, env: &Env) -> Result<Response> {
    if req.url()?.query().is_some() {
        return Err(Rejected(404));
    }
    if req.method() != Method::Get {
        return Err(Rejected(405));
    }
    let headers = req.headers();
    if !headers
        .get("Upgrade")?
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
    {
        return Err(Rejected(426));
    }
    // Validate bearer and role/stream headers before charging ingress quota or
    // routing to a Durable Object.
    let auth = headers.get("Authorization")?.map(Zeroizing::new);
    let bearer = Zeroizing::new(
        auth.as_deref()
            .and_then(|value| value.strip_prefix("Bearer "))
            .and_then(lower_hex::<32>)
            .ok_or(Rejected(401))?,
    );
    drop(auth);
    let stream = stream(headers)?;
    limit_ingress(&req, env).await?;
    // Hash the decoded bytes, never the hex text. A phone credential used as a
    // desktop credential selects a different room, not a different role in this room.
    let phone_bearer: Zeroizing<[u8; 32]> = if stream.is_some() {
        Zeroizing::new(*bearer)
    } else {
        Zeroizing::new(Sha256::digest(*bearer).into())
    };
    let room = hex::encode(Sha256::digest(*phone_bearer));
    drop(phone_bearer);
    drop(bearer);

    // Don't pass the public URL, the bearer, or arbitrary headers to the object.
    let internal_headers = Headers::new();
    internal_headers.set("Upgrade", "websocket")?;
    if let Some(stream) = stream {
        internal_headers.set(ROLE, PHONE)?;
        internal_headers.set(STREAM, &stream)?;
    } else {
        internal_headers.set(ROLE, DESKTOP)?;
    }
    let mut init = RequestInit::new();
    init.with_headers(internal_headers);
    let internal = Request::new_with_init("https://relay.internal/relay", &init)?;
    let stub = env.durable_object("RELAY")?.get_by_name(&room)?;
    stub.fetch_with_request(internal)
        .await
        .map_err(|_| Rejected(503))
}

#[derive(Clone, Default, Deserialize, Serialize)]
struct Bucket {
    second: u64,
    frames: u32,
    bytes: u32,
}

#[derive(Clone, Default, Deserialize, Serialize)]
struct Usage {
    latest: u64,
    buckets: [Bucket; BUCKETS],
}

impl Usage {
    fn totals(&self, now: u64) -> (u32, u32) {
        let second = now.max(self.latest);
        let (mut frames, mut volume) = (0u32, 0u32);
        for bucket in &self.buckets {
            // Include the entire oldest second to conservatively enforce a rolling
            // ten seconds, including near bucket boundaries.
            if bucket.second > 0 && second.saturating_sub(bucket.second) <= WINDOW_SECONDS as u64 {
                frames = frames.saturating_add(bucket.frames);
                volume = volume.saturating_add(bucket.bytes);
            }
        }
        (frames, volume)
    }

    fn active(&self, now: u64) -> bool {
        let (frames, bytes) = self.totals(now);
        frames > 0 || bytes > 0
    }

    fn record(&mut self, at: u64, bytes: u32) -> bool {
        let (frames, volume) = self.totals(at);
        if frames.saturating_add(1) > MAX_FRAMES || volume.saturating_add(bytes) > MAX_BYTES {
            return false;
        }
        let second = at.max(self.latest);
        self.latest = second;
        let bucket = &mut self.buckets[(second % BUCKETS as u64) as usize];
        if bucket.second != second {
            *bucket = Bucket {
                second,
                frames: 1,
                bytes,
            };
        } else {
            bucket.frames = bucket.frames.saturating_add(1);
            bucket.bytes = bucket.bytes.saturating_add(bytes);
        }
        true
    }

    fn merge(&mut self, other: &Usage, now: u64) {
        self.latest = self.latest.max(other.latest);
        let second = now.max(self.latest);
        for bucket in &other.buckets {
            if bucket.second == 0 || second.saturating_sub(bucket.second) > WINDOW_SECONDS as u64 {
                continue;
            }
            let slot = &mut self.buckets[(bucket.second % BUCKETS as u64) as usize];
            if slot.second != bucket.second {
                if slot.second == 0 || bucket.second > slot.second {
                    *slot = bucket.clone();
                }
            } else {
                slot.frames = slot.frames.saturating_add(bucket.frames);
                slot.bytes = slot.bytes.saturating_add(bucket.bytes);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SchemaState {
    Absent,
    Ready,
    Invalid,
}

// Bare #[durable_object] is required in worker 0.9.0 to export both WebSocket
// hibernation handlers and alarm().
#[durable_object]
pub struct RelayRoom {
    state: State,
    sql: SqlStorage,
    schema_state: Cell<SchemaState>,
    closed: RefCell<HashMap<String, Usage>>,
}

impl DurableObject for RelayRoom {
    fn new(state: State, _: Env) -> Self {
        let sql = state.storage().sql();
        let (schema_state, closed) = match init_closed_usage(&sql, now()) {
            Ok((true, closed)) => (SchemaState::Ready, closed),
            Ok((false, closed)) => (SchemaState::Absent, closed),
            Err(err) => {
                worker::console_error!("{err}");
                (SchemaState::Invalid, HashMap::new())
            }
        };
        Self {
            state,
            sql,
            schema_state: Cell::new(schema_state),
            closed: RefCell::new(closed),
        }
    }

    async fn fetch(&self, req: Request) -> worker::Result<Response> {
        self.accept(&req)
            .or_else(|Rejected(status)| rejection(status))
    }

    async fn alarm(&self) -> worker::Result<Response> {
        match self.schema_state.get() {
            SchemaState::Absent => return Response::empty(),
            SchemaState::Invalid => {
                return Err(worker::Error::RustError(
                    "relay room schema version mismatch".into(),
                ));
            }
            SchemaState::Ready => {}
        }
        let at = now();
        let cutoff = at.saturating_sub(WINDOW_SECONDS as u64) as i64;
        self.closed.borrow_mut().retain(|_, u| u.active(at));
        self.sql.exec(
            "DELETE FROM closed_usage WHERE latest<?",
            vec![Value::from(cutoff)],
        )?;
        let has_rows = !self.closed.borrow().is_empty()
            || self
                .sql
                .exec("SELECT 1 FROM closed_usage LIMIT 1", None)?
                .raw()
                .next()
                .transpose()?
                .is_some();
        if has_rows {
            self.schedule_cleanup().await?;
        } else if !self.has_live_sockets() {
            self.state.storage().delete_all().await?;
            self.schema_state.set(SchemaState::Absent);
        }
        Response::empty()
    }

    async fn websocket_message(
        &self,
        ws: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> worker::Result<()> {
        if let Err(code) = self.forward(&ws, message) {
            self.retire(&ws, code).await;
        }
        Ok(())
    }

    async fn websocket_close(
        &self,
        ws: WebSocket,
        code: usize,
        _: String,
        _: bool,
    ) -> worker::Result<()> {
        let needs_cleanup = self.archive_usage(&ws);
        // Complete the handshake if the runtime has not already auto-replied.
        // Neither this endpoint's peers nor its replacement are involved.
        let code = match code {
            1000..=1003 | 1007..=1014 | 3000..=4999 => Some(code as u16),
            _ => None,
        };
        let _ = ws.close::<&str>(code, None);
        if needs_cleanup {
            self.schedule_cleanup_best_effort().await;
        }
        Ok(())
    }

    async fn websocket_error(&self, ws: WebSocket, _: worker::Error) -> worker::Result<()> {
        self.retire(&ws, 1011).await;
        Ok(())
    }
}

fn relay_schema_ready(sql: &SqlStorage) -> std::result::Result<bool, String> {
    let objects = crate::sqlite_objects(sql)?;
    if objects.is_empty() {
        return Ok(false);
    }
    let has_meta = objects
        .iter()
        .any(|(name, kind)| name == "meta" && kind == "table");
    if !has_meta {
        return Err(format!(
            "relay room database is unversioned; expected schema version {SCHEMA_VERSION}"
        ));
    }
    let has_usage = objects
        .iter()
        .any(|(name, kind)| name == "closed_usage" && kind == "table");
    if !has_usage {
        return Err("relay room database is missing closed_usage table".into());
    }
    if objects.len() != 2 {
        return Err("relay room database contains unexpected schema objects".into());
    }
    let found = read_schema_version(sql, "relay room")?;
    if found != Some(SCHEMA_VERSION) {
        return Err(format!(
            "relay room schema version mismatch: expected {SCHEMA_VERSION}, found {found:?}"
        ));
    }
    Ok(true)
}

fn init_closed_usage(
    sql: &SqlStorage,
    at: u64,
) -> std::result::Result<(bool, HashMap<String, Usage>), String> {
    if !relay_schema_ready(sql)? {
        return Ok((false, HashMap::new()));
    }
    Ok((true, load_closed_usage(sql, at)?))
}

fn load_closed_usage(
    sql: &SqlStorage,
    at: u64,
) -> std::result::Result<HashMap<String, Usage>, String> {
    let mut map = HashMap::new();
    let cutoff = at.saturating_sub(WINDOW_SECONDS as u64) as i64;
    let cursor = sql
        .exec(
            "SELECT tag, data FROM closed_usage WHERE latest>=?",
            vec![Value::from(cutoff)],
        )
        .map_err(|_| "failed to load relay room closed_usage".to_string())?;
    for row in cursor.raw() {
        let row = row.map_err(|_| "failed to load relay room closed_usage".to_string())?;
        if let [Value::String(tag), Value::String(data)] = row.as_slice()
            && matches!(tag.as_str(), DESKTOP | PHONE)
            && let Ok(usage) = serde_json::from_str::<Usage>(data)
            && usage.active(at)
        {
            map.insert(tag.clone(), usage);
        }
    }
    Ok(map)
}

fn is_open(socket: &WebSocket) -> bool {
    socket.as_ref().ready_state() == web_sys::WebSocket::OPEN
}

fn is_live(socket: &WebSocket) -> bool {
    is_open(socket)
        && socket
            .deserialize_attachment::<IgnoredAny>()
            .ok()
            .flatten()
            .is_some()
}

impl RelayRoom {
    fn socket_tag(&self, ws: &WebSocket) -> Option<String> {
        self.state.get_tags(ws).into_iter().find(|tag| tag != PHONE)
    }

    fn socket_role(&self, ws: &WebSocket) -> Option<&'static str> {
        for tag in self.state.get_tags(ws) {
            if tag == DESKTOP {
                return Some(DESKTOP);
            }
            if tag == PHONE {
                return Some(PHONE);
            }
        }
        None
    }

    fn has_live_sockets(&self) -> bool {
        self.state.get_websockets().iter().any(is_live)
    }

    fn ensure_schema(&self) -> bool {
        match self.schema_state.get() {
            SchemaState::Ready => return true,
            SchemaState::Invalid => return false,
            SchemaState::Absent => {}
        }
        match init_closed_usage(&self.sql, now()) {
            Ok((true, closed)) => {
                self.closed.replace(closed);
                self.schema_state.set(SchemaState::Ready);
                return true;
            }
            Ok((false, _)) => {}
            Err(err) => {
                worker::console_error!("{err}");
                self.schema_state.set(SchemaState::Invalid);
                return false;
            }
        }
        let init = (|| -> worker::Result<()> {
            self.sql.exec(
                "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL)",
                None,
            )?;
            self.sql.exec(
                "CREATE TABLE IF NOT EXISTS closed_usage (
                    tag TEXT PRIMARY KEY, latest INTEGER NOT NULL, data TEXT NOT NULL
                )",
                None,
            )?;
            self.sql.exec(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', ?)",
                vec![Value::from(SCHEMA_VERSION)],
            )?;
            Ok(())
        })();
        if init.is_err() {
            worker::console_error!("failed to initialize relay room schema");
            return false;
        }
        match read_schema_version(&self.sql, "relay room") {
            Ok(Some(SCHEMA_VERSION)) => {
                self.schema_state.set(SchemaState::Ready);
                true
            }
            Ok(found) => {
                worker::console_error!(
                    "relay room schema version mismatch: expected {SCHEMA_VERSION}, found {found:?}"
                );
                self.schema_state.set(SchemaState::Invalid);
                false
            }
            Err(err) => {
                worker::console_error!("{err}");
                self.schema_state.set(SchemaState::Invalid);
                false
            }
        }
    }

    async fn schedule_cleanup(&self) -> worker::Result<()> {
        self.state
            .storage()
            .set_alarm(Duration::from_secs(CLEANUP_DELAY_SECS))
            .await
    }

    async fn schedule_cleanup_best_effort(&self) {
        if self.schedule_cleanup().await.is_err() {
            worker::console_error!("failed to schedule relay room cleanup alarm");
        }
    }

    fn archive_usage(&self, socket: &WebSocket) -> bool {
        let usage = socket.deserialize_attachment::<Usage>().ok().flatten();
        // Tombstone before persisting so late close/error events never double-count.
        let _ = socket.serialize_attachment(Option::<Usage>::None);
        let saved = if let (Some(role), Some(usage)) = (self.socket_role(socket), usage) {
            self.save_closed_usage(role, &usage, now())
        } else {
            false
        };
        // Also schedule cleanup when the last live socket leaves after an earlier
        // alarm already drained closed_usage while sockets were still open.
        saved || (self.schema_state.get() == SchemaState::Ready && !self.has_live_sockets())
    }

    async fn retire(&self, socket: &WebSocket, code: u16) {
        // Retire logically before the transport finishes closing. The tombstone
        // survives hibernation and makes any late events from this socket inert.
        let needs_cleanup = self.archive_usage(socket);
        let _ = socket.close::<&str>(Some(code), None);
        if needs_cleanup {
            self.schedule_cleanup_best_effort().await;
        }
    }

    fn save_closed_usage(&self, role: &str, usage: &Usage, at: u64) -> bool {
        if !usage.active(at) {
            return false;
        }
        let (latest, data) = {
            let mut closed = self.closed.borrow_mut();
            closed.retain(|_, u| u.active(at));
            let entry = closed.entry(role.to_owned()).or_default();
            entry.merge(usage, at);
            (entry.latest, serde_json::to_string(entry).ok())
        };
        if !self.ensure_schema() {
            return false;
        }
        let cutoff = at.saturating_sub(WINDOW_SECONDS as u64) as i64;
        let _ = self.sql.exec(
            "DELETE FROM closed_usage WHERE latest<?",
            vec![Value::from(cutoff)],
        );
        if let Some(data) = data {
            let _ = self.sql.exec(
                "INSERT OR REPLACE INTO closed_usage (tag, latest, data) VALUES (?,?,?)",
                vec![
                    Value::from(role),
                    Value::from(latest as i64),
                    Value::from(data),
                ],
            );
        }
        true
    }

    fn open(&self, tag: &str) -> impl Iterator<Item = WebSocket> {
        self.state
            .get_websockets_with_tag(tag)
            .into_iter()
            .filter(is_live)
    }

    fn accept(&self, req: &Request) -> Result<Response> {
        if self.schema_state.get() == SchemaState::Invalid {
            return Err(Rejected(500));
        }
        let stream = stream(req.headers())?;
        let tag = stream.as_deref().unwrap_or(DESKTOP);
        let old_open = self.open(tag).next().is_some();
        if stream.is_some() {
            // The paired phone can stay online independently of its desktop.
            if tag != PERSISTENT_STREAM && self.open(DESKTOP).next().is_none() {
                return Err(Rejected(409));
            }
            if !old_open && self.open(PHONE).count() >= MAX_PHONES {
                return Err(Rejected(429));
            }
        }

        let at = now();
        // Closed-socket usage remains in `self.closed` keyed by role and is
        // summed in `role_totals`; only carry over displaced live sockets here.
        let mut carried = Usage::default();
        let mut prior = Vec::new();
        for ws in self.state.get_websockets_with_tag(tag) {
            if let Ok(Some(prev)) = ws.deserialize_attachment::<Usage>() {
                carried.merge(&prev, at);
                prior.push(ws);
            }
        }

        let WebSocketPair { client, server } = WebSocketPair::new()?;
        server.serialize_attachment(&carried)?;
        let mut res = Response::from_websocket(client)?;
        res.headers_mut().set("Cache-Control", "no-store")?;
        // No awaits in admission or dispatch; prior sockets are tombstoned and
        // closed before any event can observe the replacement.
        for old in prior {
            old.serialize_attachment(Option::<Usage>::None)?;
            if is_open(&old) {
                let _ = old.close::<&str>(Some(1000), None);
            }
        }
        // Stream IDs are 32-char hex, so they cannot collide with role tags.
        let tags: &[&str] = if stream.is_some() {
            &[PHONE, tag]
        } else {
            &[tag]
        };
        self.state.accept_websocket_with_tags(&server, tags);
        Ok(res)
    }

    fn role_totals(&self, role: &str, at: u64) -> (u32, u32) {
        let (mut frames, mut bytes) = (0u32, 0u32);
        for ws in self.state.get_websockets_with_tag(role) {
            if let Ok(Some(u)) = ws.deserialize_attachment::<Usage>() {
                let (f, b) = u.totals(at);
                frames = frames.saturating_add(f);
                bytes = bytes.saturating_add(b);
            }
        }
        if let Some(u) = self.closed.borrow().get(role) {
            let (f, b) = u.totals(at);
            frames = frames.saturating_add(f);
            bytes = bytes.saturating_add(b);
        }
        (frames, bytes)
    }

    fn forward(
        &self,
        ws: &WebSocket,
        message: WebSocketIncomingMessage,
    ) -> std::result::Result<(), u16> {
        if self.schema_state.get() == SchemaState::Invalid {
            return Err(1011);
        }
        if !is_open(ws) {
            return Ok(());
        }
        let Some(mut usage) = ws.deserialize_attachment::<Usage>().map_err(|_| 1011u16)? else {
            return Ok(());
        };
        let Some(tag) = self.socket_tag(ws) else {
            return Err(1011);
        };

        let WebSocketIncomingMessage::Binary(bytes) = message else {
            return Err(1003);
        };
        if bytes.len() <= STREAM_LEN {
            return Err(1002);
        }
        if bytes.len() > MAX_MESSAGE {
            return Err(1009);
        }
        let addressed = hex::encode(&bytes[..STREAM_LEN]);
        let (role, destination) = match tag.as_str() {
            DESKTOP => (DESKTOP, addressed.as_str()),
            stream if stream == addressed => (PHONE, DESKTOP),
            _ => return Err(1008),
        };

        let at = now();
        let len = bytes.len() as u32;
        let (role_frames, role_bytes) = self.role_totals(role, at);
        if role_frames.saturating_add(1) > MAX_FRAMES || role_bytes.saturating_add(len) > MAX_BYTES
        {
            return Err(1008);
        }
        if !usage.record(at, len) {
            return Err(1008);
        }
        ws.serialize_attachment(usage).map_err(|_| 1011u16)?;

        if let Some(peer) = self.open(destination).next()
            && peer
                .as_ref()
                .buffered_amount()
                .saturating_add(bytes.len() as u32)
                <= MAX_PENDING
        {
            // No backlog, delivery acknowledgement, or retry on a missing or slow peer or failed send.
            let _ = peer.send_with_bytes(bytes);
        }
        Ok(())
    }
}
