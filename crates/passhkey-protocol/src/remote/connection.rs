//! Socket ownership, retry, pacing, and heartbeat are shared by the two endpoints.
//! A sender belongs to one TCP connection: an interrupted write can
//! never enqueue a frame on a replacement socket.
use super::*;
use passhkey_crypto::random_bytes;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};
use tokio::{
    sync::{Notify, mpsc, oneshot, watch},
    task::AbortHandle,
    time::Instant,
};

const IO_TIMEOUT: Duration = Duration::from_secs(3);
const KEEPALIVE: Duration = Duration::from_secs(30);
const MIN_BACKOFF: Duration = Duration::from_millis(200);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const RATE_LIMIT_MIN_BACKOFF: Duration = Duration::from_secs(15);
const RATE_LIMIT_MAX_BACKOFF: Duration = Duration::from_secs(60);
// Stay safely beneath RelayRoom's 256-frame / 2 MiB cap over its 11-bucket
// (10 s inclusive) rolling window, including across reconnects.
const PACE_WINDOW: Duration = Duration::from_secs(11);
const PACE_MAX_FRAMES: usize = 200;
const PACE_MAX_BYTES: usize = 1536 * 1024;
const BUS: Id = [0; 16];

#[derive(Default)]
struct Pacer {
    sent: VecDeque<(Instant, usize)>,
    bytes: usize,
}

impl Pacer {
    /// Reserve budget for a frame of `len` bytes, or return the earliest instant
    /// when enough of the rolling window has expired to retry.
    fn reserve(&mut self, now: Instant, len: usize) -> Option<Instant> {
        while let Some(&(at, size)) = self.sent.front() {
            if now.saturating_duration_since(at) < PACE_WINDOW {
                break;
            }
            self.sent.pop_front();
            self.bytes -= size;
        }
        if self.sent.is_empty()
            || (self.sent.len() < PACE_MAX_FRAMES
                && self.bytes.saturating_add(len) <= PACE_MAX_BYTES)
        {
            self.sent.push_back((now, len));
            self.bytes += len;
            return None;
        }
        let mut frames = self.sent.len();
        let mut bytes = self.bytes;
        for &(at, size) in &self.sent {
            frames -= 1;
            bytes -= size;
            if frames == 0
                || (frames < PACE_MAX_FRAMES && bytes.saturating_add(len) <= PACE_MAX_BYTES)
            {
                return Some(at + PACE_WINDOW);
            }
        }
        self.sent.back().map(|&(at, _)| at + PACE_WINDOW)
    }
}

fn backoff_step(current: Duration, rate_limited: bool) -> (Duration, Duration) {
    if rate_limited {
        let base = current.clamp(RATE_LIMIT_MIN_BACKOFF, RATE_LIMIT_MAX_BACKOFF);
        (base, base.saturating_mul(2).min(RATE_LIMIT_MAX_BACKOFF))
    } else {
        let base = current.clamp(MIN_BACKOFF, MAX_BACKOFF);
        (base, base.saturating_mul(2).min(MAX_BACKOFF))
    }
}

/// Equal jitter in `[delay / 2, delay]`.
fn jitter(delay: Duration) -> Duration {
    let half = delay / 2;
    let span_ms = u64::try_from(half.as_millis()).unwrap_or(u64::MAX);
    if span_ms == 0 {
        return delay;
    }
    let sample = random_bytes::<8>()
        .map(u64::from_le_bytes)
        .unwrap_or(span_ms);
    half + Duration::from_millis(sample % span_ms.saturating_add(1))
}

pub(super) enum Endpoint {
    Pairing(desktop::Routes),
    Paired(direct::Routes),
}

impl Endpoint {
    fn receive(&self, bytes: &[u8], tx: &Sender) {
        match self {
            Self::Pairing(routes) if (HEADER..=MAX_PACKET).contains(&bytes.len()) => {
                routes.receive(bytes, tx)
            }
            Self::Paired(routes) => {
                if let Some(packet) = bytes.strip_prefix(&BUS)
                    && (HEADER..=MAX_PACKET).contains(&packet.len())
                {
                    routes.receive(packet);
                }
            }
            _ => {}
        }
    }
    fn disconnected(&self) {
        if let Self::Pairing(routes) = self {
            routes.disconnected()
        }
    }
}

pub(super) struct Connection {
    connected: watch::Receiver<Option<Sender>>,
    wake: Arc<Notify>,
    task: AbortHandle,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Connection {
    pub(super) fn start(
        broker: Broker,
        token: Zeroizing<[u8; 32]>,
        endpoint: Endpoint,
    ) -> Result<Self> {
        let runtime = tokio::runtime::Handle::try_current().context("relay requires Tokio")?;
        let (tx, connected) = watch::channel(None);
        let wake = Arc::new(Notify::new());
        let pacer = Arc::new(Mutex::new(Pacer::default()));
        let task = runtime
            .spawn(maintain(broker, token, endpoint, tx, wake.clone(), pacer))
            .abort_handle();
        Ok(Self {
            connected,
            wake,
            task,
        })
    }

    pub(super) fn current(&self) -> Option<Sender> {
        self.connected.borrow().clone()
    }

    pub(super) async fn sender(&self) -> Result<Sender> {
        let mut connected = self.connected.clone();
        let sender = connected.wait_for(Option::is_some).await?.clone().unwrap();
        Ok(sender)
    }

    /// Check the actual path, not a cached WebSocket readyState. Wakes an active
    /// reconnect backoff sleep once so explicit probes do not stall behind it.
    pub(super) async fn probe(&self) -> Result<()> {
        let mut connected = self.connected.clone();
        if connected.borrow().is_none() {
            self.wake.notify_one();
        }
        timeout(Duration::from_secs(10), async {
            loop {
                let sender = connected.wait_for(Option::is_some).await?.clone().unwrap();
                let (tx, rx) = oneshot::channel();
                if sender.tx.send(Command::Probe(tx)).await.is_ok() && rx.await.is_ok() {
                    return Ok::<_, anyhow::Error>(());
                }
                connected.changed().await?;
            }
        })
        .await
        .context("relay unavailable")?
    }
}

#[derive(Clone)]
pub(super) struct Sender {
    tx: mpsc::Sender<Command>,
    pacer: Arc<Mutex<Pacer>>,
    paired: bool,
}

impl Sender {
    pub(super) async fn packet(&self, payload: Vec<u8>) -> Result<()> {
        let frame = if self.paired {
            [BUS.as_slice(), &payload].concat()
        } else {
            payload
        };
        // Pace in the caller rather than inside `serve` so incoming responses,
        // pings, and probes are never blocked and cancelled sends spend no quota.
        loop {
            ensure!(!self.tx.is_closed(), "relay disconnected");
            let wait_until = self
                .pacer
                .lock()
                .unwrap()
                .reserve(Instant::now(), frame.len());
            let Some(until) = wait_until else {
                break;
            };
            tokio::select! {
                _ = tokio::time::sleep_until(until) => {}
                _ = self.tx.closed() => bail!("relay disconnected"),
            }
        }
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Write(Message::binary(frame), tx))
            .await
            .map_err(|_| anyhow::anyhow!("relay disconnected"))?;
        rx.await.context("relay write interrupted")
    }
}

enum Command {
    Probe(oneshot::Sender<()>),
    Write(Message, oneshot::Sender<()>),
}

async fn maintain(
    broker: Broker,
    token: Zeroizing<[u8; 32]>,
    endpoint: Endpoint,
    status: watch::Sender<Option<Sender>>,
    wake: Arc<Notify>,
    pacer: Arc<Mutex<Pacer>>,
) {
    let stream = matches!(&endpoint, Endpoint::Paired(r) if r.is_phone()).then_some(BUS);
    let paired = matches!(endpoint, Endpoint::Paired(_));
    let mut delay = MIN_BACKOFF;
    loop {
        let rate_limited = match broker.socket(&token, stream).await {
            Ok(socket) => {
                let (tx, rx) = mpsc::channel(32);
                let tx = Sender {
                    tx,
                    pacer: pacer.clone(),
                    paired,
                };
                status.send_replace(Some(tx.clone()));
                let start = Instant::now();
                let _ = serve(socket, &endpoint, tx, rx).await;
                status.send_replace(None);
                endpoint.disconnected();
                if start.elapsed() > KEEPALIVE {
                    delay = MIN_BACKOFF;
                }
                false
            }
            Err(err) => err.status() == Some(429),
        };
        let (base, next) = backoff_step(delay, rate_limited);
        delay = next;
        tokio::select! {
            _ = sleep(jitter(base)) => {}
            _ = wake.notified() => {}
        }
    }
}

async fn serve(
    mut socket: Socket,
    endpoint: &Endpoint,
    tx: Sender,
    mut commands: mpsc::Receiver<Command>,
) -> Result<()> {
    let mut pending = Vec::new();
    let mut ping: Option<[u8; 8]> = None;
    let mut deadline = Instant::now() + KEEPALIVE;
    loop {
        tokio::select! {
            Some(command) = commands.recv() => match command {
                Command::Write(frame, done) => {
                    if done.is_closed() {
                        continue;
                    }
                    timeout(IO_TIMEOUT, socket.send(frame)).await??;
                    let _ = done.send(());
                    // A successful TCP write after suspend doesn't prove
                    // reachability. Probe without blocking the warm path.
                    if tx.paired
                        && ping.is_none()
                        && deadline.saturating_duration_since(Instant::now())
                            < KEEPALIVE - Duration::from_secs(1)
                    {
                        deadline = Instant::now();
                    }
                }
                Command::Probe(done) => {
                    pending.push(done);
                    if ping.is_none() { deadline = Instant::now(); }
                }
            },
            _ = tokio::time::sleep_until(deadline) => {
                ensure!(ping.is_none(), "relay heartbeat timed out");
                let nonce = random_bytes::<8>()?;
                timeout(IO_TIMEOUT, socket.send(Message::Ping(nonce.to_vec().into()))).await??;
                ping = Some(nonce);
                deadline = Instant::now() + IO_TIMEOUT;
            },
            msg = socket.next() => match msg {
                Some(Ok(Message::Pong(bytes))) => {
                    if ping.is_some_and(|n| n.as_slice() == bytes.as_ref()) {
                        for done in pending.drain(..) { let _ = done.send(()); }
                        ping = None;
                        deadline = Instant::now() + KEEPALIVE;
                    }
                }
                Some(Ok(Message::Ping(_))) => timeout(IO_TIMEOUT, socket.flush()).await??,
                Some(Ok(Message::Binary(frame))) => endpoint.receive(&frame, &tx),
                _ => bail!("relay connection lost"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacer_caps_frames_and_bytes_within_rolling_window() {
        let t0 = Instant::now();
        let mut pacer = Pacer::default();
        for _ in 0..PACE_MAX_FRAMES {
            assert!(pacer.reserve(t0, 16).is_none());
        }
        assert_eq!(pacer.reserve(t0, 16), Some(t0 + PACE_WINDOW));
        assert!(pacer.reserve(t0 + PACE_WINDOW, 16).is_none());

        let mut pacer = Pacer::default();
        let chunk = 48 * 1024;
        let count = PACE_MAX_BYTES / chunk;
        for _ in 0..count {
            assert!(pacer.reserve(t0, chunk).is_none());
        }
        assert_eq!(pacer.reserve(t0, chunk), Some(t0 + PACE_WINDOW));
        assert!(pacer.reserve(t0 + PACE_WINDOW, chunk).is_none());
    }

    #[test]
    fn backoff_escalates_on_429_and_jitter_stays_bounded() {
        let (base, next) = backoff_step(MIN_BACKOFF, false);
        assert_eq!(base, MIN_BACKOFF);
        assert_eq!(next, MIN_BACKOFF * 2);

        let (rl_base, rl_next) = backoff_step(MIN_BACKOFF, true);
        assert_eq!(rl_base, RATE_LIMIT_MIN_BACKOFF);
        assert_eq!(rl_next, RATE_LIMIT_MIN_BACKOFF * 2);

        let (cap_base, cap_next) = backoff_step(Duration::from_secs(120), true);
        assert_eq!(cap_base, RATE_LIMIT_MAX_BACKOFF);
        assert_eq!(cap_next, RATE_LIMIT_MAX_BACKOFF);

        for _ in 0..32 {
            let j = jitter(rl_base);
            assert!(j >= rl_base / 2 && j <= rl_base);
        }
    }
}
