//! Bounded request readers shared by the catalog and shard listeners.
//! An accepted socket waits in a bounded queue until a reader is free. Its deadline covers that
//! wait, TLS and the request headers. A request that passed the access check gets more time for
//! its body. Only complete requests are sent to the consensus pool.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv6Addr, Shutdown, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::crypto::tls::MaybeTlsStream;

/// Sockets that may wait for a reader, over all addresses.
pub(crate) const MAX_WAITING: usize = 256;
/// Default cap on the connections of one address. One coordinator has 32 workers by default,
/// and each of them can hold a write and the closed probe connection that preceded it.
pub const DEFAULT_MAX_CONNECTIONS_PER_ADDRESS: usize = 192;
/// Addresses remembered because a connection from them passed the access check.
const MAX_KNOWN: usize = 1024;
/// How often waiting sockets are checked for new bytes.
const POLL_INTERVAL: Duration = Duration::from_millis(5);
/// Closed connections that may discard the rest of their request at the same time.
const MAX_CLOSING: usize = 64;
/// Covers the largest request a listener accepts (96 MiB) and its headers.
const CLOSING_BYTES: usize = 97 * 1024 * 1024;
const CLOSING_TIME: Duration = Duration::from_secs(30);
/// A peer that has read the reply closes, so a silent socket is not kept for the whole time.
const CLOSING_SILENCE: Duration = Duration::from_secs(2);
/// The same for a socket whose reading side was ended, where the peer's close is not visible.
const CUT_SILENCE: Duration = Duration::from_millis(500);
/// Shortest time between two log lines of a listener about connections it closed early.
const REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// The peer listeners that run in this process, for `/metrics`.
static RUNNING: Mutex<Vec<(Listener, Weak<Admission>)>> = Mutex::new(Vec::new());

/// A kind of peer listener, as named in log lines and metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Listener {
    /// The control-plane Raft.
    Catalog,
    /// Multi-Raft.
    Shard,
}

impl Listener {
    fn name(self) -> &'static str {
        match self {
            Self::Catalog => "catalog",
            Self::Shard => "shard",
        }
    }
}

/// Prometheus text for the connections of the peer listeners in this process, by listener.
/// Empty when there is none.
pub fn admission_prometheus_metrics() -> String {
    use std::fmt::Write as _;
    let running: Vec<(Listener, Arc<Admission>)> = RUNNING.lock().map_or_else(
        |_| Vec::new(),
        |running| running.iter().filter_map(|(l, a)| Some((*l, a.upgrade()?))).collect(),
    );
    let (mut held, mut closed) = (String::new(), String::new());
    for listener in [Listener::Catalog, Listener::Shard] {
        let counts: Vec<AdmissionCounts> =
            running.iter().filter(|(l, _)| *l == listener).map(|(_, a)| a.counts()).collect();
        if counts.is_empty() {
            continue;
        }
        let name = listener.name();
        let sum = |value: fn(&AdmissionCounts) -> u64| counts.iter().map(value).sum::<u64>();
        for (state, value) in
            [("reading", sum(|c| c.reading as u64)), ("waiting", sum(|c| c.waiting as u64))]
        {
            let _ = writeln!(
                held,
                "trajectdb_raft_listener_connections{{listener=\"{name}\",state=\"{state}\"}} {value}"
            );
        }
        for (reason, value) in [
            ("refused", sum(|c| c.refused)),
            ("reclaimed", sum(|c| c.reclaimed)),
            ("denied", sum(|c| c.denied)),
            ("timed_out", sum(|c| c.timed_out)),
        ] {
            let _ = writeln!(
                closed,
                "trajectdb_raft_listener_closed_total{{listener=\"{name}\",reason=\"{reason}\"}} {value}"
            );
        }
    }
    if held.is_empty() {
        return held;
    }
    format!(
        "# HELP trajectdb_raft_listener_connections Inbound connections of a Raft peer listener, by state\n\
         # TYPE trajectdb_raft_listener_connections gauge\n\
         {held}\
         # HELP trajectdb_raft_listener_closed_total Inbound connections a Raft peer listener closed early, by reason\n\
         # TYPE trajectdb_raft_listener_closed_total counter\n\
         {closed}"
    )
}

pub(crate) struct Limits {
    pub(crate) listener: Listener,
    pub(crate) node_id: u64,
    pub(crate) readers: usize,
    pub(crate) waiting: usize,
    /// Connections of one address, waiting and being read.
    pub(crate) per_address: usize,
    /// Time from accept to the end of the request headers.
    pub(crate) budget: Duration,
    /// A connection that has not passed the access check keeps its reader for at least this long.
    pub(crate) min_age: Duration,
    /// Whether these first bytes are enough to run the access check.
    pub(crate) ready: fn(&[u8]) -> bool,
    /// Sent to a connection that is refused before its request is read. Empty on a TLS listener:
    /// closing there fails the handshake, before the peer has sent a request.
    pub(crate) refusal: Vec<u8>,
}

impl Limits {
    /// Readers that connections without a passed access check may hold together. The others
    /// stay available to peers.
    fn unverified(&self) -> usize {
        self.readers.saturating_sub((self.readers / 4).max(1)).max(1)
    }
}

/// Connections of one listener: how many it holds now, and how many it closed early since start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AdmissionCounts {
    /// Held by a reader.
    pub reading: usize,
    /// Accepted and waiting for a reader.
    pub waiting: usize,
    /// Turned away because a connection limit was reached, or answered that the queue for the
    /// complete requests is full.
    pub refused: u64,
    /// Unfinished or idle, and stopped so that a waiting connection could be read.
    pub reclaimed: u64,
    /// Failed TLS or the access check, or sent a malformed or unfinished request.
    pub denied: u64,
    /// Not complete in time.
    pub timed_out: u64,
}

#[derive(Clone, Copy)]
enum Outcome {
    Refused,
    Reclaimed,
    Denied,
    TimedOut,
}

struct Waiting {
    origin: IpAddr,
    socket: TcpStream,
    since: Instant,
    deadline: Instant,
    /// At least one byte arrived.
    heard: bool,
    /// Enough arrived for the access check, so a reader does not wait for this peer.
    ready: bool,
}

impl Waiting {
    /// Look at the bytes that arrived. Returns `false` when the peer closed without a request.
    fn poll(&mut self, ready: fn(&[u8]) -> bool) -> bool {
        if self.ready {
            return true;
        }
        let mut bytes = [0u8; 4096];
        match self.socket.peek(&mut bytes) {
            Ok(0) => false,
            Ok(n) => {
                self.heard = true;
                self.ready = n == bytes.len() || ready(&bytes[..n]);
                true
            }
            Err(e) => matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Reading,
    /// Between two requests of a keep-alive connection.
    Idle,
    /// Never interrupted to admit another socket, including one behind the same NAT.
    Dispatching,
}

struct Slot {
    origin: IpAddr,
    socket: TcpStream,
    since: Instant,
    deadline: Instant,
    phase: Phase,
    verified: bool,
    /// Its reader was told to finish. The slot stays until that thread returns, so that one
    /// waiting socket does not stop several readers.
    stopped: bool,
    /// The listener ended the reading side of the socket.
    cut: bool,
}

impl Slot {
    // On Unix this ends only the reading side, which also wakes a blocked read. The reader can
    // then still tell the peer that nothing was processed.
    fn stop(&mut self) {
        self.stopped = true;
        self.cut = true;
        let _ = self.socket.shutdown(if cfg!(unix) { Shutdown::Read } else { Shutdown::Both });
    }
}

#[derive(Default)]
struct State {
    /// In order of arrival.
    waiting: Vec<Waiting>,
    slots: BTreeMap<u64, Slot>,
    sequence: u64,
    known: BTreeMap<IpAddr, Instant>,
    polled: Option<Instant>,
    closed: bool,
}

impl State {
    fn held(&self, origin: IpAddr) -> usize {
        self.waiting.iter().filter(|w| w.origin == origin).count()
            + self.slots.values().filter(|s| s.origin == origin).count()
    }

    /// Take the next socket for a free reader. Sockets that can be checked at once go first, then
    /// addresses that hold fewer readers, then known peers. While connections without a passed
    /// access check hold their share of the readers, only a known peer's complete request fits.
    fn pick(&mut self, limits: &Limits) -> Option<Waiting> {
        let State { waiting, slots, known, .. } = self;
        let open = slots.values().filter(|s| !s.verified).count() < limits.unverified();
        let (best, _) = waiting
            .iter()
            .enumerate()
            .filter(|(_, w)| open || (w.ready && known.contains_key(&w.origin)))
            .min_by_key(|(at, w)| {
                let held = slots.values().filter(|s| s.origin == w.origin).count();
                (!w.ready, held, !known.contains_key(&w.origin), *at)
            })?;
        Some(waiting.remove(best))
    }

    /// Stop readers for the sockets that `pick` cannot place and that have sent something: first
    /// old connections without a passed access check, then idle keep-alive ones.
    fn reclaim(&mut self, limits: &Limits, now: Instant) -> usize {
        let State { waiting, slots, known, .. } = self;
        let live = slots.values().filter(|s| !s.stopped);
        let mut free = limits.readers.saturating_sub(live.clone().count());
        let mut open = limits.unverified().saturating_sub(live.filter(|s| !s.verified).count());
        let mut stopped = 0;
        for waiter in waiting.iter().filter(|w| w.heard) {
            let fits = open > 0 || (waiter.ready && known.contains_key(&waiter.origin));
            if free > 0 && fits {
                free -= 1;
                open = open.saturating_sub(1);
                continue;
            }
            let unverified = slots.values_mut().find(|s| {
                !s.stopped
                    && !s.verified
                    && s.phase == Phase::Reading
                    && now.duration_since(s.since) >= limits.min_age
            });
            // The waiter takes over the stopped reader, so `free` and `open` stay as they are.
            if let Some(slot) = unverified {
                slot.stop();
                stopped += 1;
            } else if fits
                && let Some(slot) =
                    slots.values_mut().find(|s| !s.stopped && s.phase == Phase::Idle)
            {
                slot.stop();
                stopped += 1;
                open = open.saturating_sub(1);
            }
        }
        stopped
    }

    fn remember(&mut self, origin: IpAddr) {
        self.known.insert(origin, Instant::now());
        if self.known.len() > MAX_KNOWN
            && let Some(oldest) =
                self.known.iter().min_by_key(|(_, seen)| **seen).map(|(origin, _)| *origin)
        {
            self.known.remove(&oldest);
        }
    }
}

#[derive(Default)]
pub(crate) struct Admission {
    state: Mutex<State>,
    wake: Condvar,
    closed: [AtomicU64; 4],
}

pub(crate) struct Permit {
    owner: Arc<Admission>,
    id: u64,
    budget: Duration,
    pub(crate) deadline: Instant,
    closing: mpsc::SyncSender<Closing>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.owner.state.lock() {
            state.slots.remove(&self.id);
        }
    }
}

impl Permit {
    /// Change the slot, unless its reader was stopped.
    fn slot<R>(&self, change: impl FnOnce(&mut Slot) -> R) -> Option<R> {
        let mut state = self.owner.state.lock().ok()?;
        state.slots.get_mut(&self.id).filter(|slot| !slot.stopped).map(change)
    }

    /// The connection passed the access check: it is no longer interrupted for others while it
    /// sends a request, and new connections from its address may use the reserved readers.
    pub(crate) fn verified(&self) -> bool {
        let Ok(mut state) = self.owner.state.lock() else {
            return false;
        };
        let Some(slot) = state.slots.get_mut(&self.id).filter(|slot| !slot.stopped) else {
            return false;
        };
        slot.verified = true;
        let origin = slot.origin;
        state.remember(origin);
        drop(state);
        // This connection left the unverified share, so another one may fit.
        self.owner.wake.notify_one();
        true
    }

    /// Give the rest of a request `body` from now on. Only for a request that passed the access
    /// check: the time before it is the same for every connection.
    pub(crate) fn extend(&mut self, body: Duration) -> bool {
        let deadline = self.deadline.max(Instant::now() + body);
        self.deadline = deadline;
        self.slot(|slot| slot.deadline = deadline).is_some()
    }

    // A worker may finish reading just as the listener stops or expires a slot.
    // Fence dispatch under the same lock, even when all bytes were buffered.
    pub(crate) fn complete(&self) -> bool {
        let in_time = self.slot(|slot| {
            let in_time = Instant::now() < slot.deadline;
            if in_time {
                slot.phase = Phase::Dispatching;
            } else {
                slot.stopped = true;
            }
            in_time
        });
        if in_time == Some(false) {
            self.owner.count(Outcome::TimedOut);
        }
        in_time == Some(true)
    }

    fn enter(&mut self, phase: Phase) -> bool {
        let now = Instant::now();
        let deadline = now + self.budget;
        self.deadline = deadline;
        self.slot(|slot| {
            slot.phase = phase;
            slot.since = now;
            slot.deadline = deadline;
        })
        .is_some()
    }

    /// Wait for the next request of a keep-alive connection. Another connection may take the
    /// reader until the first byte arrives.
    pub(crate) fn wait_idle(&mut self) -> bool {
        self.enter(Phase::Idle)
    }

    pub(crate) fn next_request(&mut self) -> bool {
        self.enter(Phase::Reading)
    }

    /// Whether the listener stopped this reader, for another connection or at the deadline.
    /// Nothing of the current request was dispatched.
    pub(crate) fn stopped(&self) -> bool {
        self.slot(|_| ()).is_none()
    }

    pub(crate) fn reject(&self) {
        // A stopped slot was counted when it was stopped.
        if self.slot(|slot| slot.stopped = true).is_some() {
            self.owner.count(if Instant::now() >= self.deadline {
                Outcome::TimedOut
            } else {
                Outcome::Denied
            });
        }
    }

    /// The request is complete, but the pool that serves it has no room.
    pub(crate) fn refuse(&self) {
        if self.slot(|slot| slot.stopped = true).is_some() {
            self.owner.count(Outcome::Refused);
        }
    }

    /// Close a connection that was answered before its whole request was read, so that the peer
    /// can finish writing and read the reply. The reader is free for the next connection.
    pub(crate) fn close(self, stream: MaybeTlsStream) {
        let socket = match &stream {
            MaybeTlsStream::Plain(socket) => socket.try_clone(),
            MaybeTlsStream::TlsServer(guard) => guard.0.sock.try_clone(),
            MaybeTlsStream::TlsClient(_) | MaybeTlsStream::Closed => return,
        };
        // Dropping a TLS stream sends the end of the session. What the peer still sends is
        // dropped without decrypting it.
        drop(stream);
        let slot = self.owner.state.lock().ok().and_then(|mut state| state.slots.remove(&self.id));
        if let (Ok(socket), Some(slot)) = (socket, slot) {
            let _ = self.closing.try_send(Closing::new(socket, Vec::new(), slot.cut));
        }
    }
}

pub(crate) struct Readers {
    admission: Arc<Admission>,
    limits: Arc<Limits>,
    closing: mpsc::SyncSender<Closing>,
    /// When the last log line was written, and the totals it covered.
    reported: Cell<(Option<Instant>, [u64; 3])>,
}

impl Admission {
    fn closed(&self, outcome: Outcome) -> u64 {
        self.closed[outcome as usize].load(Ordering::Relaxed)
    }

    pub(crate) fn counts(&self) -> AdmissionCounts {
        let (reading, waiting) = self.state.lock().map_or((0, 0), |state| {
            (state.slots.values().filter(|s| !s.stopped).count(), state.waiting.len())
        });
        AdmissionCounts {
            reading,
            waiting,
            refused: self.closed(Outcome::Refused),
            reclaimed: self.closed(Outcome::Reclaimed),
            denied: self.closed(Outcome::Denied),
            timed_out: self.closed(Outcome::TimedOut),
        }
    }

    fn count(&self, outcome: Outcome) {
        self.closed[outcome as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn readers(
        self: &Arc<Self>,
        limits: Limits,
        joins: &mut Vec<thread::JoinHandle<()>>,
        read: impl Fn(TcpStream, Permit) + Send + Sync + 'static,
    ) -> Readers {
        if let Ok(mut running) = RUNNING.lock() {
            running.retain(|(_, admission)| admission.strong_count() > 0);
            running.push((limits.listener, Arc::downgrade(self)));
        }
        let limits = Arc::new(limits);
        let read = Arc::new(read);
        let (closing, queue) = mpsc::sync_channel(MAX_CLOSING);
        joins.push(thread::spawn(move || run_closing(&queue)));
        for _ in 0..limits.readers {
            let admission = self.clone();
            let limits = limits.clone();
            let read = read.clone();
            let closing = closing.clone();
            joins.push(thread::spawn(move || {
                while let Some((socket, permit)) = admission.next(&limits, &closing) {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        read(socket, permit);
                    }));
                }
            }));
        }
        Readers {
            admission: self.clone(),
            limits,
            closing,
            reported: Cell::default(),
        }
    }

    /// Wait for the next socket. `None` once the listener has stopped.
    fn next(
        self: &Arc<Self>,
        limits: &Limits,
        closing: &mpsc::SyncSender<Closing>,
    ) -> Option<(TcpStream, Permit)> {
        let mut state = self.state.lock().ok()?;
        loop {
            if state.closed {
                return None;
            }
            let Some(Waiting { origin, socket, deadline, .. }) = state.pick(limits) else {
                state = self.wake.wait(state).ok()?;
                continue;
            };
            let Ok(watch) = socket.try_clone() else {
                self.count(Outcome::Refused);
                continue;
            };
            let _ = socket.set_nonblocking(false);
            state.sequence += 1;
            let id = state.sequence;
            let slot = Slot {
                origin,
                socket: watch,
                since: Instant::now(),
                deadline,
                phase: Phase::Reading,
                verified: false,
                stopped: false,
                cut: false,
            };
            state.slots.insert(id, slot);
            // One wake-up can stand for several sockets.
            if !state.waiting.is_empty() {
                self.wake.notify_one();
            }
            let permit = Permit {
                owner: self.clone(),
                id,
                budget: limits.budget,
                deadline,
                closing: closing.clone(),
            };
            return Some((socket, permit));
        }
    }
}

impl Readers {
    pub(crate) fn submit(&self, socket: TcpStream, remote: IpAddr) {
        let now = Instant::now();
        let origin = address_group(remote);
        let _ = socket.set_nonblocking(true);
        let mut waiter = Waiting {
            origin,
            socket,
            since: now,
            deadline: now + self.limits.budget,
            heard: false,
            ready: false,
        };
        if !waiter.poll(self.limits.ready) {
            return;
        }
        let surplus = {
            let Ok(mut state) = self.admission.state.lock() else {
                return;
            };
            let reserve =
                if state.known.contains_key(&origin) { self.limits.waiting / 8 } else { 0 };
            let address_full = state.held(origin) >= self.limits.per_address;
            if address_full || state.waiting.len() >= self.limits.waiting + reserve {
                // A socket that never sent a byte makes room before a new one is refused.
                let silent = state.waiting.iter_mut().position(|w| {
                    !w.heard
                        && (!address_full || w.origin == origin)
                        && now.duration_since(w.since) >= self.limits.min_age
                        && !(w.poll(self.limits.ready) && w.heard)
                });
                match silent {
                    Some(at) => {
                        state.waiting.push(waiter);
                        Some(state.waiting.remove(at))
                    }
                    None => Some(waiter),
                }
            } else {
                state.waiting.push(waiter);
                None
            }
        };
        self.admission.wake.notify_one();
        if let Some(surplus) = surplus {
            self.admission.count(Outcome::Refused);
            self.turn_away(surplus.socket);
        }
    }

    // Socket timeouts alone start over on partial reads, including inside TLS.
    // The nonblocking accept loop runs this between accepts.
    pub(crate) fn tick(&self) {
        let now = Instant::now();
        let mut late = Vec::new();
        if let Ok(mut state) = self.admission.state.lock() {
            for slot in state.slots.values_mut() {
                if !slot.stopped && slot.phase != Phase::Dispatching && now >= slot.deadline {
                    slot.stop();
                    self.admission.count(Outcome::TimedOut);
                }
            }
            let poll = state.polled.is_none_or(|at| now.duration_since(at) >= POLL_INTERVAL);
            if poll {
                state.polled = Some(now);
            }
            let mut at = 0;
            while at < state.waiting.len() {
                if now >= state.waiting[at].deadline {
                    self.admission.count(Outcome::TimedOut);
                    late.push(state.waiting.remove(at));
                } else if poll && !state.waiting[at].poll(self.limits.ready) {
                    state.waiting.remove(at);
                } else {
                    at += 1;
                }
            }
            for _ in 0..state.reclaim(&self.limits, now) {
                self.admission.count(Outcome::Reclaimed);
            }
            if !state.waiting.is_empty() {
                self.admission.wake.notify_one();
            }
        }
        for waiter in late {
            self.turn_away(waiter.socket);
        }
        if let Some(line) = self.report(now) {
            eprintln!("{line}");
        }
    }

    /// A log line about the connections closed early since the last one, unless that one is
    /// recent. Denied connections are only counted, because every port probe of a TLS listener
    /// is one.
    fn report(&self, now: Instant) -> Option<String> {
        let (last, before) = self.reported.get();
        let total = [Outcome::Refused, Outcome::Reclaimed, Outcome::TimedOut]
            .map(|outcome| self.admission.closed(outcome));
        if total == before || last.is_some_and(|at| now.duration_since(at) < REPORT_INTERVAL) {
            return None;
        }
        self.reported.set((Some(now), total));
        let [refused, reclaimed, late]: [u64; 3] = std::array::from_fn(|i| total[i] - before[i]);
        Some(format!(
            "[trajectdb-raft-listener] node {} {} listener closed connections early: {refused} over a limit, {reclaimed} unfinished or idle for a waiting one, {late} too slow",
            self.limits.node_id,
            self.limits.listener.name()
        ))
    }

    fn turn_away(&self, socket: TcpStream) {
        if !self.limits.refusal.is_empty() {
            let closing = Closing::new(socket, self.limits.refusal.clone(), false);
            let _ = self.closing.try_send(closing);
        }
    }
}

impl Drop for Readers {
    fn drop(&mut self) {
        if let Ok(mut state) = self.admission.state.lock() {
            state.closed = true;
            state.waiting.clear();
            for slot in state.slots.values().filter(|s| s.phase != Phase::Dispatching) {
                let _ = slot.socket.shutdown(Shutdown::Both);
            }
        }
        self.admission.wake.notify_all();
    }
}

/// The unit the per-address cap counts: one IPv4 address, or one IPv6 /64 network, because a
/// single host usually controls a whole /64.
fn address_group(remote: IpAddr) -> IpAddr {
    match remote.to_canonical() {
        IpAddr::V6(ip) => {
            let [a, b, c, d, ..] = ip.segments();
            IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
        ip => ip,
    }
}

/// Whether the first TLS record, the client's hello, is complete.
pub(crate) fn tls_hello_complete(bytes: &[u8]) -> bool {
    matches!(bytes, [_, _, _, high, low, rest @ ..]
        if rest.len() >= usize::from(u16::from_be_bytes([*high, *low])))
}

pub(crate) fn http_head_complete(bytes: &[u8]) -> bool {
    bytes.windows(4).any(|end| end == b"\r\n\r\n")
}

/// A socket that is closed with a reply. Closing it at once could destroy the reply while the
/// peer still writes its request, so the rest of the request is read and dropped first.
struct Closing {
    socket: TcpStream,
    /// Not written yet. Empty when the reader has already answered.
    reply: Vec<u8>,
    /// The reading side was ended, so a read without data is not the end of the request.
    cut: bool,
    left: usize,
    until: Instant,
    silence: Duration,
    silent_until: Instant,
}

impl Closing {
    fn new(socket: TcpStream, reply: Vec<u8>, cut: bool) -> Self {
        let now = Instant::now();
        let silence = if cut { CUT_SILENCE } else { CLOSING_SILENCE };
        Self {
            socket,
            reply,
            cut,
            left: CLOSING_BYTES,
            until: now + CLOSING_TIME,
            silence,
            silent_until: now + silence,
        }
    }

    fn start(&mut self) -> bool {
        // A refused socket was not written to before, so its send buffer has room for the reply.
        // With both sides ended, Linux would answer more request bytes with a reset.
        self.socket.set_nonblocking(true).is_ok()
            && self.socket.write_all(&self.reply).is_ok()
            && (self.cut || self.socket.shutdown(Shutdown::Write).is_ok())
    }

    /// Drop what arrived. Returns `false` when the socket can be closed.
    fn discard(&mut self, scratch: &mut [u8], now: Instant) -> bool {
        for _ in 0..64 {
            match self.socket.read(scratch) {
                Ok(0) if self.cut => break,
                Ok(0) => return false,
                Ok(n) => {
                    self.silent_until = now + self.silence;
                    self.left = self.left.saturating_sub(n);
                    if self.left == 0 {
                        return false;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => return false,
            }
        }
        now < self.until.min(self.silent_until)
    }
}

/// Serve all closing sockets from one thread, so that they hold neither a reader nor the accept
/// loop. Returns when the listener has stopped.
fn run_closing(queue: &mpsc::Receiver<Closing>) {
    let mut open: Vec<Closing> = Vec::new();
    let mut scratch = vec![0u8; 64 * 1024];
    loop {
        let next = if open.is_empty() {
            queue.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected)
        } else {
            queue.recv_timeout(Duration::from_millis(2))
        };
        match next {
            Ok(mut closing) => {
                if open.len() < MAX_CLOSING && closing.start() {
                    open.push(closing);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
        let now = Instant::now();
        open.retain_mut(|closing| closing.discard(&mut scratch, now));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// A listener without an accept loop: `connect` submits sockets under a chosen address and
    /// `until` runs the ticks. A peer sends a four-byte word first. `peer` passes the access check
    /// and has a four-byte body. `idle` and `work` pass it and then wait between two requests or
    /// in dispatch, until the socket is closed. `long` passes it and has a body without an end.
    struct Rig {
        admission: Arc<Admission>,
        readers: Readers,
        joins: Vec<thread::JoinHandle<()>>,
        listener: TcpListener,
        finished: mpsc::Receiver<([u8; 4], bool)>,
    }

    impl Rig {
        /// Four readers, one of them reserved for peers. No connection gets old enough to be
        /// stopped before it is checked, unless `change` says otherwise.
        fn new(change: impl FnOnce(&mut Limits)) -> Self {
            let mut limits = Limits {
                listener: Listener::Shard,
                node_id: 1,
                readers: 4,
                waiting: 64,
                per_address: 64,
                budget: Duration::from_secs(60),
                min_age: Duration::from_secs(3600),
                ready: |bytes| bytes.len() >= 4,
                refusal: b"busy".to_vec(),
            };
            change(&mut limits);
            let admission = Arc::new(Admission::default());
            let mut joins = Vec::new();
            let (report, finished) = mpsc::channel();
            let readers = admission.readers(limits, &mut joins, move |mut socket, mut permit| {
                let mut word = [0u8; 4];
                let mut rest = [0u8; 4];
                let ok = socket.read_exact(&mut word).is_ok()
                    && match &word {
                        b"peer" => {
                            permit.verified()
                                && socket.read_exact(&mut rest).is_ok()
                                && permit.complete()
                                && socket.write_all(b"done").is_ok()
                        }
                        b"idle" => {
                            assert!(permit.verified() && permit.complete() && permit.wait_idle());
                            let _ = socket.read(&mut rest);
                            !permit.stopped()
                        }
                        b"work" => {
                            assert!(permit.verified() && permit.complete());
                            let _ = socket.read(&mut rest);
                            !permit.stopped()
                        }
                        b"long" => {
                            assert!(permit.verified());
                            let read = std::io::copy(&mut socket, &mut std::io::sink());
                            let stopped = read.is_ok() && permit.stopped();
                            let replied = socket.write_all(b"late").is_ok();
                            permit.close(MaybeTlsStream::Plain(socket));
                            stopped && replied
                        }
                        _ => {
                            permit.reject();
                            false
                        }
                    };
                let _ = report.send((word, ok));
            });
            Self {
                admission,
                readers,
                joins,
                listener: TcpListener::bind("127.0.0.1:0").unwrap(),
                finished,
            }
        }

        fn connect(&self, address: &str, first: &[u8]) -> TcpStream {
            let mut peer = TcpStream::connect(self.listener.local_addr().unwrap()).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            peer.write_all(first).unwrap();
            let (socket, _) = self.listener.accept().unwrap();
            let mut arrived = vec![0u8; first.len()];
            while !first.is_empty() && socket.peek(&mut arrived).unwrap() < first.len() {
                thread::yield_now();
            }
            self.readers.submit(socket, address.parse().unwrap());
            peer
        }

        fn until(&self, what: &str, reached: impl Fn(AdmissionCounts) -> bool) {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                self.readers.tick();
                let counts = self.admission.counts();
                if reached(counts) {
                    return;
                }
                assert!(Instant::now() < deadline, "{what}: {counts:?}");
                thread::sleep(Duration::from_millis(2));
            }
        }

        fn slots(&self, matches: impl Fn(&Slot) -> bool) -> usize {
            let state = self.admission.state.lock().unwrap();
            state.slots.values().filter(|slot| matches(slot)).count()
        }

        fn finished(&self) -> ([u8; 4], bool) {
            self.finished.recv_timeout(Duration::from_secs(10)).unwrap()
        }

        fn stop(self) {
            let Self { admission, readers, joins, .. } = self;
            drop(readers);
            for join in joins {
                join.join().unwrap();
            }
            let counts = admission.counts();
            assert_eq!((counts.reading, counts.waiting), (0, 0));
        }
    }

    fn reply(peer: &mut TcpStream) -> String {
        let mut text = String::new();
        peer.read_to_string(&mut text).unwrap();
        text
    }

    #[test]
    fn a_burst_of_unfinished_requests_waits_for_a_reader() {
        let rig = Rig::new(|_| ());
        let mut peers: Vec<_> = (0..24).map(|_| rig.connect("192.0.2.1", b"peerbo")).collect();
        rig.until("every reader is busy", |c| c.reading == 4 && c.waiting == 20);
        for peer in &mut peers {
            peer.write_all(b"dy").unwrap();
        }
        for peer in &mut peers {
            assert_eq!(reply(peer), "done");
        }
        let counts = rig.admission.counts();
        assert_eq!((counts.refused, counts.reclaimed, counts.timed_out), (0, 0, 0));
        rig.stop();
    }

    /// Tick until a reader finishes.
    fn tick_until_finished(rig: &Rig) -> ([u8; 4], bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            rig.readers.tick();
            match rig.finished.recv_timeout(Duration::from_millis(2)) {
                Ok(finished) => return finished,
                Err(_) => assert!(Instant::now() < deadline, "no reader finished"),
            }
        }
    }

    #[test]
    fn unverified_requests_are_stopped_before_idle_ones_and_never_a_peers_request() {
        let rig = Rig::new(|limits| limits.min_age = Duration::ZERO);
        let _idle = rig.connect("192.0.2.1", b"idle");
        rig.until("idle", |_| rig.slots(|s| s.phase == Phase::Idle) == 1);
        let work = rig.connect("192.0.2.2", b"work");
        rig.until("dispatching", |_| rig.slots(|s| s.phase == Phase::Dispatching) == 1);
        let mut peers = vec![rig.connect("192.0.2.3", b"peerbo")];
        rig.until("a peer sends its body", |_| rig.slots(|s| s.verified) == 3);
        let _partial = rig.connect("192.0.2.4", b"pa");
        rig.until("every reader is busy", |c| c.reading == 4);

        peers.push(rig.connect("192.0.2.5", b"peerbo"));
        assert_eq!(tick_until_finished(&rig), (*b"pa\0\0", false));
        rig.until("the waiting peer has its reader", |_| rig.slots(|s| s.verified) == 4);
        peers.push(rig.connect("192.0.2.6", b"peerbo"));
        assert_eq!(tick_until_finished(&rig), (*b"idle", false));
        // The stopped connection stays in its slot until its thread returns.
        rig.until("so has the next one", |_| rig.slots(|s| s.verified && !s.stopped) == 4);

        // Only peers' requests and a dispatch are left, so the next one waits.
        peers.push(rig.connect("192.0.2.7", b"peerbo"));
        for _ in 0..50 {
            rig.readers.tick();
        }
        let counts = rig.admission.counts();
        assert_eq!((counts.reading, counts.waiting), (4, 1));
        assert_eq!((counts.refused, counts.reclaimed), (0, 2));
        for peer in &mut peers {
            peer.write_all(b"dy").unwrap();
            assert_eq!(reply(peer), "done");
            assert_eq!(rig.finished(), (*b"peer", true));
        }
        drop(work);
        assert_eq!(rig.finished(), (*b"work", true));
        rig.stop();
    }

    #[test]
    fn a_known_peer_is_served_while_unverified_connections_hold_their_share() {
        let rig = Rig::new(|_| ());
        assert_eq!(reply(&mut rig.connect("198.51.100.7", b"peerbody")), "done");
        let partial: Vec<_> = (0..5).map(|_| rig.connect("203.0.113.5", b"pa")).collect();
        rig.until("the share is used up", |c| c.reading == 3 && c.waiting == 2);
        let mut stranger = rig.connect("203.0.113.9", b"peerbody");
        rig.until("a stranger waits", |c| c.waiting == 3);

        assert_eq!(reply(&mut rig.connect("198.51.100.7", b"peerbody")), "done");
        rig.until("the stranger still waits", |c| c.reading == 3 && c.waiting == 3);
        assert_eq!(rig.admission.counts().refused, 0);
        drop(partial);
        assert_eq!(reply(&mut stranger), "done");
        rig.stop();
    }

    #[test]
    fn admission_expires_partial_reads_and_does_not_evict_dispatch() {
        let rig = Rig::new(|_| ());
        let work = rig.connect("192.0.2.1", b"work");
        rig.until("dispatching", |_| rig.slots(|s| s.phase == Phase::Dispatching) == 1);
        let _partial: Vec<_> =
            (2..5).map(|n| rig.connect(&format!("192.0.2.{n}"), b"pa")).collect();
        rig.until("every reader is busy", |c| c.reading == 4);
        let mut waiting = rig.connect("192.0.2.5", b"peerbody");
        assert_eq!(rig.admission.counts().waiting, 1);
        // Advance only the deadlines, also the one of the active dispatch.
        {
            let mut state = rig.admission.state.lock().unwrap();
            let now = Instant::now();
            state.slots.values_mut().for_each(|slot| slot.deadline = now);
            state.waiting[0].deadline = now;
        }
        rig.readers.tick();
        let counts = rig.admission.counts();
        assert_eq!((counts.reading, counts.waiting, counts.timed_out), (1, 0, 4));
        assert_eq!((counts.refused, counts.reclaimed), (0, 0));
        assert_eq!(reply(&mut waiting), "busy");
        for _ in 0..3 {
            assert_eq!(rig.finished(), (*b"pa\0\0", false));
        }
        drop(work);
        assert_eq!(rig.finished(), (*b"work", true));
        rig.stop();
    }

    /// Elsewhere the system does not accept more bytes once the reading side has ended.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_stopped_request_gets_its_reply_while_the_peer_still_writes() {
        let rig = Rig::new(|_| ());
        let mut peer = rig.connect("192.0.2.1", b"long");
        rig.until("the body is read", |_| rig.slots(|s| s.verified) == 1);
        {
            let mut state = rig.admission.state.lock().unwrap();
            state.slots.values_mut().for_each(|slot| slot.deadline = Instant::now());
        }
        rig.readers.tick();
        // Larger than the socket buffers.
        peer.write_all(&vec![0; 32 * 1024 * 1024]).unwrap();
        assert_eq!(reply(&mut peer), "late");
        assert_eq!(rig.finished(), (*b"long", true));
        assert_eq!(rig.admission.counts().timed_out, 1);
        rig.stop();
    }

    #[test]
    fn the_address_cap_groups_ipv6_by_network_and_mapped_addresses_as_ipv4() {
        let rig = Rig::new(|limits| limits.per_address = 2);
        let admitted = [
            "2001:db8:0:1::1",
            "2001:db8:0:1:ffff::2",
            "2001:db8:0:2::1",
            "192.0.2.1",
            "::ffff:192.0.2.1",
            "192.0.2.2",
        ]
        .map(|address| rig.connect(address, b"pa"));
        rig.until("all are admitted", |c| c.reading + c.waiting == admitted.len());
        for address in ["2001:db8:0:1:2::3", "::ffff:192.0.2.1"] {
            assert_eq!(reply(&mut rig.connect(address, b"pa")), "busy", "{address}");
        }
        let counts = rig.admission.counts();
        assert_eq!((counts.reading + counts.waiting, counts.refused), (admitted.len(), 2));
        drop(admitted);
        rig.stop();
    }

    #[test]
    fn early_closes_are_reported_at_intervals_and_exported() {
        let rig = Rig::new(|limits| limits.per_address = 1);
        let _held = rig.connect("192.0.2.1", b"pa");
        let refuse = || assert_eq!(reply(&mut rig.connect("192.0.2.1", b"pa")), "busy");
        let now = Instant::now();
        assert_eq!(rig.readers.report(now), None);
        refuse();
        let line = rig.readers.report(now).expect("the first one is reported at once");
        assert!(line.contains("node 1 shard listener") && line.contains("1 over"), "{line}");
        refuse();
        refuse();
        assert_eq!(rig.readers.report(now + REPORT_INTERVAL / 2), None);
        let line = rig.readers.report(now + REPORT_INTERVAL).expect("a later line");
        assert!(line.contains("2 over"), "{line}");
        assert_eq!(rig.readers.report(now + REPORT_INTERVAL * 3), None);

        rig.until("the first connection is read", |c| c.reading == 1);
        // Listeners of other tests in this process count in the same series.
        let text = admission_prometheus_metrics();
        for (series, least) in [
            (r#"trajectdb_raft_listener_connections{listener="shard",state="reading"} "#, 1),
            (r#"trajectdb_raft_listener_connections{listener="shard",state="waiting"} "#, 0),
            (r#"trajectdb_raft_listener_closed_total{listener="shard",reason="refused"} "#, 3),
            (r#"trajectdb_raft_listener_closed_total{listener="shard",reason="reclaimed"} "#, 0),
            (r#"trajectdb_raft_listener_closed_total{listener="shard",reason="denied"} "#, 0),
            (r#"trajectdb_raft_listener_closed_total{listener="shard",reason="timed_out"} "#, 0),
        ] {
            let value = text.lines().find_map(|l| l.strip_prefix(series)?.parse::<u64>().ok());
            assert!(value.is_some_and(|value| value >= least), "{series}\n{text}");
        }
        rig.stop();
    }

    #[test]
    fn a_full_queue_turns_away_silent_sockets_first() {
        let rig = Rig::new(|limits| {
            limits.waiting = 2;
            limits.min_age = Duration::ZERO;
        });
        let mut busy = Vec::new();
        for verified in 1..=4 {
            busy.push(rig.connect("192.0.2.1", b"peerbo"));
            rig.until("a reader is busy", |_| rig.slots(|s| s.verified) == verified);
        }
        let mut silent = [rig.connect("192.0.2.2", b""), rig.connect("192.0.2.3", b"")];
        let mut requests =
            [rig.connect("192.0.2.4", b"peerbody"), rig.connect("192.0.2.5", b"peerbody")];
        for socket in &mut silent {
            assert_eq!(reply(socket), "busy");
        }
        assert_eq!(reply(&mut rig.connect("192.0.2.6", b"peerbody")), "busy");
        let counts = rig.admission.counts();
        assert_eq!((counts.waiting, counts.refused, counts.reclaimed), (2, 3, 0));
        for peer in &mut busy {
            peer.write_all(b"dy").unwrap();
        }
        for peer in busy.iter_mut().chain(&mut requests) {
            assert_eq!(reply(peer), "done");
        }
        rig.stop();
    }
}
