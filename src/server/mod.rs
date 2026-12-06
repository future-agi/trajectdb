pub mod clickhouse_tcp;
pub mod grpc;
pub mod http;
pub mod pgwire;
pub mod routes;

use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Environment variable overriding the per-shard maximum total concurrent read SQL queries.
pub const ENV_MAX_CONCURRENT_QUERIES: &str = "TRAJECTDB_MAX_CONCURRENT_QUERIES";

/// Environment variable overriding the per-shard maximum concurrent heavy scan/fulltext queries.
pub const ENV_MAX_HEAVY_CONCURRENT_QUERIES: &str = "TRAJECTDB_MAX_HEAVY_CONCURRENT_QUERIES";

/// Default cap on simultaneous heavy scan/fulltext queries per shard (leaving dedicated fast slots free!).
pub const DEFAULT_MAX_HEAVY_CONCURRENT_QUERIES: usize = 4;

/// Generous default wait timeout before rejecting saturated read queries with HTTP 503 / CH code 202.
pub const DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT: Duration = Duration::from_secs(45);

/// Execution lane assigned to an incoming read query by [`QueryConcurrencyGovernor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryLane {
    /// Fast dashboard/trace/span/eval/session/user queries as well as fast columnar/HNSW
    /// `TRAJECTORY`, `SIMILAR_TO`, and `HYBRID SEARCH` queries (always guaranteed reserved fast slots).
    Fast,
    /// Heavy fulltext/payload scan queries (`SEARCH_TEXT`, `positionCaseInsensitive[UTF8]`,
    /// `ANY_ATTR_CONTAINS`, `ILIKE`), bounded at `max_heavy_concurrent` so fulltext bursts can
    /// never head-of-line block fast queries.
    Heavy,
}

#[derive(Debug, Default)]
struct GovernorState {
    fast_active: usize,
    heavy_active: usize,
    fast_waiting: usize,
    heavy_waiting: usize,
}

/// Point-in-time observability snapshot of a two-lane [`QueryConcurrencyGovernor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryGovernorSnapshot {
    pub max_concurrent: usize,
    pub max_heavy_concurrent: usize,
    pub active: usize,
    pub fast_active: usize,
    pub heavy_active: usize,
    pub waiting: usize,
    pub fast_waiting: usize,
    pub heavy_waiting: usize,
    pub acquired_total: u64,
    pub fast_acquired_total: u64,
    pub heavy_acquired_total: u64,
    pub rejected_total: u64,
    pub fast_rejected_total: u64,
    pub heavy_rejected_total: u64,
}

/// Zero-allocation SQL classifier identifying heavy fulltext/payload scan queries that should
/// execute in the bounded heavy lane so they can never head-of-line block fast queries.
///
/// Matches ONLY fulltext/payload scans (case-insensitive, outside single-quoted SQL string
/// literals, with identifier boundaries):
/// `SEARCH_TEXT`, `POSITIONCASEINSENSITIVE[UTF8]`, `ANY_ATTR_CONTAINS`, and `ILIKE`.
/// Fast columnar/HNSW `TRAJECTORY`, `SIMILAR_TO`, and `HYBRID SEARCH` remain on [`QueryLane::Fast`].
pub fn is_heavy_fulltext_or_scan_query(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        // Skip single-quoted SQL string literals (handling `''` and `\'` escapes)
        if b == b'\'' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    i += 1;
                    if i < len && bytes[i] == b'\'' {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Skip SQL line comments (`-- ...`)
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Skip whitespace
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Scan ASCII identifier token `[A-Za-z_][A-Za-z0-9_]*`
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let tok = &bytes[start..i];
            if tok.eq_ignore_ascii_case(b"SEARCH_TEXT")
                || tok.eq_ignore_ascii_case(b"ANY_ATTR_CONTAINS")
                || tok.eq_ignore_ascii_case(b"ILIKE")
                || (tok.len() >= b"POSITIONCASEINSENSITIVE".len()
                    && tok[..b"POSITIONCASEINSENSITIVE".len()]
                        .eq_ignore_ascii_case(b"POSITIONCASEINSENSITIVE"))
            {
                return true;
            }
            continue;
        }
        i += 1;
    }
    false
}

/// Classify a SQL statement into [`QueryLane::Heavy`] or [`QueryLane::Fast`].
#[inline]
pub fn classify_query_lane(sql: &str) -> QueryLane {
    if is_heavy_fulltext_or_scan_query(sql) {
        QueryLane::Heavy
    } else {
        QueryLane::Fast
    }
}

/// Two-lane Mutex + Condvar per-shard concurrent query governor that bounds total simultaneous
/// read SQL executions (`max_concurrent`) AND caps heavy scan/fulltext queries (`max_heavy`),
/// reserving `max_concurrent - max_heavy` fast-lane slots so heavy bursts can never starve
/// fast queries, while keeping `/health`, `/metrics`, and ingest endpoints completely unblocked.
#[derive(Debug)]
pub struct QueryConcurrencyGovernor {
    max_concurrent: usize,
    max_heavy: usize,
    state: Mutex<GovernorState>,
    fast_cvar: Condvar,
    heavy_cvar: Condvar,
    fast_acquired_total: AtomicU64,
    heavy_acquired_total: AtomicU64,
    fast_rejected_total: AtomicU64,
    heavy_rejected_total: AtomicU64,
}

/// RAII permit acquired from a [`QueryConcurrencyGovernor`]. Automatically releases its lane
/// slot and wakes waiting queries on drop (including on error or panic unwind).
#[derive(Debug)]
pub struct QueryPermit<'a> {
    gov: &'a QueryConcurrencyGovernor,
    lane: QueryLane,
}

impl QueryPermit<'_> {
    #[inline]
    pub fn lane(&self) -> QueryLane {
        self.lane
    }
}

impl Drop for QueryPermit<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .gov
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match self.lane {
            QueryLane::Fast => {
                guard.fast_active = guard.fast_active.saturating_sub(1);
            }
            QueryLane::Heavy => {
                guard.heavy_active = guard.heavy_active.saturating_sub(1);
            }
        }
        if guard.fast_waiting > 0 {
            self.gov.fast_cvar.notify_one();
        }
        if guard.heavy_waiting > 0 && guard.heavy_active < self.gov.max_heavy {
            self.gov.heavy_cvar.notify_one();
        }
    }
}

/// Compute the default per-shard concurrent query cap (`(available_parallelism * 2).max(16)`).
pub fn default_max_concurrent_queries() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().saturating_mul(2).max(16))
        .unwrap_or(16)
}

impl QueryConcurrencyGovernor {
    /// Create a two-lane governor with explicit total cap and default heavy cap (`min(4, max_concurrent)`).
    pub fn new(max_concurrent: usize) -> Self {
        let max_c = max_concurrent.max(1);
        let max_h = DEFAULT_MAX_HEAVY_CONCURRENT_QUERIES.min(max_c).max(1);
        Self::with_lanes(max_c, max_h)
    }

    /// Create a two-lane governor with explicit total concurrency cap and heavy-lane cap
    /// (`max_heavy` is clamped to `1..=max_concurrent`).
    pub fn with_lanes(max_concurrent: usize, max_heavy: usize) -> Self {
        let max_c = max_concurrent.max(1);
        let max_h = max_heavy.clamp(1, max_c);
        Self {
            max_concurrent: max_c,
            max_heavy: max_h,
            state: Mutex::new(GovernorState::default()),
            fast_cvar: Condvar::new(),
            heavy_cvar: Condvar::new(),
            fast_acquired_total: AtomicU64::new(0),
            heavy_acquired_total: AtomicU64::new(0),
            fast_rejected_total: AtomicU64::new(0),
            heavy_rejected_total: AtomicU64::new(0),
        }
    }

    /// Initialize from `TRAJECTDB_MAX_CONCURRENT_QUERIES` and `TRAJECTDB_MAX_HEAVY_CONCURRENT_QUERIES`,
    /// falling back to `(available_parallelism * 2).max(16)` and `4` (clamped to `<= max_concurrent`).
    pub fn from_env() -> Self {
        let max_q = std::env::var(ENV_MAX_CONCURRENT_QUERIES)
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or_else(default_max_concurrent_queries);
        let max_h = std::env::var(ENV_MAX_HEAVY_CONCURRENT_QUERIES)
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_MAX_HEAVY_CONCURRENT_QUERIES);
        Self::with_lanes(max_q, max_h)
    }

    #[inline]
    pub fn max_concurrent(&self) -> usize {
        self.max_concurrent
    }

    #[inline]
    pub fn max_heavy_concurrent(&self) -> usize {
        self.max_heavy
    }

    /// Number of fast-lane slots strictly guaranteed free even when the heavy lane is 100% saturated.
    #[inline]
    pub fn reserved_fast_slots(&self) -> usize {
        self.max_concurrent.saturating_sub(self.max_heavy)
    }

    #[inline]
    pub fn active(&self) -> usize {
        let g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        g.fast_active + g.heavy_active
    }

    #[inline]
    pub fn fast_active(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .fast_active
    }

    #[inline]
    pub fn heavy_active(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .heavy_active
    }

    #[inline]
    pub fn waiting(&self) -> usize {
        let g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        g.fast_waiting + g.heavy_waiting
    }

    #[inline]
    pub fn fast_waiting(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .fast_waiting
    }

    #[inline]
    pub fn heavy_waiting(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .heavy_waiting
    }

    pub fn snapshot(&self) -> QueryGovernorSnapshot {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let fast_acq = self.fast_acquired_total.load(AtomicOrdering::Relaxed);
        let heavy_acq = self.heavy_acquired_total.load(AtomicOrdering::Relaxed);
        let fast_rej = self.fast_rejected_total.load(AtomicOrdering::Relaxed);
        let heavy_rej = self.heavy_rejected_total.load(AtomicOrdering::Relaxed);
        QueryGovernorSnapshot {
            max_concurrent: self.max_concurrent,
            max_heavy_concurrent: self.max_heavy,
            active: guard.fast_active + guard.heavy_active,
            fast_active: guard.fast_active,
            heavy_active: guard.heavy_active,
            waiting: guard.fast_waiting + guard.heavy_waiting,
            fast_waiting: guard.fast_waiting,
            heavy_waiting: guard.heavy_waiting,
            acquired_total: fast_acq.saturating_add(heavy_acq),
            fast_acquired_total: fast_acq,
            heavy_acquired_total: heavy_acq,
            rejected_total: fast_rej.saturating_add(heavy_rej),
            fast_rejected_total: fast_rej,
            heavy_rejected_total: heavy_rej,
        }
    }

    #[inline]
    fn can_acquire(&self, state: &GovernorState, lane: QueryLane) -> bool {
        let total = state.fast_active + state.heavy_active;
        match lane {
            QueryLane::Fast => total < self.max_concurrent,
            QueryLane::Heavy => {
                total < self.max_concurrent && state.heavy_active < self.max_heavy
            }
        }
    }

    #[inline]
    fn record_acquired(&self, state: &mut GovernorState, lane: QueryLane) -> QueryPermit<'_> {
        match lane {
            QueryLane::Fast => {
                state.fast_active += 1;
                self.fast_acquired_total
                    .fetch_add(1, AtomicOrdering::Relaxed);
            }
            QueryLane::Heavy => {
                state.heavy_active += 1;
                self.heavy_acquired_total
                    .fetch_add(1, AtomicOrdering::Relaxed);
            }
        }
        QueryPermit { gov: self, lane }
    }

    #[inline]
    fn record_rejected(&self, lane: QueryLane) {
        match lane {
            QueryLane::Fast => {
                self.fast_rejected_total
                    .fetch_add(1, AtomicOrdering::Relaxed);
            }
            QueryLane::Heavy => {
                self.heavy_rejected_total
                    .fetch_add(1, AtomicOrdering::Relaxed);
            }
        }
    }

    /// Non-blocking permit acquisition on the fast lane.
    pub fn try_acquire(&self) -> Option<QueryPermit<'_>> {
        self.try_acquire_lane(QueryLane::Fast)
    }

    /// Non-blocking permit acquisition on an explicit [`QueryLane`].
    pub fn try_acquire_lane(&self, lane: QueryLane) -> Option<QueryPermit<'_>> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if self.can_acquire(&guard, lane) {
            Some(self.record_acquired(&mut guard, lane))
        } else {
            None
        }
    }

    /// Non-blocking permit acquisition automatically classified from `sql`.
    pub fn try_acquire_for_sql(&self, sql: &str) -> Option<QueryPermit<'_>> {
        self.try_acquire_lane(classify_query_lane(sql))
    }

    /// Acquire an RAII permit on the fast lane, waiting up to `timeout` if saturated.
    pub fn acquire_timeout(&self, timeout: Duration) -> Option<QueryPermit<'_>> {
        self.acquire_lane_timeout(QueryLane::Fast, timeout)
    }

    /// Acquire an RAII permit automatically classified from `sql`, waiting up to `timeout`.
    pub fn acquire_for_sql_timeout(&self, sql: &str, timeout: Duration) -> Option<QueryPermit<'_>> {
        self.acquire_lane_timeout(classify_query_lane(sql), timeout)
    }

    /// Acquire an RAII query permit on `lane`, waiting up to `timeout` on the lane's condvar if
    /// saturated. Returns `None` (and increments the lane's `rejected_total`) past `timeout`.
    pub fn acquire_lane_timeout(
        &self,
        lane: QueryLane,
        timeout: Duration,
    ) -> Option<QueryPermit<'_>> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if self.can_acquire(&guard, lane) {
            return Some(self.record_acquired(&mut guard, lane));
        }
        if timeout.is_zero() {
            self.record_rejected(lane);
            return None;
        }
        let deadline = Instant::now() + timeout;
        let cvar = match lane {
            QueryLane::Fast => {
                guard.fast_waiting += 1;
                &self.fast_cvar
            }
            QueryLane::Heavy => {
                guard.heavy_waiting += 1;
                &self.heavy_cvar
            }
        };
        while !self.can_acquire(&guard, lane) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            let (next_guard, wait_res) = cvar
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|p| p.into_inner());
            guard = next_guard;
            if self.can_acquire(&guard, lane) {
                break;
            }
            if wait_res.timed_out() && Instant::now() >= deadline {
                break;
            }
        }
        match lane {
            QueryLane::Fast => {
                guard.fast_waiting = guard.fast_waiting.saturating_sub(1);
            }
            QueryLane::Heavy => {
                guard.heavy_waiting = guard.heavy_waiting.saturating_sub(1);
            }
        }
        if self.can_acquire(&guard, lane) {
            Some(self.record_acquired(&mut guard, lane))
        } else {
            self.record_rejected(lane);
            None
        }
    }

    /// Render Prometheus text-format metrics for both fast and heavy lanes.
    pub fn prometheus_metrics(&self) -> String {
        let s = self.snapshot();
        format!(
            "# HELP trajectdb_query_governor_max_concurrent Maximum total concurrent read SQL queries permitted per shard\n\
             # TYPE trajectdb_query_governor_max_concurrent gauge\n\
             trajectdb_query_governor_max_concurrent {}\n\
             # HELP trajectdb_query_governor_max_heavy_concurrent Maximum concurrent heavy scan/fulltext queries permitted per shard\n\
             # TYPE trajectdb_query_governor_max_heavy_concurrent gauge\n\
             trajectdb_query_governor_max_heavy_concurrent {}\n\
             # HELP trajectdb_query_governor_active Currently executing governed SQL queries (fast + heavy)\n\
             # TYPE trajectdb_query_governor_active gauge\n\
             trajectdb_query_governor_active {}\n\
             # HELP trajectdb_query_governor_fast_active Currently executing fast-lane SQL queries\n\
             # TYPE trajectdb_query_governor_fast_active gauge\n\
             trajectdb_query_governor_fast_active {}\n\
             # HELP trajectdb_query_governor_heavy_active Currently executing heavy-lane scan/fulltext queries\n\
             # TYPE trajectdb_query_governor_heavy_active gauge\n\
             trajectdb_query_governor_heavy_active {}\n\
             # HELP trajectdb_query_governor_waiting Queries currently queued waiting for a concurrency permit (fast + heavy)\n\
             # TYPE trajectdb_query_governor_waiting gauge\n\
             trajectdb_query_governor_waiting {}\n\
             # HELP trajectdb_query_governor_fast_waiting Fast-lane queries currently queued waiting for a permit\n\
             # TYPE trajectdb_query_governor_fast_waiting gauge\n\
             trajectdb_query_governor_fast_waiting {}\n\
             # HELP trajectdb_query_governor_heavy_waiting Heavy-lane queries currently queued waiting for a permit\n\
             # TYPE trajectdb_query_governor_heavy_waiting gauge\n\
             trajectdb_query_governor_heavy_waiting {}\n\
             # HELP trajectdb_query_governor_acquired_total Total query concurrency permits granted (fast + heavy)\n\
             # TYPE trajectdb_query_governor_acquired_total counter\n\
             trajectdb_query_governor_acquired_total {}\n\
             # HELP trajectdb_query_governor_fast_acquired_total Total fast-lane query permits granted\n\
             # TYPE trajectdb_query_governor_fast_acquired_total counter\n\
             trajectdb_query_governor_fast_acquired_total {}\n\
             # HELP trajectdb_query_governor_heavy_acquired_total Total heavy-lane query permits granted\n\
             # TYPE trajectdb_query_governor_heavy_acquired_total counter\n\
             trajectdb_query_governor_heavy_acquired_total {}\n\
             # HELP trajectdb_query_governor_rejected_total Total queries rejected due to concurrency governor timeout (fast + heavy)\n\
             # TYPE trajectdb_query_governor_rejected_total counter\n\
             trajectdb_query_governor_rejected_total {}\n\
             # HELP trajectdb_query_governor_fast_rejected_total Total fast-lane queries rejected due to concurrency timeout\n\
             # TYPE trajectdb_query_governor_fast_rejected_total counter\n\
             trajectdb_query_governor_fast_rejected_total {}\n\
             # HELP trajectdb_query_governor_heavy_rejected_total Total heavy-lane queries rejected due to concurrency timeout\n\
             # TYPE trajectdb_query_governor_heavy_rejected_total counter\n\
             trajectdb_query_governor_heavy_rejected_total {}\n",
            s.max_concurrent,
            s.max_heavy_concurrent,
            s.active,
            s.fast_active,
            s.heavy_active,
            s.waiting,
            s.fast_waiting,
            s.heavy_waiting,
            s.acquired_total,
            s.fast_acquired_total,
            s.heavy_acquired_total,
            s.rejected_total,
            s.fast_rejected_total,
            s.heavy_rejected_total,
        )
    }
}

/// Process-wide per-shard two-lane [`QueryConcurrencyGovernor`] initialized lazily from
/// `TRAJECTDB_MAX_CONCURRENT_QUERIES` and `TRAJECTDB_MAX_HEAVY_CONCURRENT_QUERIES`.
pub fn global_query_governor() -> &'static QueryConcurrencyGovernor {
    static GLOBAL_GOV: OnceLock<QueryConcurrencyGovernor> = OnceLock::new();
    GLOBAL_GOV.get_or_init(QueryConcurrencyGovernor::from_env)
}
