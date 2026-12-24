pub(crate) mod ch_http_format;
pub mod clickhouse_tcp;
pub mod grpc;
pub mod http;
pub mod pgwire;
pub mod route_fence;
pub mod routes;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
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
    /// Fast dashboard/trace/span/eval/session/user queries as well as `TRAJECTORY`
    /// and `HYBRID SEARCH` queries (always guaranteed reserved fast slots).
    Fast,
    /// Heavy fulltext/payload scan queries (`SEARCH_TEXT`, `positionCaseInsensitive[UTF8]`,
    /// `ANY_ATTR_CONTAINS`, `ILIKE`, `SIMILAR_TO`), bounded at `max_heavy_concurrent` so bursts can
    /// never head-of-line block fast queries.
    Heavy,
}

/// Environment variable setting a node-wide cap on queries waiting for a permit, over every
/// protocol and wait class (`0` or unset: no cap).
pub const ENV_MAX_WAITING_QUERIES: &str = "TRAJECTDB_MAX_WAITING_QUERIES";

/// A fixed-size worker pool whose threads wait for query permits. Each pool keeps its own
/// active and waiting counts, so one pool's waiters never use up another pool's share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerPool {
    /// The HTTP worker pool (`--workers`).
    Http,
    /// The gRPC worker pool that serves OTLP/gRPC and Arrow Flight SQL.
    Grpc,
}

impl WorkerPool {
    const COUNT: usize = 2;

    #[inline]
    fn index(self) -> usize {
        match self {
            WorkerPool::Http => 0,
            WorkerPool::Grpc => 1,
        }
    }
}

/// How the calling thread is accounted while it waits for a query permit. Set once per thread
/// with [`set_thread_wait_class`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitClass {
    /// Internal callers and threads that set no class: a query waits only while its lane has
    /// fewer waiters than its permit limit.
    Unclassified,
    /// A worker of a fixed-size pool that serves many connections. A waiting worker serves no
    /// one else, so the lane waiter limit applies and, in addition, at most half of the pool
    /// (rounded down) may hold or wait for permits at once. The rest of the pool stays free
    /// for health checks, ingest and other requests.
    BoundedPool {
        /// The pool the worker belongs to.
        pool: WorkerPool,
        /// The number of workers in the pool.
        size: usize,
    },
    /// A thread that serves exactly one client connection (PostgreSQL wire, ClickHouse native
    /// TCP). Waiting blocks only that client, so the query waits up to its full timeout with no
    /// waiter limit other than `TRAJECTDB_MAX_WAITING_QUERIES`, and honours cancellation.
    PerConnection,
}

/// Thread-local caller tenant and optional agent-run identifier propagated into
/// [`QueryConcurrencyGovernor`] and `CtHeavyScanGate` for two-level fair scheduling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryTenantContext {
    pub tenant: String,
    pub run_id: Option<String>,
}

/// Evidence-based scan cost estimate derived from segment/table metadata for lane promotion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryCostHint {
    pub estimated_rows: u64,
    pub estimated_bytes: u64,
}

/// Default evidence thresholds promoting a query to [`QueryLane::Heavy`] even without scan keywords.
pub const DEFAULT_HEAVY_COST_ROWS_THRESHOLD: u64 = 100_000;
pub const DEFAULT_HEAVY_COST_BYTES_THRESHOLD: u64 = 32 * 1024 * 1024;

/// Hard upper bound on historical per-tenant service entries retained in [`QueryConcurrencyGovernor`].
pub const MAX_TRACKED_TENANT_SERVICE_ENTRIES: usize = 4_096;
/// Hard upper bound on historical per-(tenant, run) service entries retained across all tenants.
pub const MAX_TRACKED_RUN_SERVICE_ENTRIES: usize = 4_096;
/// Hard upper bound on historical run entries retained for a single tenant so one caller cannot
/// evict another tenant's run-fairness history.
pub const MAX_TRACKED_RUNS_PER_TENANT: usize = 64;

const MAX_TENANT_LABEL_BYTES: usize = 128;
const MAX_RUN_ID_BYTES: usize = 128;
/// Sliding-window cap on accumulated service debit (2 s) so historical bursts cannot impose an
/// unbounded penalty.
const MAX_SERVICE_DEBIT_US: u64 = 2_000_000;
/// Periodic halving interval for idle/historical service debits.
const SERVICE_DECAY_INTERVAL: Duration = Duration::from_secs(5);
/// Grace window before wait-time aging begins, preserving short-timescale fairness ordering across
/// concurrent tenants and runs while preventing long-wait starvation.
const WAITER_AGING_GRACE: Duration = Duration::from_millis(200);
/// Wait-time aging factor: after [`WAITER_AGING_GRACE`], each 1 us waited offsets 4 us of recent
/// service debit, so even a tenant at [`MAX_SERVICE_DEBIT_US`] ages down to 0 within 700 ms.
const WAITER_AGING_MULTIPLIER: u64 = 4;
/// Periodic wakeup cadence for queued waiters so cooperative cancellation and wait-time aging both
/// re-evaluate promptly.
const FAIR_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Compact fixed-size key for a tenant in [`GovernorState`] (avoids heap Strings and hash clones
/// under the governor lock).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TenantKey(u128);

#[inline]
fn hash_tenant_bytes(bytes: &[u8]) -> TenantKey {
    let h = crate::crypto::blake3::hash(bytes);
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&h[..16]);
    TenantKey(u128::from_le_bytes(raw))
}

#[inline]
fn tenant_key_for(tenant: Option<&str>) -> TenantKey {
    match tenant {
        Some(t) if !t.is_empty() => hash_tenant_bytes(t.as_bytes()),
        // Track unattributed callers in a real bucket rather than giving them a privileged (0, 0)
        // priority rank ahead of authenticated tenants.
        _ => hash_tenant_bytes(b"\0unattributed"),
    }
}

#[inline]
fn run_hash_for(tenant: TenantKey, run_id: &str) -> u64 {
    let mut hasher = crate::crypto::blake3::Blake3Hasher::new();
    hasher.update(&tenant.0.to_le_bytes());
    hasher.update(b"\0");
    hasher.update(run_id.as_bytes());
    let h = hasher.finalize();
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&h[..8]);
    u64::from_le_bytes(raw)
}

#[inline]
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[inline]
fn exempt_governor_for_replicated_apply() -> bool {
    crate::engine::in_replicated_apply()
        || crate::cluster::multi_raft::current_raft_apply_entry().is_some()
}

#[derive(Debug, Clone, Copy, Default)]
struct ServiceEntry {
    service_us: u64,
    last_touch_seq: u64,
}

#[derive(Debug, Clone)]
struct WaiterEntry {
    id: u64,
    tenant: TenantKey,
    run_hash: Option<u64>,
    class: WaitClass,
    reserve_pool_headroom: bool,
    enqueued_at: Instant,
}

#[derive(Debug, Default)]
struct GovernorState {
    fast_active: usize,
    heavy_active: usize,
    fast_waiting: usize,
    heavy_waiting: usize,
    pool_active: [usize; WorkerPool::COUNT],
    pool_waiting: [usize; WorkerPool::COUNT],
    tenant_active: HashMap<TenantKey, usize>,
    tenant_run_active: HashMap<(TenantKey, u64), usize>,
    tenant_waiting: HashMap<TenantKey, usize>,
    tenant_service: HashMap<TenantKey, ServiceEntry>,
    tenant_run_service: HashMap<TenantKey, HashMap<u64, ServiceEntry>>,
    run_service_total_entries: usize,
    service_touch_seq: u64,
    last_decay_at: Option<Instant>,
    next_waiter_id: u64,
    fast_waiters: Vec<WaiterEntry>,
    heavy_waiters: Vec<WaiterEntry>,
}

impl GovernorState {
    fn maybe_decay_service(&mut self, now: Instant) {
        let Some(last) = self.last_decay_at else {
            self.last_decay_at = Some(now);
            return;
        };
        let elapsed = now.saturating_duration_since(last);
        if elapsed < SERVICE_DECAY_INTERVAL {
            return;
        }
        let shifts = (elapsed.as_secs() / SERVICE_DECAY_INTERVAL.as_secs()).min(63) as u32;
        if shifts >= 21 {
            // 2^21 > MAX_SERVICE_DEBIT_US: all historical entries decay to zero.
            self.tenant_service.clear();
            self.tenant_run_service.clear();
            self.run_service_total_entries = 0;
        } else {
            for e in self.tenant_service.values_mut() {
                e.service_us >>= shifts;
            }
            self.tenant_service.retain(|_, e| e.service_us > 0);
            let mut total = 0usize;
            self.tenant_run_service.retain(|_, runs| {
                for e in runs.values_mut() {
                    e.service_us >>= shifts;
                }
                runs.retain(|_, e| e.service_us > 0);
                total += runs.len();
                !runs.is_empty()
            });
            self.run_service_total_entries = total;
        }
        self.last_decay_at = Some(now);
    }

    fn record_tenant_service(&mut self, tenant: TenantKey, add_us: u64) {
        self.service_touch_seq = self.service_touch_seq.wrapping_add(1);
        let seq = self.service_touch_seq;
        if let Some(entry) = self.tenant_service.get_mut(&tenant) {
            entry.service_us = entry
                .service_us
                .saturating_add(add_us)
                .min(MAX_SERVICE_DEBIT_US);
            entry.last_touch_seq = seq;
            return;
        }
        if self.tenant_service.len() >= MAX_TRACKED_TENANT_SERVICE_ENTRIES {
            self.tenant_service.retain(|_, e| e.service_us > 0);
        }
        if self.tenant_service.len() >= MAX_TRACKED_TENANT_SERVICE_ENTRIES {
            let evict_count = (MAX_TRACKED_TENANT_SERVICE_ENTRIES / 8).max(1);
            let mut seqs: Vec<u64> = self
                .tenant_service
                .values()
                .map(|e| e.last_touch_seq)
                .collect();
            let kth = evict_count.min(seqs.len().saturating_sub(1));
            let (_, cutoff_ref, _) = seqs.select_nth_unstable(kth);
            let cutoff = *cutoff_ref;
            self.tenant_service.retain(|_, e| e.last_touch_seq > cutoff);
            if self.tenant_service.len() >= MAX_TRACKED_TENANT_SERVICE_ENTRIES
                && let Some(&oldest_key) = self
                    .tenant_service
                    .iter()
                    .min_by_key(|(_, e)| e.last_touch_seq)
                    .map(|(k, _)| k)
            {
                self.tenant_service.remove(&oldest_key);
            }
        }
        self.tenant_service.insert(
            tenant,
            ServiceEntry {
                service_us: add_us.min(MAX_SERVICE_DEBIT_US),
                last_touch_seq: seq,
            },
        );
    }

    fn record_run_service(&mut self, tenant: TenantKey, run_hash: u64, add_us: u64) {
        self.service_touch_seq = self.service_touch_seq.wrapping_add(1);
        let seq = self.service_touch_seq;
        if let Some(runs) = self.tenant_run_service.get_mut(&tenant)
            && let Some(entry) = runs.get_mut(&run_hash)
        {
            entry.service_us = entry
                .service_us
                .saturating_add(add_us)
                .min(MAX_SERVICE_DEBIT_US);
            entry.last_touch_seq = seq;
            return;
        }

        // Enforce per-tenant run cap first so one tenant cannot evict other tenants' run history.
        if let Some(runs) = self.tenant_run_service.get_mut(&tenant)
            && runs.len() >= MAX_TRACKED_RUNS_PER_TENANT
        {
            if let Some(&oldest_run) = runs
                .iter()
                .min_by_key(|(_, e)| e.last_touch_seq)
                .map(|(k, _)| k)
            {
                runs.remove(&oldest_run);
                self.run_service_total_entries = self.run_service_total_entries.saturating_sub(1);
            }
            runs.insert(
                run_hash,
                ServiceEntry {
                    service_us: add_us.min(MAX_SERVICE_DEBIT_US),
                    last_touch_seq: seq,
                },
            );
            self.run_service_total_entries += 1;
            return;
        }

        // Enforce global run-entry cap and outer tenant-map cap.
        let need_new_outer = !self.tenant_run_service.contains_key(&tenant);
        if self.run_service_total_entries >= MAX_TRACKED_RUN_SERVICE_ENTRIES
            || (need_new_outer
                && self.tenant_run_service.len() >= MAX_TRACKED_TENANT_SERVICE_ENTRIES)
        {
            let mut total = 0usize;
            self.tenant_run_service.retain(|_, runs| {
                runs.retain(|_, e| e.service_us > 0);
                total += runs.len();
                !runs.is_empty()
            });
            self.run_service_total_entries = total;
        }
        if self.run_service_total_entries >= MAX_TRACKED_RUN_SERVICE_ENTRIES
            || (need_new_outer
                && self.tenant_run_service.len() >= MAX_TRACKED_TENANT_SERVICE_ENTRIES)
        {
            let target_entries =
                MAX_TRACKED_RUN_SERVICE_ENTRIES - (MAX_TRACKED_RUN_SERVICE_ENTRIES / 8).max(1);
            let target_tenants =
                MAX_TRACKED_TENANT_SERVICE_ENTRIES - (MAX_TRACKED_TENANT_SERVICE_ENTRIES / 8).max(1);
            let mut buckets: Vec<(u64, TenantKey)> = self
                .tenant_run_service
                .iter()
                .map(|(&tk, runs)| {
                    let newest = runs
                        .values()
                        .map(|e| e.last_touch_seq)
                        .max()
                        .unwrap_or(0);
                    (newest, tk)
                })
                .collect();
            buckets.sort_unstable_by_key(|(newest, _)| *newest);
            for (_, victim_tk) in buckets {
                if self.run_service_total_entries <= target_entries
                    && self.tenant_run_service.len() <= target_tenants
                {
                    break;
                }
                if victim_tk == tenant && self.tenant_run_service.len() > 1 {
                    continue;
                }
                if let Some(removed) = self.tenant_run_service.remove(&victim_tk) {
                    self.run_service_total_entries =
                        self.run_service_total_entries.saturating_sub(removed.len());
                }
            }
        }

        let runs = self.tenant_run_service.entry(tenant).or_default();
        if runs
            .insert(
                run_hash,
                ServiceEntry {
                    service_us: add_us.min(MAX_SERVICE_DEBIT_US),
                    last_touch_seq: seq,
                },
            )
            .is_none()
        {
            self.run_service_total_entries += 1;
        }
    }
}

thread_local! {
    static WAIT_CLASS: std::cell::Cell<WaitClass> =
        const { std::cell::Cell::new(WaitClass::Unclassified) };
    static CURRENT_QUERY_TENANT: std::cell::RefCell<Option<QueryTenantContext>> =
        const { std::cell::RefCell::new(None) };
}

/// RAII scope binding the current thread's tenant and optional agent-run ID for fair scheduling.
pub struct QueryTenantGuard {
    prev: Option<QueryTenantContext>,
}

impl QueryTenantGuard {
    /// Enter a tenant (and optional agent-run) scheduling scope on the current thread.
    /// Both values are trimmed and bounded in length so arbitrary headers cannot bloat thread state.
    pub fn enter(tenant: impl Into<String>, run_id: Option<String>) -> Self {
        let t = tenant.into();
        let norm_t = truncate_utf8_bytes(t.trim(), MAX_TENANT_LABEL_BYTES).to_string();
        let norm_r = run_id
            .as_deref()
            .map(|r| truncate_utf8_bytes(r.trim(), MAX_RUN_ID_BYTES))
            .filter(|r| !r.is_empty())
            .map(str::to_string);
        let next = (!norm_t.is_empty()).then_some(QueryTenantContext {
            tenant: norm_t,
            run_id: norm_r,
        });
        let prev = CURRENT_QUERY_TENANT.with(|c| c.replace(next));
        Self { prev }
    }
}

impl Drop for QueryTenantGuard {
    fn drop(&mut self) {
        CURRENT_QUERY_TENANT.with(|c| c.replace(self.prev.take()));
    }
}

/// Current thread's bound tenant label, if any.
pub fn current_query_tenant() -> Option<String> {
    CURRENT_QUERY_TENANT.with(|c| c.borrow().as_ref().map(|ctx| ctx.tenant.clone()))
}

/// Current thread's bound `(tenant, run_id)` context, if any.
pub fn current_query_tenant_context() -> Option<QueryTenantContext> {
    CURRENT_QUERY_TENANT.with(|c| c.borrow().clone())
}

/// Set how the current thread is accounted while it waits for a query permit. Server threads
/// call this once before they serve requests: HTTP and gRPC workers set
/// [`WaitClass::BoundedPool`], PostgreSQL wire and ClickHouse native TCP connection threads set
/// [`WaitClass::PerConnection`].
pub fn set_thread_wait_class(class: WaitClass) {
    WAIT_CLASS.set(class);
}

/// The wait class of the current thread (see [`set_thread_wait_class`]).
pub fn thread_wait_class() -> WaitClass {
    WAIT_CLASS.get()
}

/// Record the HTTP worker pool size on an HTTP worker thread, so [`QueryConcurrencyGovernor`]
/// keeps at least half of the HTTP pool free of query waits. `0` clears the class.
pub(crate) fn set_http_worker_pool_size(workers: usize) {
    set_thread_wait_class(if workers == 0 {
        WaitClass::Unclassified
    } else {
        WaitClass::BoundedPool {
            pool: WorkerPool::Http,
            size: workers,
        }
    });
}

/// The pool a thread of class `class` is counted in, if any.
#[inline]
fn wait_class_pool(class: WaitClass) -> Option<WorkerPool> {
    match class {
        WaitClass::BoundedPool { pool, .. } => Some(pool),
        WaitClass::Unclassified | WaitClass::PerConnection => None,
    }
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
    pub active_tenants: usize,
    pub acquired_total: u64,
    pub fast_acquired_total: u64,
    pub heavy_acquired_total: u64,
    pub rejected_total: u64,
    pub fast_rejected_total: u64,
    pub heavy_rejected_total: u64,
    pub tenant_fairness_rejected_total: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QueryAdmissionClass {
    lane: QueryLane,
    /// True only for array/lambda/range/regex-scan queries whose execution can occupy bounded
    /// worker threads for extended CPU/memory bursts; reserves one worker on bounded pools so
    /// health probes, cancellation requests, and fast queries remain responsive.
    reserve_pool_headroom: bool,
}

/// Zero-allocation single-pass SQL classifier assigning a query's execution lane and whether it
/// reserves one bounded-pool worker as headroom.
///
/// Fulltext/payload scan tokens (`SEARCH_TEXT`, `POSITIONCASEINSENSITIVE[UTF8]`,
/// `ANY_ATTR_CONTAINS`, `ILIKE`, `SIMILAR_TO`) route to [`QueryLane::Heavy`] without reserving
/// extra bounded-pool headroom beyond `max_heavy`. Array/lambda/range/regex-scan queries route to
/// [`QueryLane::Heavy`] and reserve one worker on [`WaitClass::BoundedPool`] pools of size `>= 2`.
fn classify_query_admission(sql: &str) -> QueryAdmissionClass {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut paren_depth = 0usize;
    let mut is_heavy = false;
    let mut has_where = false;
    let mut in_where_clause = false;
    let mut has_where_and = false;
    let mut has_group_by = false;
    let mut has_having = false;
    let mut prev_was_group = false;
    let mut prev_was_not = false;
    let mut expect_like_pattern = false;
    let mut has_leading_wildcard_like = false;
    let mut has_not_like = false;
    let mut in_group_by_clause = false;
    let mut group_by_commas = 0usize;
    let mut expect_limit_num = false;
    let mut limit_val: Option<u64> = None;

    while i < len {
        let b = bytes[i];
        // Skip whitespace without resetting pending two-token clauses (`GROUP BY`, `NOT LIKE`,
        // `LIKE '%...'`, `LIMIT N`).
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Skip single-quoted SQL string literals (handling `''` and `\'` escapes)
        if b == b'\'' {
            if expect_like_pattern {
                if i + 1 < len && (bytes[i + 1] == b'%' || bytes[i + 1] == b'_') {
                    has_leading_wildcard_like = true;
                }
                expect_like_pattern = false;
            }
            prev_was_group = false;
            prev_was_not = false;
            expect_limit_num = false;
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
        if b == b'(' {
            paren_depth += 1;
            prev_was_group = false;
            prev_was_not = false;
            expect_like_pattern = false;
            expect_limit_num = false;
            i += 1;
            continue;
        }
        if b == b')' {
            paren_depth = paren_depth.saturating_sub(1);
            prev_was_group = false;
            prev_was_not = false;
            expect_like_pattern = false;
            expect_limit_num = false;
            i += 1;
            continue;
        }
        if b == b',' {
            if in_group_by_clause && paren_depth == 0 {
                group_by_commas = group_by_commas.saturating_add(1);
            }
            prev_was_group = false;
            prev_was_not = false;
            expect_like_pattern = false;
            expect_limit_num = false;
            i += 1;
            continue;
        }
        if b == b';' {
            in_where_clause = false;
            in_group_by_clause = false;
            prev_was_group = false;
            prev_was_not = false;
            expect_like_pattern = false;
            expect_limit_num = false;
            i += 1;
            continue;
        }
        // Classify ClickHouse lambda arrows (`x -> expr` / `(x, y) -> expr`, always inside a
        // function call's parentheses) as heavy, WITHOUT misclassifying JSON field extraction
        // (`attributes->'key'`, `attributes->>'key'`, `doc -> 'a' -> 'b'`, or top-level `col->k`).
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'>' {
            prev_was_group = false;
            prev_was_not = false;
            expect_like_pattern = false;
            expect_limit_num = false;
            if i + 2 < len && bytes[i + 2] == b'>' {
                i += 3;
                continue;
            }
            i += 2;
            let mut k = i;
            while k < len && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            let is_json_key = k < len && (bytes[k] == b'\'' || bytes[k] == b'"');
            if paren_depth > 0 && !is_json_key {
                return QueryAdmissionClass {
                    lane: QueryLane::Heavy,
                    reserve_pool_headroom: true,
                };
            }
            continue;
        }
        if expect_limit_num && b.is_ascii_digit() {
            let start = i;
            while i < len && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if let Ok(s) = std::str::from_utf8(&bytes[start..i])
                && let Ok(n) = s.parse::<u64>()
            {
                limit_val = Some(limit_val.map_or(n, |cur| cur.min(n)));
            }
            expect_limit_num = false;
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
            let was_group = prev_was_group;
            let was_not = prev_was_not;
            prev_was_group = false;
            prev_was_not = false;
            expect_like_pattern = false;
            expect_limit_num = false;

            if tok.eq_ignore_ascii_case(b"WHERE") && paren_depth == 0 {
                has_where = true;
                in_where_clause = true;
            } else if tok.eq_ignore_ascii_case(b"AND") && in_where_clause && paren_depth == 0 {
                has_where_and = true;
            } else if tok.eq_ignore_ascii_case(b"NOT") {
                prev_was_not = true;
            } else if tok.eq_ignore_ascii_case(b"LIKE") {
                if was_not {
                    has_not_like = true;
                }
                expect_like_pattern = true;
            } else if tok.eq_ignore_ascii_case(b"GROUP") && paren_depth == 0 {
                in_where_clause = false;
                prev_was_group = true;
            } else if was_group && tok.eq_ignore_ascii_case(b"BY") && paren_depth == 0 {
                has_group_by = true;
                in_group_by_clause = true;
            } else if tok.eq_ignore_ascii_case(b"HAVING") && paren_depth == 0 {
                has_having = true;
                in_where_clause = false;
                in_group_by_clause = false;
            } else if (tok.eq_ignore_ascii_case(b"ORDER")
                || tok.eq_ignore_ascii_case(b"LIMIT")
                || tok.eq_ignore_ascii_case(b"UNION")
                || tok.eq_ignore_ascii_case(b"SETTINGS")
                || tok.eq_ignore_ascii_case(b"FORMAT"))
                && paren_depth == 0
            {
                in_where_clause = false;
                in_group_by_clause = false;
                if tok.eq_ignore_ascii_case(b"LIMIT") {
                    expect_limit_num = true;
                }
            }

            let mut k = i;
            while k < len && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            let is_call = k < len && bytes[k] == b'(';
            if (is_call
                && (tok.eq_ignore_ascii_case(b"MATCH")
                    || tok.eq_ignore_ascii_case(b"REGEXP_LIKE")
                    || tok.eq_ignore_ascii_case(b"EXTRACTALL")
                    || tok.eq_ignore_ascii_case(b"COUNTMATCHES")))
                || tok.eq_ignore_ascii_case(b"RANGE")
                || tok.eq_ignore_ascii_case(b"MAPFILTER")
                || tok.eq_ignore_ascii_case(b"ARRAYJOIN")
                || tok.eq_ignore_ascii_case(b"ARRAY_JOIN")
                || tok.eq_ignore_ascii_case(b"ARRAYMAP")
                || tok.eq_ignore_ascii_case(b"ARRAYFILTER")
                || tok.eq_ignore_ascii_case(b"ARRAYFLATTEN")
                || tok.eq_ignore_ascii_case(b"ARRAYFOLD")
                || tok.eq_ignore_ascii_case(b"ARRAYSORT")
                || tok.eq_ignore_ascii_case(b"ARRAYREVERSESORT")
                || tok.eq_ignore_ascii_case(b"ARRAYSPLIT")
                || tok.eq_ignore_ascii_case(b"ARRAYZIP")
                || tok.eq_ignore_ascii_case(b"ARRAYSUM")
                || tok.eq_ignore_ascii_case(b"ARRAYCOUNT")
                || tok.eq_ignore_ascii_case(b"ARRAYEXISTS")
                || tok.eq_ignore_ascii_case(b"ARRAYALL")
                || tok.eq_ignore_ascii_case(b"ARRAYFIRST")
                || tok.eq_ignore_ascii_case(b"ARRAYFIRSTINDEX")
                || tok.eq_ignore_ascii_case(b"ARRAYLAST")
                || tok.eq_ignore_ascii_case(b"ARRAYLASTINDEX")
                || tok.eq_ignore_ascii_case(b"ARRAYMIN")
                || tok.eq_ignore_ascii_case(b"ARRAYMAX")
                || tok.eq_ignore_ascii_case(b"ARRAYAVG")
                || tok.eq_ignore_ascii_case(b"ARRAYREDUCE")
                || tok.eq_ignore_ascii_case(b"ARRAYCONCAT")
                || tok.eq_ignore_ascii_case(b"ARRAYDISTINCT")
                || tok.eq_ignore_ascii_case(b"ARRAYCOMPACT")
                || tok.eq_ignore_ascii_case(b"ARRAYSLICE")
                || tok.eq_ignore_ascii_case(b"ARRAYENUMERATE")
                || tok.eq_ignore_ascii_case(b"ARRAYSTRINGCONCAT")
            {
                return QueryAdmissionClass {
                    lane: QueryLane::Heavy,
                    reserve_pool_headroom: true,
                };
            }
            if tok.eq_ignore_ascii_case(b"SEARCH_TEXT")
                || tok.eq_ignore_ascii_case(b"SIMILAR_TO")
                || tok.eq_ignore_ascii_case(b"ANY_ATTR_CONTAINS")
                || tok.eq_ignore_ascii_case(b"ILIKE")
                || (tok.len() >= b"POSITIONCASEINSENSITIVE".len()
                    && tok[..b"POSITIONCASEINSENSITIVE".len()]
                        .eq_ignore_ascii_case(b"POSITIONCASEINSENSITIVE"))
            {
                // Keep scanning so a combined fulltext + array/lambda query still reserves
                // bounded-pool headroom.
                is_heavy = true;
            }
            continue;
        }
        prev_was_group = false;
        prev_was_not = false;
        expect_like_pattern = false;
        expect_limit_num = false;
        i += 1;
    }
    // Keep normal filtered/single-key/bounded dashboard GROUP BY and prefix/filtered/bounded LIKE
    // queries on the fast lane; isolate only genuinely unbounded full-table multi-key GROUP BY
    // (or unfiltered HAVING) and unfiltered unbounded leading-wildcard / NOT LIKE scans on Heavy.
    let unbounded = limit_val.is_none_or(|n| n > 1_000);
    if has_group_by && !has_where && unbounded && (group_by_commas >= 1 || has_having) {
        is_heavy = true;
    }
    if (has_leading_wildcard_like || has_not_like) && !has_where_and && unbounded {
        is_heavy = true;
    }
    QueryAdmissionClass {
        lane: if is_heavy {
            QueryLane::Heavy
        } else {
            QueryLane::Fast
        },
        reserve_pool_headroom: false,
    }
}

/// Classify a SQL statement using both lexical heuristics and optional segment/table scan cost
/// evidence (`estimated_rows` / `estimated_bytes`).
#[inline]
pub fn classify_query_lane_with_cost(sql: &str, cost: Option<QueryCostHint>) -> QueryLane {
    let base = classify_query_admission(sql).lane;
    if base == QueryLane::Heavy {
        return QueryLane::Heavy;
    }
    if let Some(c) = cost
        && (c.estimated_rows >= DEFAULT_HEAVY_COST_ROWS_THRESHOLD
            || c.estimated_bytes >= DEFAULT_HEAVY_COST_BYTES_THRESHOLD)
    {
        return QueryLane::Heavy;
    }
    QueryLane::Fast
}

/// Zero-allocation SQL classifier identifying heavy fulltext/payload scan queries that should
/// execute in the bounded heavy lane so they can never head-of-line block fast queries.
///
/// Matches fulltext/payload scans (`SEARCH_TEXT`, `POSITIONCASEINSENSITIVE[UTF8]`,
/// `ANY_ATTR_CONTAINS`, `ILIKE`, `SIMILAR_TO`) as well as array/lambda/range/regex-scan
/// expressions (case-insensitive, outside single-quoted SQL string literals, with identifier
/// boundaries). `TRAJECTORY` and `HYBRID SEARCH` remain on [`QueryLane::Fast`].
pub fn is_heavy_fulltext_or_scan_query(sql: &str) -> bool {
    classify_query_admission(sql).lane == QueryLane::Heavy
}

/// Classify a SQL statement into [`QueryLane::Heavy`] or [`QueryLane::Fast`].
#[inline]
pub fn classify_query_lane(sql: &str) -> QueryLane {
    classify_query_admission(sql).lane
}

/// Two-lane Mutex + Condvar per-shard concurrent query governor that bounds total simultaneous
/// read SQL executions (`max_concurrent`) AND caps heavy scan/fulltext queries (`max_heavy`),
/// reserving `max_concurrent - max_heavy` fast-lane slots so heavy bursts can never starve
/// fast queries, while keeping `/health`, `/metrics`, and ingest endpoints completely unblocked.
#[derive(Debug)]
pub struct QueryConcurrencyGovernor {
    max_concurrent: usize,
    max_heavy: usize,
    /// Node-wide cap on waiting queries over every wait class; `0` means no cap.
    max_waiting: usize,
    state: Mutex<GovernorState>,
    fast_cvar: Condvar,
    heavy_cvar: Condvar,
    fast_acquired_total: AtomicU64,
    heavy_acquired_total: AtomicU64,
    fast_rejected_total: AtomicU64,
    heavy_rejected_total: AtomicU64,
    tenant_fairness_rejected_total: AtomicU64,
}

/// RAII permit acquired from a [`QueryConcurrencyGovernor`]. Automatically releases its lane
/// slot and wakes waiting queries on drop (including on error or panic unwind).
#[derive(Debug)]
pub struct QueryPermit<'a> {
    gov: &'a QueryConcurrencyGovernor,
    lane: QueryLane,
    pool: Option<WorkerPool>,
    tenant: Option<TenantKey>,
    run_hash: Option<u64>,
    started_at: Instant,
    exempt: bool,
}

impl QueryPermit<'_> {
    #[inline]
    pub fn lane(&self) -> QueryLane {
        self.lane
    }
}

impl Drop for QueryPermit<'_> {
    fn drop(&mut self) {
        if self.exempt {
            return;
        }
        let now = Instant::now();
        let elapsed_us = u64::try_from(now.saturating_duration_since(self.started_at).as_micros())
            .unwrap_or(u64::MAX)
            .max(1);
        let mut guard = self
            .gov
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.maybe_decay_service(now);
        match self.lane {
            QueryLane::Fast => {
                guard.fast_active = guard.fast_active.saturating_sub(1);
            }
            QueryLane::Heavy => {
                guard.heavy_active = guard.heavy_active.saturating_sub(1);
            }
        }
        if let Some(pool) = self.pool {
            let i = pool.index();
            guard.pool_active[i] = guard.pool_active[i].saturating_sub(1);
        }
        if let Some(tenant) = self.tenant {
            if let Some(cnt) = guard.tenant_active.get_mut(&tenant) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    guard.tenant_active.remove(&tenant);
                }
            }
            if let Some(run_hash) = self.run_hash {
                let key = (tenant, run_hash);
                if let Some(cnt) = guard.tenant_run_active.get_mut(&key) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        guard.tenant_run_active.remove(&key);
                    }
                }
                guard.record_run_service(tenant, run_hash, elapsed_us);
            }
            guard.record_tenant_service(tenant, elapsed_us);
        }
        if guard.fast_waiting > 0 {
            self.gov.fast_cvar.notify_all();
        }
        if guard.heavy_waiting > 0 && guard.heavy_active < self.gov.max_heavy {
            self.gov.heavy_cvar.notify_all();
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
            max_waiting: 0,
            state: Mutex::new(GovernorState::default()),
            fast_cvar: Condvar::new(),
            heavy_cvar: Condvar::new(),
            fast_acquired_total: AtomicU64::new(0),
            heavy_acquired_total: AtomicU64::new(0),
            fast_rejected_total: AtomicU64::new(0),
            heavy_rejected_total: AtomicU64::new(0),
            tenant_fairness_rejected_total: AtomicU64::new(0),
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
        let max_w = std::env::var(ENV_MAX_WAITING_QUERIES)
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(0);
        Self::with_lanes(max_q, max_h).with_max_waiting(max_w)
    }

    /// Cap the number of queries waiting for a permit at `max_waiting`, over every wait class
    /// and lane (`0`: no cap). A query that would exceed it is rejected at once.
    pub fn with_max_waiting(mut self, max_waiting: usize) -> Self {
        self.max_waiting = max_waiting;
        self
    }

    /// The node-wide waiting-query cap (`0`: no cap).
    #[inline]
    pub fn max_waiting(&self) -> usize {
        self.max_waiting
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

    /// Number of tenant service-history entries currently tracked in memory (bounded by
    /// [`MAX_TRACKED_TENANT_SERVICE_ENTRIES`]).
    #[inline]
    pub fn tracked_tenant_entries(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .tenant_service
            .len()
    }

    /// Number of `(tenant, run)` service-history entries currently tracked in memory (bounded by
    /// [`MAX_TRACKED_RUN_SERVICE_ENTRIES`]).
    #[inline]
    pub fn tracked_run_entries(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .run_service_total_entries
    }

    pub fn snapshot(&self) -> QueryGovernorSnapshot {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let fast_acq = self.fast_acquired_total.load(AtomicOrdering::Relaxed);
        let heavy_acq = self.heavy_acquired_total.load(AtomicOrdering::Relaxed);
        let fast_rej = self.fast_rejected_total.load(AtomicOrdering::Relaxed);
        let heavy_rej = self.heavy_rejected_total.load(AtomicOrdering::Relaxed);
        let tenant_rej = self
            .tenant_fairness_rejected_total
            .load(AtomicOrdering::Relaxed);
        QueryGovernorSnapshot {
            max_concurrent: self.max_concurrent,
            max_heavy_concurrent: self.max_heavy,
            active: guard.fast_active + guard.heavy_active,
            fast_active: guard.fast_active,
            heavy_active: guard.heavy_active,
            waiting: guard.fast_waiting + guard.heavy_waiting,
            fast_waiting: guard.fast_waiting,
            heavy_waiting: guard.heavy_waiting,
            active_tenants: guard.tenant_active.len(),
            acquired_total: fast_acq.saturating_add(heavy_acq),
            fast_acquired_total: fast_acq,
            heavy_acquired_total: heavy_acq,
            rejected_total: fast_rej.saturating_add(heavy_rej),
            fast_rejected_total: fast_rej,
            heavy_rejected_total: heavy_rej,
            tenant_fairness_rejected_total: tenant_rej,
        }
    }

    #[inline]
    fn can_acquire(
        &self,
        state: &GovernorState,
        lane: QueryLane,
        class: WaitClass,
        reserve_pool_headroom: bool,
    ) -> bool {
        let total = state.fast_active + state.heavy_active;
        match lane {
            QueryLane::Fast => total < self.max_concurrent,
            QueryLane::Heavy => {
                if total >= self.max_concurrent || state.heavy_active >= self.max_heavy {
                    return false;
                }
                if reserve_pool_headroom
                    && let WaitClass::BoundedPool { pool, size } = class
                    && size >= 2
                    && state.pool_active[pool.index()] >= size - 1
                {
                    return false;
                }
                true
            }
        }
    }

    /// Whether a query of `class` on `lane` that found no free permit must be rejected at once
    /// instead of waiting:
    /// - every class: the node-wide `max_waiting` cap, when set, is full;
    /// - [`WaitClass::Unclassified`]: the lane already has as many waiters as its permit limit;
    /// - [`WaitClass::BoundedPool`]: the lane limit above, or half of the pool (rounded down; `0`
    ///   for a one-worker pool) already holds or waits for permits;
    /// - [`WaitClass::PerConnection`]: only the node-wide cap.
    fn waiter_cap_reached(&self, state: &GovernorState, lane: QueryLane, class: WaitClass) -> bool {
        if self.max_waiting > 0
            && state.fast_waiting.saturating_add(state.heavy_waiting) >= self.max_waiting
        {
            return true;
        }
        let lane_cap_reached = match lane {
            QueryLane::Heavy => state.heavy_waiting >= self.max_heavy,
            QueryLane::Fast => state.fast_waiting >= self.max_concurrent,
        };
        match class {
            WaitClass::PerConnection => false,
            WaitClass::Unclassified => lane_cap_reached,
            WaitClass::BoundedPool { pool, size } => {
                let max_governed = if size <= 1 { 0 } else { size / 2 };
                let i = pool.index();
                lane_cap_reached
                    || state.pool_active[i].saturating_add(state.pool_waiting[i]) >= max_governed
            }
        }
    }

    /// Compute the aged two-level fairness priority tuple
    /// `(tenant_active, eff_tenant_service_us, run_active, eff_run_service_us)` at `now`.
    /// Smaller tuples are admitted first. Wait-time aging after [`WAITER_AGING_GRACE`] reduces
    /// historical debit down to zero so a tenant with heavy prior history cannot starve.
    #[inline]
    fn fairness_rank(
        state: &GovernorState,
        now: Instant,
        tenant: TenantKey,
        run_hash: Option<u64>,
        enqueued_at: Option<Instant>,
    ) -> (usize, u64, usize, u64) {
        let t_active = state.tenant_active.get(&tenant).copied().unwrap_or(0);
        let raw_t_svc = state
            .tenant_service
            .get(&tenant)
            .map_or(0, |e| e.service_us);
        let (r_active, raw_r_svc) = match run_hash {
            Some(rh) => {
                let ra = state
                    .tenant_run_active
                    .get(&(tenant, rh))
                    .copied()
                    .unwrap_or(0);
                let rs = state
                    .tenant_run_service
                    .get(&tenant)
                    .and_then(|runs| runs.get(&rh))
                    .map_or(0, |e| e.service_us);
                (ra, rs)
            }
            None => (0, 0),
        };
        let aging_credit = enqueued_at.map_or(0, |enq| {
            let excess = now
                .saturating_duration_since(enq)
                .saturating_sub(WAITER_AGING_GRACE);
            u64::try_from(excess.as_micros())
                .unwrap_or(u64::MAX)
                .saturating_mul(WAITER_AGING_MULTIPLIER)
        });
        (
            t_active,
            raw_t_svc.saturating_sub(aging_credit),
            r_active,
            raw_r_svc.saturating_sub(aging_credit),
        )
    }

    #[inline]
    fn lane_waiters(state: &GovernorState, lane: QueryLane) -> &[WaiterEntry] {
        match lane {
            QueryLane::Fast => &state.fast_waiters,
            QueryLane::Heavy => &state.heavy_waiters,
        }
    }

    #[inline]
    fn lane_waiters_mut(state: &mut GovernorState, lane: QueryLane) -> &mut Vec<WaiterEntry> {
        match lane {
            QueryLane::Fast => &mut state.fast_waiters,
            QueryLane::Heavy => &mut state.heavy_waiters,
        }
    }

    /// Returns `true` when `my_waiter` (or an arriving caller if `None`) is allowed to take an
    /// open slot on `lane` under starvation-free two-level `(tenant, run)` fair scheduling.
    #[allow(clippy::too_many_arguments)]
    fn can_acquire_fair(
        &self,
        state: &mut GovernorState,
        now: Instant,
        lane: QueryLane,
        class: WaitClass,
        reserve_pool_headroom: bool,
        tenant: TenantKey,
        run_hash: Option<u64>,
        my_waiter: Option<(u64, Instant)>,
    ) -> bool {
        state.maybe_decay_service(now);
        if !self.can_acquire(state, lane, class, reserve_pool_headroom) {
            return false;
        }
        let waiters = Self::lane_waiters(state, lane);
        if waiters.is_empty() {
            return true;
        }
        let my_enqueued = my_waiter.map(|(_, enq)| enq);
        let my_rank = Self::fairness_rank(state, now, tenant, run_hash, my_enqueued);
        match my_waiter {
            None => {
                // Arriving caller: yield if any eligible queued waiter has a strictly fairer rank,
                // or has an equal aged rank while belonging to another `(tenant, run)` or having
                // waited past `WAITER_AGING_GRACE`.
                !waiters.iter().any(|w| {
                    if !self.can_acquire(state, lane, w.class, w.reserve_pool_headroom) {
                        return false;
                    }
                    let w_rank =
                        Self::fairness_rank(state, now, w.tenant, w.run_hash, Some(w.enqueued_at));
                    w_rank < my_rank
                        || (w_rank == my_rank
                            && (w.tenant != tenant
                                || w.run_hash != run_hash
                                || now.saturating_duration_since(w.enqueued_at)
                                    >= WAITER_AGING_GRACE))
                })
            }
            Some((my_id, _)) => {
                // Queued waiter: acquire iff no other eligible queued waiter has a strictly better
                // `(aged_fairness_rank, arrival_id)` tuple.
                !waiters.iter().any(|w| {
                    w.id != my_id
                        && self.can_acquire(state, lane, w.class, w.reserve_pool_headroom)
                        && (
                            Self::fairness_rank(
                                state,
                                now,
                                w.tenant,
                                w.run_hash,
                                Some(w.enqueued_at),
                            ),
                            w.id,
                        ) < (my_rank, my_id)
                })
            }
        }
    }

    /// Check whether a tenant on a shared fixed-size worker pool (`BoundedPool`) has reached its
    /// fair waiter share while other tenants are active or waiting. Single-tenant workloads and
    /// `PerConnection` protocols (PGwire, ClickHouse native TCP) are never refused here.
    fn tenant_waiter_cap_reached(
        &self,
        state: &GovernorState,
        lane: QueryLane,
        class: WaitClass,
        tenant: TenantKey,
    ) -> bool {
        let WaitClass::BoundedPool { size, .. } = class else {
            return false;
        };
        let other_tenants_present = state.tenant_active.keys().any(|&k| k != tenant)
            || state.tenant_waiting.keys().any(|&k| k != tenant);
        if !other_tenants_present {
            return false;
        }
        let t_waiting = state.tenant_waiting.get(&tenant).copied().unwrap_or(0);
        let t_active = state.tenant_active.get(&tenant).copied().unwrap_or(0);
        let fair_wait_cap = match lane {
            QueryLane::Heavy => self.max_heavy,
            QueryLane::Fast => (self.max_concurrent / 2).max(1),
        };
        if t_waiting >= fair_wait_cap {
            return true;
        }
        size >= 2 && t_active.saturating_add(t_waiting) >= (size / 2).max(1)
    }

    #[inline]
    fn exempt_permit(&self, lane: QueryLane) -> QueryPermit<'_> {
        QueryPermit {
            gov: self,
            lane,
            pool: None,
            tenant: None,
            run_hash: None,
            started_at: Instant::now(),
            exempt: true,
        }
    }

    #[inline]
    fn record_acquired(
        &self,
        state: &mut GovernorState,
        lane: QueryLane,
        pool: Option<WorkerPool>,
        tenant: TenantKey,
        run_hash: Option<u64>,
    ) -> QueryPermit<'_> {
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
        if let Some(pool) = pool {
            state.pool_active[pool.index()] += 1;
        }
        *state.tenant_active.entry(tenant).or_insert(0) += 1;
        if let Some(rh) = run_hash {
            *state.tenant_run_active.entry((tenant, rh)).or_insert(0) += 1;
        }
        QueryPermit {
            gov: self,
            lane,
            pool,
            tenant: Some(tenant),
            run_hash,
            started_at: Instant::now(),
            exempt: false,
        }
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
        self.try_acquire_lane_inner(lane, false)
    }

    fn try_acquire_lane_inner(
        &self,
        lane: QueryLane,
        reserve_pool_headroom: bool,
    ) -> Option<QueryPermit<'_>> {
        if exempt_governor_for_replicated_apply() {
            return Some(self.exempt_permit(lane));
        }
        let class = WAIT_CLASS.get();
        let pool = wait_class_pool(class);
        let ctx = current_query_tenant_context();
        let tenant = tenant_key_for(ctx.as_ref().map(|c| c.tenant.as_str()));
        let run_hash = ctx
            .as_ref()
            .and_then(|c| c.run_id.as_deref())
            .map(|r| run_hash_for(tenant, r));
        let now = Instant::now();
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if self.can_acquire_fair(
            &mut guard,
            now,
            lane,
            class,
            reserve_pool_headroom,
            tenant,
            run_hash,
            None,
        ) {
            Some(self.record_acquired(&mut guard, lane, pool, tenant, run_hash))
        } else {
            None
        }
    }

    /// Acquire an RAII permit classified from `sql` plus optional metadata scan cost evidence.
    pub fn acquire_for_sql_with_cost_timeout(
        &self,
        sql: &str,
        cost: Option<QueryCostHint>,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Option<QueryPermit<'_>> {
        let adm = classify_query_admission(sql);
        let lane = if adm.lane == QueryLane::Heavy {
            QueryLane::Heavy
        } else {
            classify_query_lane_with_cost(sql, cost)
        };
        self.acquire_lane_timeout_with_cancel_inner(
            lane,
            adm.reserve_pool_headroom,
            timeout,
            cancel,
        )
    }

    /// Non-blocking permit acquisition automatically classified from `sql`.
    pub fn try_acquire_for_sql(&self, sql: &str) -> Option<QueryPermit<'_>> {
        let adm = classify_query_admission(sql);
        self.try_acquire_lane_inner(adm.lane, adm.reserve_pool_headroom)
    }

    /// Acquire an RAII permit on the fast lane, waiting up to `timeout` if saturated.
    pub fn acquire_timeout(&self, timeout: Duration) -> Option<QueryPermit<'_>> {
        self.acquire_lane_timeout(QueryLane::Fast, timeout)
    }

    /// Acquire an RAII permit automatically classified from `sql`, waiting up to `timeout`.
    pub fn acquire_for_sql_timeout(&self, sql: &str, timeout: Duration) -> Option<QueryPermit<'_>> {
        let adm = classify_query_admission(sql);
        self.acquire_lane_timeout_with_cancel_inner(adm.lane, adm.reserve_pool_headroom, timeout, None)
    }

    /// Acquire an RAII permit automatically classified from `sql`, waiting up to `timeout`
    /// while honouring cooperative cancellation via `cancel`.
    pub fn acquire_for_sql_timeout_with_cancel(
        &self,
        sql: &str,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Option<QueryPermit<'_>> {
        let adm = classify_query_admission(sql);
        self.acquire_lane_timeout_with_cancel_inner(
            adm.lane,
            adm.reserve_pool_headroom,
            timeout,
            cancel,
        )
    }

    /// Acquire an RAII query permit on `lane`, waiting up to `timeout` on the lane's condvar if
    /// saturated. Returns `None` (and increments the lane's `rejected_total`) past `timeout`.
    pub fn acquire_lane_timeout(
        &self,
        lane: QueryLane,
        timeout: Duration,
    ) -> Option<QueryPermit<'_>> {
        self.acquire_lane_timeout_with_cancel(lane, timeout, None)
    }

    /// Cancel a queued PGwire statement without charging a timeout rejection.
    /// The caller owns the flag and must also check it during execution.
    fn acquire_lane_timeout_with_cancel(
        &self,
        lane: QueryLane,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Option<QueryPermit<'_>> {
        self.acquire_lane_timeout_with_cancel_inner(lane, false, timeout, cancel)
    }

    fn acquire_lane_timeout_with_cancel_inner(
        &self,
        lane: QueryLane,
        reserve_pool_headroom: bool,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Option<QueryPermit<'_>> {
        // Replicated Raft state-machine apply and standalone migrations must never wait on or be
        // rejected by concurrent client read queries.
        if exempt_governor_for_replicated_apply() {
            return Some(self.exempt_permit(lane));
        }
        let class = WAIT_CLASS.get();
        let pool = wait_class_pool(class);
        let ctx = current_query_tenant_context();
        let tenant = tenant_key_for(ctx.as_ref().map(|c| c.tenant.as_str()));
        let run_hash = ctx
            .as_ref()
            .and_then(|c| c.run_id.as_deref())
            .map(|r| run_hash_for(tenant, r));
        let cancelled = || cancel.is_some_and(|flag| flag.load(AtomicOrdering::Acquire));
        let now = Instant::now();
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if cancelled() {
            return None;
        }
        if self.can_acquire_fair(
            &mut guard,
            now,
            lane,
            class,
            reserve_pool_headroom,
            tenant,
            run_hash,
            None,
        ) {
            return Some(self.record_acquired(&mut guard, lane, pool, tenant, run_hash));
        }
        if timeout.is_zero() {
            self.record_rejected(lane);
            return None;
        }
        if self.tenant_waiter_cap_reached(&guard, lane, class, tenant) {
            self.tenant_fairness_rejected_total
                .fetch_add(1, AtomicOrdering::Relaxed);
            self.record_rejected(lane);
            return None;
        }
        // Bound waiters only where a waiting thread pins a shared, fixed-size worker pool (so
        // health checks, ingest and fast queries keep free workers), plus the optional node-wide
        // cap. A per-connection thread blocks only its own client and waits the full timeout.
        if self.waiter_cap_reached(&guard, lane, class) {
            self.record_rejected(lane);
            return None;
        }
        let enqueued_at = Instant::now();
        let deadline = enqueued_at + timeout;
        let waiter_id = guard.next_waiter_id;
        guard.next_waiter_id = guard.next_waiter_id.wrapping_add(1);
        if let Some(pool) = pool {
            guard.pool_waiting[pool.index()] += 1;
        }
        *guard.tenant_waiting.entry(tenant).or_insert(0) += 1;
        Self::lane_waiters_mut(&mut guard, lane).push(WaiterEntry {
            id: waiter_id,
            tenant,
            run_hash,
            class,
            reserve_pool_headroom,
            enqueued_at,
        });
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
        let mut acquired_ok = false;
        loop {
            if cancelled() {
                break;
            }
            let check_now = Instant::now();
            if self.can_acquire_fair(
                &mut guard,
                check_now,
                lane,
                class,
                reserve_pool_headroom,
                tenant,
                run_hash,
                Some((waiter_id, enqueued_at)),
            ) {
                acquired_ok = true;
                break;
            }
            if check_now >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(check_now);
            let wait = remaining.min(FAIR_WAIT_POLL_INTERVAL);
            let (next_guard, _) = cvar
                .wait_timeout(guard, wait)
                .unwrap_or_else(|p| p.into_inner());
            guard = next_guard;
        }
        Self::lane_waiters_mut(&mut guard, lane).retain(|w| w.id != waiter_id);
        if let Some(cnt) = guard.tenant_waiting.get_mut(&tenant) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                guard.tenant_waiting.remove(&tenant);
            }
        }
        if let Some(pool) = pool {
            let i = pool.index();
            guard.pool_waiting[i] = guard.pool_waiting[i].saturating_sub(1);
        }
        match lane {
            QueryLane::Fast => {
                guard.fast_waiting = guard.fast_waiting.saturating_sub(1);
            }
            QueryLane::Heavy => {
                guard.heavy_waiting = guard.heavy_waiting.saturating_sub(1);
            }
        }
        if cancelled() {
            if guard.fast_active + guard.heavy_active < self.max_concurrent {
                cvar.notify_all();
            }
            None
        } else if acquired_ok {
            Some(self.record_acquired(&mut guard, lane, pool, tenant, run_hash))
        } else {
            if guard.fast_active + guard.heavy_active < self.max_concurrent {
                cvar.notify_all();
            }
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
             trajectdb_query_governor_heavy_rejected_total {}\n\
             # HELP trajectdb_query_governor_active_tenants Distinct tenants currently holding active query permits\n\
             # TYPE trajectdb_query_governor_active_tenants gauge\n\
             trajectdb_query_governor_active_tenants {}\n\
             # HELP trajectdb_query_governor_tenant_fairness_rejected_total Queries rejected by per-tenant fair-queue burst protection\n\
             # TYPE trajectdb_query_governor_tenant_fairness_rejected_total counter\n\
             trajectdb_query_governor_tenant_fairness_rejected_total {}\n",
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
            s.active_tenants,
            s.tenant_fairness_rejected_total,
        )
    }
}

/// Process-wide per-shard two-lane [`QueryConcurrencyGovernor`] initialized lazily from
/// `TRAJECTDB_MAX_CONCURRENT_QUERIES` and `TRAJECTDB_MAX_HEAVY_CONCURRENT_QUERIES`.
pub fn global_query_governor() -> &'static QueryConcurrencyGovernor {
    static GLOBAL_GOV: OnceLock<QueryConcurrencyGovernor> = OnceLock::new();
    GLOBAL_GOV.get_or_init(QueryConcurrencyGovernor::from_env)
}

/// Classify the SQL that will actually run, and return the slot on every
/// exit from the engine (before response encoding or streaming).
fn with_query_permit<T>(
    sql: &str,
    execute: impl FnOnce() -> crate::error::Result<T>,
) -> crate::error::Result<T> {
    let _permit = global_query_governor()
        .acquire_for_sql_timeout(sql, DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT)
        .ok_or_else(|| {
            crate::error::DbError::ResourceExhausted(
                "too many simultaneous queries; retry shortly".into(),
            )
        })?;
    execute()
}

/// Process-wide budget of file descriptors for client connections, sized from the soft
/// `RLIMIT_NOFILE`:
/// - a reserve of `clamp(soft / 4, 32, 256)` descriptors stays free for segment files, the WAL,
///   object-store sockets and other engine work;
/// - of the rest (at least half the limit), a small reject share lets a listener accept a
///   connection only to answer it with an overload error and close it;
/// - the remainder is the serving share for connections that are served.
///
/// A listener takes a [`ConnPermit`] before it serves a connection and keeps it until the socket
/// closes. When the serving share is used up, it answers new connections with an overload error
/// from the reject share. Only when the reject share is also used up does it stop calling
/// `accept()`, so further clients wait in the kernel backlog instead of the process running out
/// of descriptors.
///
/// The client listeners take permits: HTTP and PostgreSQL wire (standalone node and
/// coordinator), and on a standalone node gRPC (OTLP and Flight SQL) and ClickHouse native TCP.
/// The health-probe and Raft listeners take none: their connections, bounded by their own caps,
/// come out of the reserve, so a client flood cannot refuse probes or heartbeats.
#[derive(Debug)]
pub struct FdBudget {
    soft_limit: AtomicUsize,
    in_use: AtomicUsize,
    accept_paused_total: AtomicU64,
    /// Listener threads waiting for a permit to be released. A released permit takes the lock
    /// and notifies only while one is waiting, so a polling listener that takes and gives back a
    /// permit on every idle poll costs two atomic operations, not a lock round trip and a wakeup.
    waiters: AtomicUsize,
    /// When the budget was created; `refreshed_at_ms` counts from here.
    created: Instant,
    /// Milliseconds after `created` when the soft limit was last read (see [`global_fd_budget`]).
    refreshed_at_ms: AtomicU64,
    lock: Mutex<()>,
    released: Condvar,
}

/// Minimum time between two reads of the soft open-file limit by [`global_fd_budget`].
const FD_BUDGET_REFRESH_INTERVAL_MS: u64 = 1_000;

/// RAII share of the [`FdBudget`], held for as long as its connection's socket is open.
#[derive(Debug)]
pub struct ConnPermit {
    budget: &'static FdBudget,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        let budget = self.budget;
        // SeqCst here and in `FdBudget::wait_released`: either a waiter that found the budget
        // full is seen here and notified, or the waiter sees this release before it waits. A
        // missed wakeup could only delay a waiter until its timeout.
        budget.in_use.fetch_sub(1, AtomicOrdering::SeqCst);
        if budget.waiters.load(AtomicOrdering::SeqCst) > 0 {
            let _guard = budget.lock.lock().unwrap_or_else(|p| p.into_inner());
            budget.released.notify_all();
        }
    }
}

impl FdBudget {
    /// A budget sized from a soft open-file limit of `soft_limit` descriptors.
    pub fn new(soft_limit: usize) -> Self {
        Self {
            soft_limit: AtomicUsize::new(soft_limit),
            in_use: AtomicUsize::new(0),
            accept_paused_total: AtomicU64::new(0),
            waiters: AtomicUsize::new(0),
            created: Instant::now(),
            refreshed_at_ms: AtomicU64::new(0),
            lock: Mutex::new(()),
            released: Condvar::new(),
        }
    }

    /// Whether the soft limit is due to be read again at `now_ms` milliseconds after the budget
    /// was created. A `true` answer claims that read, so callers racing on the same interval
    /// make one `getrlimit` call between them.
    fn claim_refresh_at(&self, now_ms: u64) -> bool {
        let last = self.refreshed_at_ms.load(AtomicOrdering::Relaxed);
        now_ms.saturating_sub(last) >= FD_BUDGET_REFRESH_INTERVAL_MS
            && self
                .refreshed_at_ms
                .compare_exchange(last, now_ms, AtomicOrdering::Relaxed, AtomicOrdering::Relaxed)
                .is_ok()
    }

    fn claim_refresh(&self) -> bool {
        let now_ms = u64::try_from(self.created.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.claim_refresh_at(now_ms)
    }

    /// `(serving, reject)` shares for a soft limit of `soft` descriptors.
    pub fn shares_for(soft: usize) -> (usize, usize) {
        let reserve = (soft / 4).clamp(32, 256);
        let usable = soft.saturating_sub(reserve).max(soft / 2);
        let reject = (usable / 16).clamp(1, 64).min(usable / 2);
        (usable - reject, reject)
    }

    /// Size the budget from a new soft limit, after a program raised it (only programs change
    /// it; see `trajectdb serve`). [`http::raise_open_file_limit`] does this for the process-wide
    /// budget at once, and [`global_fd_budget`] re-reads the limit at most once a second.
    pub fn set_soft_limit(&self, soft_limit: usize) {
        self.soft_limit.store(soft_limit, AtomicOrdering::Release);
    }

    fn shares(&self) -> (usize, usize) {
        Self::shares_for(self.soft_limit.load(AtomicOrdering::Acquire))
    }

    /// Descriptors permits may hold for served connections.
    pub fn serving_limit(&self) -> usize {
        self.shares().0
    }

    /// Descriptors currently held by permits.
    pub fn in_use(&self) -> usize {
        self.in_use.load(AtomicOrdering::Acquire)
    }

    fn try_take(&'static self, limit: usize) -> Option<ConnPermit> {
        let mut cur = self.in_use.load(AtomicOrdering::Acquire);
        while cur < limit {
            match self.in_use.compare_exchange_weak(
                cur,
                cur + 1,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            ) {
                Ok(_) => return Some(ConnPermit { budget: self }),
                Err(actual) => cur = actual,
            }
        }
        None
    }

    /// A permit from the serving share, or `None` when it is used up.
    pub fn try_acquire(&'static self) -> Option<ConnPermit> {
        let (serving, _) = self.shares();
        self.try_take(serving)
    }

    /// A permit from the reject share, to accept a connection only to refuse it, or `None` when
    /// it is used up too.
    pub fn try_acquire_reject(&'static self) -> Option<ConnPermit> {
        let (serving, reject) = self.shares();
        self.try_take(serving + reject)
    }

    /// Count one accept pause: a listener stopped calling `accept()` because both shares are
    /// used up. Listeners count a pause once, when they go from accepting to paused.
    pub fn note_accept_paused(&self) {
        self.accept_paused_total
            .fetch_add(1, AtomicOrdering::Relaxed);
    }

    /// Wait up to `timeout` for any permit to be released, counting one accept pause. The
    /// server's listeners instead count each pause once, however many waits it lasts.
    pub fn wait_for_release(&self, timeout: Duration) {
        self.note_accept_paused();
        self.wait_released(timeout);
    }

    /// Wait up to `timeout` for any permit to be released, without counting a pause. Returns at
    /// once when a permit is free.
    fn wait_released(&self, timeout: Duration) {
        let (serving, reject) = self.shares();
        let guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        // Registered before `in_use` is read, so a permit given back after the read sees this
        // waiter and notifies (see `ConnPermit::drop`).
        self.waiters.fetch_add(1, AtomicOrdering::SeqCst);
        if self.in_use.load(AtomicOrdering::SeqCst) < serving + reject {
            self.waiters.fetch_sub(1, AtomicOrdering::SeqCst);
            return;
        }
        let _ = self
            .released
            .wait_timeout(guard, timeout)
            .unwrap_or_else(|p| p.into_inner());
        self.waiters.fetch_sub(1, AtomicOrdering::SeqCst);
    }

    /// Before `accept()`: a serving permit, else a reject permit, else `None` without waiting.
    fn admission_now(&'static self) -> Option<FdAdmission> {
        if let Some(p) = self.try_acquire() {
            return Some(FdAdmission::Serve(p));
        }
        self.try_acquire_reject().map(FdAdmission::Refuse)
    }

    /// Before `accept()`: a serving permit, else a reject permit, else wait up to `wait` for a
    /// release and return `None`, so the listener loops without accepting. `paused` is the
    /// listener's own flag, `false` when it starts: a pause is counted once, when the listener
    /// goes from accepting to paused, however many waits it lasts.
    pub(crate) fn admission_before_accept(
        &'static self,
        paused: &mut bool,
        wait: Duration,
    ) -> Option<FdAdmission> {
        if let Some(admission) = self.admission_now() {
            *paused = false;
            return Some(admission);
        }
        if !*paused {
            *paused = true;
            self.note_accept_paused();
        }
        self.wait_released(wait);
        None
    }

    /// Prometheus text for the budget.
    pub fn prometheus_metrics(&self) -> String {
        let (serving, reject) = self.shares();
        format!(
            "# HELP trajectdb_process_fd_budget Descriptors client connections may hold (serving share plus reject share), from the soft open-file limit minus the engine reserve\n\
             # TYPE trajectdb_process_fd_budget gauge\n\
             trajectdb_process_fd_budget {}\n\
             # HELP trajectdb_process_fd_in_use Descriptors held by client connections that take a budget permit\n\
             # TYPE trajectdb_process_fd_in_use gauge\n\
             trajectdb_process_fd_in_use {}\n\
             # HELP trajectdb_http_accept_paused_total Times a listener stopped accepting because the descriptor budget was used up\n\
             # TYPE trajectdb_http_accept_paused_total counter\n\
             trajectdb_http_accept_paused_total {}\n",
            serving + reject,
            self.in_use(),
            self.accept_paused_total.load(AtomicOrdering::Relaxed),
        )
    }
}

static FD_BUDGET: OnceLock<FdBudget> = OnceLock::new();

/// The process-wide [`FdBudget`], sized from the current soft open-file limit (read, never
/// raised). Listeners call this on every accept poll, so the limit is read again at most once a
/// second rather than on each call; [`http::raise_open_file_limit`] applies a raised limit at once.
pub fn global_fd_budget() -> &'static FdBudget {
    let budget = FD_BUDGET.get_or_init(|| FdBudget::new(http::fd_budget_soft_nofile_limit()));
    if budget.claim_refresh() {
        budget.set_soft_limit(http::fd_budget_soft_nofile_limit());
    }
    budget
}

/// The process-wide [`FdBudget`] if a listener has started it.
pub(crate) fn fd_budget_if_started() -> Option<&'static FdBudget> {
    FD_BUDGET.get()
}

/// Read the soft open-file limit into the process-wide budget at once, if a listener has started
/// it. Called after the limit is raised.
pub(crate) fn refresh_fd_budget_soft_limit() {
    if let Some(budget) = FD_BUDGET.get() {
        budget.set_soft_limit(http::fd_budget_soft_nofile_limit());
    }
}

/// How a listener handles one accepted connection under the [`FdBudget`].
pub(crate) enum FdAdmission {
    /// Serve it; keep the permit until the socket closes.
    Serve(ConnPermit),
    /// Answer it with an overload error and close it; keep the permit until then.
    Refuse(ConnPermit),
}

impl FdAdmission {
    /// Recheck a decision taken before a blocking `accept()`: the serving share may have room
    /// again by the time a client arrives, and then the client is served instead of refused.
    fn recheck(self, budget: &'static FdBudget) -> Self {
        match self {
            FdAdmission::Refuse(reject) => match budget.try_acquire() {
                Some(serving) => {
                    drop(reject);
                    FdAdmission::Serve(serving)
                }
                None => FdAdmission::Refuse(reject),
            },
            serve => serve,
        }
    }
}

/// After a blocking `accept()` returns: serve the connection if the serving share has room now,
/// even when the permit taken before `accept()` was a reject permit.
pub(crate) fn fd_admission_after_accept(admission: FdAdmission) -> FdAdmission {
    admission.recheck(global_fd_budget())
}

/// Before `accept()`: a serving permit, else a reject permit, else `None` without waiting. For a
/// listener thread that also serves its own connections between accepts; it counts a pause with
/// [`FdBudget::note_accept_paused`] when it goes from accepting to paused.
pub(crate) fn fd_admission_now() -> Option<FdAdmission> {
    global_fd_budget().admission_now()
}

/// Before `accept()`: a serving permit, else a reject permit, else wait briefly for a release
/// and return `None` so the caller loops without accepting. `paused` is the listener's own flag
/// (`false` when it starts), so each pause is counted once (see
/// [`FdBudget::admission_before_accept`]).
pub(crate) fn fd_admission_before_accept(paused: &mut bool) -> Option<FdAdmission> {
    global_fd_budget().admission_before_accept(paused, Duration::from_millis(50))
}

#[cfg(test)]
mod fd_budget_tests {
    use super::*;

    #[test]
    fn shares_leave_a_reserve_and_never_reach_zero() {
        // nofile 256 (the macOS default): reserve 64, at most 192 for connections.
        let (serving, reject) = FdBudget::shares_for(256);
        assert_eq!(serving + reject, 192);
        assert!(serving > 0 && reject > 0);
        // nofile 1024: reserve 256.
        assert_eq!(FdBudget::shares_for(1024).0 + FdBudget::shares_for(1024).1, 768);
        // nofile 65536: the reserve is capped at 256.
        assert_eq!(FdBudget::shares_for(65_536).0 + FdBudget::shares_for(65_536).1, 65_280);
        // Very small limits keep half for connections.
        let (s, r) = FdBudget::shares_for(40);
        assert_eq!(s + r, 20);
        assert!(s > 0);
    }

    #[test]
    fn permits_fill_serving_then_reject_share_and_release_on_drop() {
        let budget: &'static FdBudget = Box::leak(Box::new(FdBudget::new(256)));
        let (serving, reject) = FdBudget::shares_for(256);
        let held: Vec<_> = (0..serving).map(|_| budget.try_acquire().expect("serving permit")).collect();
        assert!(budget.try_acquire().is_none(), "the serving share is used up");
        let rejects: Vec<_> = (0..reject)
            .map(|_| budget.try_acquire_reject().expect("reject permit"))
            .collect();
        assert!(budget.try_acquire_reject().is_none(), "both shares are used up");
        assert_eq!(budget.in_use(), serving + reject);
        budget.wait_for_release(Duration::from_millis(20));
        assert!(budget.prometheus_metrics().contains("trajectdb_http_accept_paused_total 1"));
        assert!(budget.prometheus_metrics().contains("trajectdb_process_fd_budget 192"));
        drop(rejects);
        drop(held);
        assert_eq!(budget.in_use(), 0);
        assert!(budget.try_acquire().is_some());
    }

    /// A reject permit taken before a blocking `accept()` becomes a serving permit when the
    /// serving share has room again once a client arrives, and stays a reject permit otherwise.
    #[test]
    fn refuse_taken_before_accept_is_rechecked_after_it() {
        let budget: &'static FdBudget = Box::leak(Box::new(FdBudget::new(256)));
        let (serving, _) = FdBudget::shares_for(256);
        let mut held: Vec<_> = (0..serving).map(|_| budget.try_acquire().expect("serving permit")).collect();
        let reject = budget.try_acquire_reject().expect("reject permit");

        // Still full: the decision stands.
        let admission = FdAdmission::Refuse(reject).recheck(budget);
        assert!(matches!(admission, FdAdmission::Refuse(_)));
        assert_eq!(budget.in_use(), serving + 1);

        // Room again: the client is served and the reject permit is given back.
        held.truncate(serving - 10);
        let admission = admission.recheck(budget);
        assert!(matches!(admission, FdAdmission::Serve(_)));
        assert_eq!(budget.in_use(), serving - 10 + 1);

        // A serving decision is kept as it is.
        let admission = admission.recheck(budget);
        assert!(matches!(admission, FdAdmission::Serve(_)));
        drop(admission);
        drop(held);
        assert_eq!(budget.in_use(), 0);
    }

    /// A listener that polls instead of waiting counts a pause without blocking.
    #[test]
    fn note_accept_paused_counts_without_waiting() {
        let budget = FdBudget::new(1_024);
        let started = Instant::now();
        budget.note_accept_paused();
        budget.note_accept_paused();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(budget
            .prometheus_metrics()
            .contains("trajectdb_http_accept_paused_total 2"));
        assert!(budget.prometheus_metrics().contains("trajectdb_process_fd_budget 768"));
    }

    fn paused_total(budget: &FdBudget) -> u64 {
        budget.accept_paused_total.load(AtomicOrdering::Relaxed)
    }

    /// A listener that stays paused through many waits counts one pause; it counts again only
    /// after it accepted in between.
    #[test]
    fn accept_pause_is_counted_once_per_pause_not_per_wait() {
        let budget: &'static FdBudget = Box::leak(Box::new(FdBudget::new(256)));
        let (serving, reject) = FdBudget::shares_for(256);
        let mut held: Vec<_> = (0..serving + reject)
            .map(|_| budget.try_acquire_reject().expect("permit"))
            .collect();
        let mut paused = false;
        for _ in 0..5 {
            assert!(budget
                .admission_before_accept(&mut paused, Duration::from_millis(1))
                .is_none());
        }
        assert!(paused);
        assert_eq!(paused_total(budget), 1, "five waits of one pause count once");

        // A permit comes back: the listener accepts again and the flag clears.
        drop(held.pop());
        let admission = budget
            .admission_before_accept(&mut paused, Duration::from_millis(1))
            .expect("a permit is free again");
        assert!(!paused);
        // Full again: a new pause is counted once more.
        for _ in 0..3 {
            assert!(budget
                .admission_before_accept(&mut paused, Duration::from_millis(1))
                .is_none());
        }
        assert_eq!(paused_total(budget), 2);
        drop(admission);
        drop(held);
        assert_eq!(budget.in_use(), 0);
    }

    /// With no listener waiting, giving a permit back takes no lock, so an idle polling listener
    /// that takes and gives back a permit on every poll never touches the mutex.
    #[test]
    fn released_permit_takes_no_lock_while_no_listener_waits() {
        let budget: &'static FdBudget = Box::leak(Box::new(FdBudget::new(256)));
        let permit = budget.try_acquire().expect("permit");
        let guard = budget.lock.lock().unwrap_or_else(|p| p.into_inner());
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let dropper = std::thread::spawn(move || {
            drop(permit);
            let _ = done_tx.send(());
        });
        assert!(
            done_rx.recv_timeout(Duration::from_secs(5)).is_ok(),
            "giving a permit back blocked on the budget lock with no waiter"
        );
        drop(guard);
        dropper.join().unwrap();
        assert_eq!(budget.in_use(), 0);
    }

    /// A listener waiting on a full budget wakes as soon as a permit is given back, well before
    /// its timeout.
    #[test]
    fn waiting_listener_wakes_when_a_permit_is_given_back() {
        let budget: &'static FdBudget = Box::leak(Box::new(FdBudget::new(256)));
        let (serving, reject) = FdBudget::shares_for(256);
        let mut held: Vec<_> = (0..serving + reject)
            .map(|_| budget.try_acquire_reject().expect("permit"))
            .collect();
        let waiter = std::thread::spawn(move || {
            let started = Instant::now();
            budget.wait_released(Duration::from_secs(30));
            started.elapsed()
        });
        let start = Instant::now();
        while budget.waiters.load(AtomicOrdering::SeqCst) == 0 {
            assert!(start.elapsed() < Duration::from_secs(5), "the listener never waited");
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(held.pop());
        let waited = waiter.join().unwrap();
        assert!(waited < Duration::from_secs(10), "woke only at its timeout: {waited:?}");
        assert_eq!(budget.waiters.load(AtomicOrdering::SeqCst), 0);
        // A free permit means no wait at all.
        let started = Instant::now();
        budget.wait_released(Duration::from_secs(30));
        assert!(started.elapsed() < Duration::from_secs(10));
        drop(held);
    }

    /// The soft limit is read again at most once per interval, and only one of the callers in an
    /// interval does it.
    #[test]
    fn soft_limit_is_read_again_at_most_once_a_second() {
        let budget = FdBudget::new(1_024);
        assert!(!budget.claim_refresh_at(0), "just read at creation");
        assert!(!budget.claim_refresh_at(999));
        assert!(budget.claim_refresh_at(1_000));
        assert!(!budget.claim_refresh_at(1_000), "the read is claimed once");
        assert!(!budget.claim_refresh_at(1_999));
        assert!(budget.claim_refresh_at(2_500));
        budget.set_soft_limit(256);
        assert!(budget.prometheus_metrics().contains("trajectdb_process_fd_budget 192"));
    }
}

#[cfg(test)]
mod wait_class_tests {
    use super::*;
    use std::sync::Arc;

    fn state(heavy_waiting: usize, fast_waiting: usize) -> GovernorState {
        GovernorState {
            heavy_waiting,
            fast_waiting,
            ..GovernorState::default()
        }
    }

    fn wait_until(what: &str, gov: &QueryConcurrencyGovernor, done: impl Fn(&QueryGovernorSnapshot) -> bool) {
        let start = Instant::now();
        loop {
            let snap = gov.snapshot();
            if done(&snap) {
                return;
            }
            assert!(start.elapsed() < Duration::from_secs(5), "timed out waiting for {what}: {snap:?}");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn unclassified_keeps_the_lane_waiter_limit() {
        let gov = QueryConcurrencyGovernor::with_lanes(8, 2);
        let c = WaitClass::Unclassified;
        assert!(!gov.waiter_cap_reached(&state(1, 0), QueryLane::Heavy, c));
        assert!(gov.waiter_cap_reached(&state(2, 0), QueryLane::Heavy, c));
        assert!(!gov.waiter_cap_reached(&state(0, 7), QueryLane::Fast, c));
        assert!(gov.waiter_cap_reached(&state(0, 8), QueryLane::Fast, c));
    }

    #[test]
    fn per_connection_has_no_waiter_limit_unless_the_node_cap_is_set() {
        let gov = QueryConcurrencyGovernor::with_lanes(8, 2);
        let c = WaitClass::PerConnection;
        assert!(!gov.waiter_cap_reached(&state(100, 0), QueryLane::Heavy, c));
        assert!(!gov.waiter_cap_reached(&state(0, 100), QueryLane::Fast, c));

        let capped = QueryConcurrencyGovernor::with_lanes(8, 2).with_max_waiting(5);
        assert_eq!(capped.max_waiting(), 5);
        assert!(!capped.waiter_cap_reached(&state(2, 2), QueryLane::Heavy, c));
        assert!(capped.waiter_cap_reached(&state(3, 2), QueryLane::Heavy, c));
        assert!(capped.waiter_cap_reached(&state(0, 5), QueryLane::Fast, WaitClass::Unclassified));
    }

    #[test]
    fn bounded_pool_caps_half_of_its_own_pool_and_the_lane() {
        let gov = QueryConcurrencyGovernor::with_lanes(64, 32);
        let http = WaitClass::BoundedPool {
            pool: WorkerPool::Http,
            size: 8,
        };
        let grpc = WaitClass::BoundedPool {
            pool: WorkerPool::Grpc,
            size: 8,
        };
        let mut st = state(0, 0);
        st.pool_active[WorkerPool::Http.index()] = 3;
        st.pool_waiting[WorkerPool::Http.index()] = 0;
        assert!(!gov.waiter_cap_reached(&st, QueryLane::Fast, http));
        st.pool_waiting[WorkerPool::Http.index()] = 1;
        assert!(gov.waiter_cap_reached(&st, QueryLane::Fast, http), "4 of 8 HTTP workers are governed");
        // The gRPC pool keeps its own count.
        assert!(!gov.waiter_cap_reached(&st, QueryLane::Fast, grpc));
        // The lane limit still applies to a pool worker.
        assert!(gov.waiter_cap_reached(&state(32, 0), QueryLane::Heavy, grpc));
        // A one-worker pool never waits.
        let single = WaitClass::BoundedPool {
            pool: WorkerPool::Grpc,
            size: 1,
        };
        assert!(gov.waiter_cap_reached(&state(0, 0), QueryLane::Fast, single));
    }

    #[test]
    fn per_connection_waiters_queue_past_the_lane_limit_and_finish_in_turn() {
        let gov = Arc::new(QueryConcurrencyGovernor::with_lanes(4, 1));
        let held = gov.try_acquire_lane(QueryLane::Heavy).expect("first heavy permit");
        let handles: Vec<_> = (0..3)
            .map(|_| {
                let g = Arc::clone(&gov);
                std::thread::spawn(move || {
                    set_thread_wait_class(WaitClass::PerConnection);
                    let permit = g.acquire_lane_timeout(QueryLane::Heavy, Duration::from_secs(10));
                    let ok = permit.is_some();
                    std::thread::sleep(Duration::from_millis(5));
                    drop(permit);
                    ok
                })
            })
            .collect();
        wait_until("3 per-connection heavy waiters", &gov, |s| s.heavy_waiting == 3);
        assert_eq!(gov.snapshot().heavy_rejected_total, 0);

        // An unclassified caller at the same moment is still refused at once.
        assert!(gov
            .acquire_lane_timeout(QueryLane::Heavy, Duration::from_secs(10))
            .is_none());
        assert_eq!(gov.snapshot().heavy_rejected_total, 1);

        drop(held);
        for h in handles {
            assert!(h.join().unwrap(), "every queued per-connection query gets a permit");
        }
        let snap = gov.snapshot();
        assert_eq!(snap.heavy_acquired_total, 4);
        assert_eq!(snap.heavy_rejected_total, 1);
        assert_eq!(snap.heavy_waiting, 0);
        assert_eq!(snap.heavy_active, 0);
    }

    #[test]
    fn bounded_pool_worker_is_refused_at_half_its_pool_and_counts_release() {
        // Two fast permits, so the fast lane allows 2 waiters: only the pool share can refuse.
        let gov = Arc::new(QueryConcurrencyGovernor::with_lanes(2, 1));
        let held = (
            gov.try_acquire_lane(QueryLane::Fast).expect("first permit"),
            gov.try_acquire_lane(QueryLane::Fast).expect("second permit"),
        );
        let g = Arc::clone(&gov);
        let waiter = std::thread::spawn(move || {
            set_thread_wait_class(WaitClass::BoundedPool {
                pool: WorkerPool::Grpc,
                size: 2,
            });
            g.acquire_lane_timeout(QueryLane::Fast, Duration::from_secs(10)).is_some()
        });
        wait_until("one gRPC worker waiting", &gov, |s| s.fast_waiting == 1);
        let g = Arc::clone(&gov);
        let refused = std::thread::spawn(move || {
            set_thread_wait_class(WaitClass::BoundedPool {
                pool: WorkerPool::Grpc,
                size: 2,
            });
            g.acquire_lane_timeout(QueryLane::Fast, Duration::from_secs(10)).is_none()
        })
        .join()
        .unwrap();
        assert!(refused, "the second of 2 gRPC workers must not wait");
        drop(held);
        assert!(waiter.join().unwrap());
        let st = gov.state.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(st.pool_active, [0, 0], "pool counts return to zero once permits drop");
        assert_eq!(st.pool_waiting, [0, 0]);
    }

    #[test]
    fn cancelled_per_connection_waiter_is_not_counted_as_rejected() {
        let gov = Arc::new(QueryConcurrencyGovernor::with_lanes(2, 1));
        let held = gov.try_acquire_lane(QueryLane::Heavy).expect("heavy permit");
        let cancel = Arc::new(AtomicBool::new(false));
        let (g, c) = (Arc::clone(&gov), Arc::clone(&cancel));
        let waiter = std::thread::spawn(move || {
            set_thread_wait_class(WaitClass::PerConnection);
            g.acquire_lane_timeout_with_cancel(QueryLane::Heavy, Duration::from_secs(30), Some(&*c))
                .is_none()
        });
        wait_until("one heavy waiter", &gov, |s| s.heavy_waiting == 1);
        cancel.store(true, AtomicOrdering::Release);
        assert!(waiter.join().unwrap());
        let snap = gov.snapshot();
        assert_eq!(snap.heavy_rejected_total, 0);
        assert_eq!(snap.heavy_waiting, 0);
        drop(held);
    }

    /// A per-connection query queued past the lane waiter limit is refused once its own timeout
    /// passes (PostgreSQL wire answers it 53000), and each one is counted as rejected.
    #[test]
    fn per_connection_waiters_past_the_lane_limit_are_rejected_when_their_timeout_passes() {
        let gov = Arc::new(QueryConcurrencyGovernor::with_lanes(2, 1));
        let held = gov.try_acquire_lane(QueryLane::Heavy).expect("heavy permit");
        let waiters: Vec<_> = (0..3)
            .map(|_| {
                let g = Arc::clone(&gov);
                std::thread::spawn(move || {
                    set_thread_wait_class(WaitClass::PerConnection);
                    let started = Instant::now();
                    let refused = g
                        .acquire_lane_timeout(QueryLane::Heavy, Duration::from_millis(300))
                        .is_none();
                    (refused, started.elapsed())
                })
            })
            .collect();
        for w in waiters {
            let (refused, waited) = w.join().unwrap();
            assert!(refused, "a query that never gets a permit is refused after its timeout");
            assert!(
                waited >= Duration::from_millis(300),
                "the query waited its full timeout, not refused at once: {waited:?}"
            );
        }
        let snap = gov.snapshot();
        assert_eq!(snap.heavy_rejected_total, 3);
        assert_eq!(snap.heavy_waiting, 0);
        assert_eq!(snap.heavy_acquired_total, 1);
        drop(held);
    }

    #[test]
    fn http_worker_pool_size_setter_maps_to_a_bounded_pool() {
        set_http_worker_pool_size(6);
        assert_eq!(
            thread_wait_class(),
            WaitClass::BoundedPool {
                pool: WorkerPool::Http,
                size: 6
            }
        );
        set_http_worker_pool_size(0);
        assert_eq!(thread_wait_class(), WaitClass::Unclassified);
    }

    #[test]
    fn heavy_array_lambda_queries_classify_heavy_and_leave_bounded_pool_headroom() {
        for sql in [
            "SELECT arraySum(arrayMap(x -> arraySum(range(100000)), range(10000)))",
            "SELECT length(arrayFlatten(arrayMap(x -> range(100000), range(100000))))",
            "SELECT arrayFilter(x -> x > 10, range(1000))",
            "SELECT arrayFold((acc, x) -> acc + x, range(1000), 0)",
            "SELECT arraySort(x -> -x, range(1000))",
            "SELECT arrayZip(range(100), range(100))",
            "SELECT arraySum(x -> x + 1, [1, 2, 3])",
            "SELECT arrayExists(x -> x = 2, [1, 2, 3])",
            "SELECT arrayCount(x -> x > 0, [1, 2, 3])",
            "SELECT arrayAll(x -> x > 0, [1, 2, 3])",
            "SELECT arrayFirst(x -> x > 0, [1, 2, 3])",
            "SELECT arrayLast(x -> x > 0, [1, 2, 3])",
            "SELECT arrayMin([1, 2, 3])",
            "SELECT arrayMax([1, 2, 3])",
            "SELECT arrayReduce('sum', [1, 2, 3])",
            "SELECT arrayJoin([1, 2, 3])",
            "SELECT range(1000)",
            "SELECT customHigherOrder(x -> x + 1, col) FROM spans",
            "SELECT countIf(match(concat(s, s), '(a|b)+z')) FROM p",
            "SELECT countIf(regexp_like(s, '(a|b)+z')) FROM p",
            "SELECT extractAll(s, '[0-9]+') FROM p",
            "SELECT countMatches(s, '[0-9]+') FROM p",
        ] {
            let adm = classify_query_admission(sql);
            assert_eq!(adm.lane, QueryLane::Heavy, "{sql}");
            assert!(adm.reserve_pool_headroom, "must reserve headroom: {sql}");
        }
        // Fulltext/payload scan heavy queries stay on the heavy lane without consuming the
        // extra array/lambda bounded-pool headroom reservation.
        for scan_sql in [
            "SELECT id FROM spans WHERE positionCaseInsensitive(output, 'tok_9042') > 0",
            "SELECT id FROM spans WHERE SEARCH_TEXT('tok_9042')",
            "SELECT id FROM spans WHERE output ILIKE '%tok%'",
            "SELECT id FROM spans WHERE ANY_ATTR_CONTAINS('tok')",
            "SELECT id FROM spans WHERE SIMILAR_TO 'tok'",
        ] {
            let adm = classify_query_admission(scan_sql);
            assert_eq!(adm.lane, QueryLane::Heavy, "{scan_sql}");
            assert!(
                !adm.reserve_pool_headroom,
                "fulltext/scan query must not trigger array/lambda headroom reservation: {scan_sql}"
            );
        }
        // Combining a fulltext scan with an array/range expression must still reserve headroom.
        let mixed_sql = "SELECT arraySum(range(1000)) FROM spans WHERE positionCaseInsensitive(output, 'tok') > 0";
        let mixed_adm = classify_query_admission(mixed_sql);
        assert_eq!(mixed_adm.lane, QueryLane::Heavy);
        assert!(mixed_adm.reserve_pool_headroom);
        // String literals, comments, JSON field extraction (`->'key'` / `->>'key'`), and plain
        // filtered count(*) stay on the fast lane.
        for fast_sql in [
            "SELECT 'a -> b', 'range' FROM spans -- arraySum",
            "SELECT count(*) FROM p WHERE grp = 3",
            "SELECT attributes->'service.name' FROM spans",
            "SELECT attributes->>'service.name' FROM spans WHERE attributes->'env' = 'prod'",
            "SELECT COALESCE(attributes->'service.name', 'unknown') FROM spans",
            "SELECT doc -> 'nested' -> 'value' FROM events",
        ] {
            let adm = classify_query_admission(fast_sql);
            assert_eq!(adm.lane, QueryLane::Fast, "{fast_sql}");
            assert!(!adm.reserve_pool_headroom, "{fast_sql}");
        }
        // A 4-worker HTTP pool must reserve at least 1 worker free of heavy array/lambda queries
        // so /healthz, KILL QUERY, and fast SELECT 1 remain responsive.
        let heavy_array_sql = "SELECT arraySum(arrayMap(x -> arraySum(range(100000)), range(10000)))";
        let pci_sql = "SELECT id FROM spans WHERE positionCaseInsensitive(output, 'tok_9042') > 0";
        let gov = QueryConcurrencyGovernor::with_lanes(16, 4);
        set_http_worker_pool_size(4);
        let p1 = gov.try_acquire_for_sql(heavy_array_sql).expect("1st heavy array");
        let p2 = gov.try_acquire_for_sql(heavy_array_sql).expect("2nd heavy array");
        let p3 = gov.try_acquire_for_sql(heavy_array_sql).expect("3rd heavy array");
        assert!(
            gov.try_acquire_for_sql(heavy_array_sql).is_none(),
            "4th heavy array query on a 4-worker HTTP pool must not consume the last worker"
        );
        assert!(
            gov.try_acquire_for_sql(mixed_sql).is_none(),
            "mixed fulltext+array query on a 4-worker HTTP pool must also respect headroom"
        );
        // Fast lane (e.g. SELECT 1) can still acquire immediately.
        let fast = gov.try_acquire_for_sql("SELECT 1").expect("fast lane stays available");
        drop(fast);
        drop((p1, p2, p3));
        // Fulltext/scan queries can still use up to max_heavy (4) on a 4-worker HTTP pool.
        let s1 = gov.try_acquire_for_sql(pci_sql).expect("1st scan");
        let s2 = gov.try_acquire_for_sql(pci_sql).expect("2nd scan");
        let s3 = gov.try_acquire_for_sql(pci_sql).expect("3rd scan");
        let s4 = gov.try_acquire_for_sql(pci_sql).expect("4th scan");
        assert!(
            gov.try_acquire_for_sql(pci_sql).is_none(),
            "5th scan query must still respect max_heavy=4"
        );
        drop((s1, s2, s3, s4));
        set_http_worker_pool_size(0);
    }

    #[test]
    fn bounded_pool_allows_n_minus_1_concurrent_heavy_queries() {
        let heavy_array_sql = "SELECT arraySum(arrayMap(x -> x + 1, range(1000)))";
        let pci_sql = "SELECT id FROM spans WHERE positionCaseInsensitive(output, 'tok_9042') > 0";
        for pool_size in [2usize, 4, 8] {
            let gov = Arc::new(QueryConcurrencyGovernor::with_lanes(16, 16));
            let n = pool_size - 1;
            let barrier = Arc::new(std::sync::Barrier::new(n));
            let handles: Vec<_> = (0..n)
                .map(|_| {
                    let g = Arc::clone(&gov);
                    let b = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        set_http_worker_pool_size(pool_size);
                        let permit = g
                            .acquire_for_sql_timeout(heavy_array_sql, Duration::from_secs(2))
                            .expect("N-1 concurrent heavy array queries must succeed");
                        b.wait();
                        drop(permit);
                        set_http_worker_pool_size(0);
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
            let st = gov.state.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(st.pool_active, [0, 0]);
            assert_eq!(st.pool_waiting, [0, 0]);
            drop(st);

            let scan_barrier = Arc::new(std::sync::Barrier::new(pool_size));
            let scan_handles: Vec<_> = (0..pool_size)
                .map(|_| {
                    let g = Arc::clone(&gov);
                    let b = Arc::clone(&scan_barrier);
                    std::thread::spawn(move || {
                        set_http_worker_pool_size(pool_size);
                        let permit = g
                            .acquire_for_sql_timeout(pci_sql, Duration::from_secs(2))
                            .expect("fulltext/scan queries below max_heavy must all succeed");
                        b.wait();
                        drop(permit);
                        set_http_worker_pool_size(0);
                    })
                })
                .collect();
            for h in scan_handles {
                h.join().unwrap();
            }
            let st = gov.state.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(st.pool_active, [0, 0]);
            assert_eq!(st.pool_waiting, [0, 0]);
        }
    }

    #[test]
    fn replicated_apply_never_waits_for_saturated_heavy_governor() {
        let gov = QueryConcurrencyGovernor::with_lanes(4, 2).with_max_waiting(1);
        let h1 = gov.try_acquire_lane(QueryLane::Heavy).expect("slot 1");
        let h2 = gov.try_acquire_lane(QueryLane::Heavy).expect("slot 2");
        let f1 = gov.try_acquire_lane(QueryLane::Fast).expect("slot 3");
        let f2 = gov.try_acquire_lane(QueryLane::Fast).expect("slot 4");
        assert!(
            gov.try_acquire_for_sql("SELECT * FROM spans WHERE output_text LIKE '%timeout%'")
                .is_none(),
            "normal caller must see saturated governor"
        );
        let before = gov.snapshot();

        // 1. Inside ReplicatedApplyGuard: LIKE, ILIKE, and multi-key GROUP BY are exempt immediately.
        {
            let _apply = crate::engine::ReplicatedApplyGuard::enter(0);
            for sql in [
                "SELECT * FROM spans WHERE output_text LIKE '%timeout%'",
                "SELECT * FROM spans WHERE output_text ILIKE '%err%'",
                "SELECT trace_id, model, count() FROM spans GROUP BY trace_id, model",
                "SELECT 1",
            ] {
                let p = gov
                    .acquire_for_sql_timeout(sql, Duration::ZERO)
                    .expect("replicated apply must be exempt from saturated governor immediately");
                assert!(p.exempt);
                let p_try = gov
                    .try_acquire_for_sql(sql)
                    .expect("replicated apply try_acquire must be exempt immediately");
                assert!(p_try.exempt);
                drop((p, p_try));
            }
        }

        // 2. Inside Raft apply entry scope (even without ReplicatedApplyGuard): also exempt.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 42, || {
            let p = gov
                .acquire_for_sql_timeout(
                    "SELECT trace_id, model, count() FROM spans GROUP BY trace_id, model",
                    Duration::ZERO,
                )
                .expect("raft apply entry must be exempt from saturated governor immediately");
            assert!(p.exempt);
        });

        let after = gov.snapshot();
        assert_eq!(after.active, before.active);
        assert_eq!(after.rejected_total, before.rejected_total);
        drop((h1, h2, f1, f2));
    }

    #[test]
    fn replicated_apply_http_handler_succeeds_while_global_heavy_lane_saturated() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_apply_exempt_{}_{}",
            std::process::id(),
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = crate::TrajectDb::open(crate::DbConfig::new(&dir)).unwrap();
        let gov = global_query_governor();
        let mut held = Vec::new();
        while let Some(p) = gov.try_acquire_lane(QueryLane::Heavy) {
            held.push(p);
        }
        assert!(
            gov.try_acquire_lane(QueryLane::Heavy).is_none(),
            "global heavy lane must be saturated"
        );

        let admin = crate::engine::AuthenticatedPrincipal {
            actor: "raft-apply".into(),
            resolved_role: None,
            is_admin: true,
            is_superuser: true,
            can_write: true,
            tenant_scopes: vec!["*".into()],
            unscoped_single_tenant: true,
            auth_method: "replicated_apply",
            forwarding_credential: None,
        };
        let req_like = crate::server::http::HttpRequest {
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: br#"{"query":"SELECT count() FROM spans WHERE name LIKE '%x%'"}"#.to_vec(),
        };
        let req_group = crate::server::http::HttpRequest {
            method: "POST".into(),
            path: "/".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: b"SELECT trace_id, model, count() FROM spans GROUP BY trace_id, model".to_vec(),
        };

        let t0 = Instant::now();
        let (r1, r2) = crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 99, || {
            let _apply = crate::engine::ReplicatedApplyGuard::enter(0);
            (
                routes::handle_request_with_principal(&db, &req_like, admin.clone()),
                routes::handle_request_with_principal(&db, &req_group, admin),
            )
        });
        drop(held);
        assert_eq!(r1.status, 200, "replicated LIKE apply failed: {}", String::from_utf8_lossy(&r1.body));
        assert_eq!(r2.status, 200, "replicated GROUP BY apply failed: {}", String::from_utf8_lossy(&r2.body));
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "replicated apply waited on saturated heavy lane: {:?}",
            t0.elapsed()
        );
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn high_history_tenant_ages_and_does_not_starve_and_decays_over_time() {
        let gov = Arc::new(QueryConcurrencyGovernor::with_lanes(8, 1));
        let veteran_key = tenant_key_for(Some("tenant_veteran"));
        {
            let mut st = gov.state.lock().unwrap();
            st.record_tenant_service(veteran_key, MAX_SERVICE_DEBIT_US * 10);
            assert_eq!(
                st.tenant_service.get(&veteran_key).unwrap().service_us,
                MAX_SERVICE_DEBIT_US,
                "service debit must be capped at sliding-window ceiling"
            );
        }

        // Hold the only heavy slot while veteran queues, then keep fresh tenants arriving.
        let _fresh_init = QueryTenantGuard::enter("fresh_holder", None);
        let holder = gov.try_acquire_lane(QueryLane::Heavy).expect("initial slot");
        drop(_fresh_init);

        let g_vet = Arc::clone(&gov);
        let vet_done = Arc::new(AtomicBool::new(false));
        let vet_done_c = Arc::clone(&vet_done);
        let vet_handle = std::thread::spawn(move || {
            set_thread_wait_class(WaitClass::PerConnection);
            let _tg = QueryTenantGuard::enter("tenant_veteran", None);
            let t0 = Instant::now();
            let p = g_vet
                .acquire_lane_timeout(QueryLane::Heavy, Duration::from_secs(4))
                .expect("veteran tenant must not starve to timeout");
            let elapsed = t0.elapsed();
            vet_done_c.store(true, AtomicOrdering::Release);
            drop(p);
            elapsed
        });
        wait_until("veteran waiter queued", &gov, |s| s.heavy_waiting == 1);

        // Stream continuous fresh tenants on the single slot; veteran must still be admitted once
        // its aged debit reaches 0 (~700 ms).
        let g_stream = Arc::clone(&gov);
        let vet_done_s = Arc::clone(&vet_done);
        let stream_handle = std::thread::spawn(move || {
            set_thread_wait_class(WaitClass::PerConnection);
            let mut idx = 0usize;
            while !vet_done_s.load(AtomicOrdering::Acquire) && idx < 40 {
                let _tg = QueryTenantGuard::enter(format!("fresh_{idx}"), None);
                if let Some(p) =
                    g_stream.acquire_lane_timeout(QueryLane::Heavy, Duration::from_millis(200))
                {
                    std::thread::sleep(Duration::from_millis(35));
                    drop(p);
                }
                idx += 1;
            }
        });
        std::thread::sleep(Duration::from_millis(20));
        drop(holder);

        let vet_elapsed = vet_handle.join().unwrap();
        stream_handle.join().unwrap();
        assert!(
            vet_elapsed < Duration::from_secs(2),
            "veteran tenant waited too long despite aging: {vet_elapsed:?}"
        );

        // Time-based decay halves and eventually clears idle service history.
        let mut st = gov.state.lock().unwrap();
        st.record_tenant_service(veteran_key, MAX_SERVICE_DEBIT_US);
        let base = Instant::now();
        st.last_decay_at = Some(base);
        st.maybe_decay_service(base + SERVICE_DECAY_INTERVAL);
        assert_eq!(
            st.tenant_service.get(&veteran_key).unwrap().service_us,
            MAX_SERVICE_DEBIT_US >> 1
        );
        st.maybe_decay_service(base + SERVICE_DECAY_INTERVAL * 30);
        assert!(st.tenant_service.is_empty());
        assert_eq!(st.run_service_total_entries, 0);
    }

    #[test]
    fn tracking_maps_stay_bounded_and_isolate_client_run_id_spam() {
        let gov = QueryConcurrencyGovernor::with_lanes(16, 4);

        // Seed a legitimate victim tenant with 2 runs.
        for r in ["legit_1", "legit_2"] {
            let _tg = QueryTenantGuard::enter("tenant_legit", Some(r.into()));
            let p = gov.try_acquire_lane(QueryLane::Fast).expect("legit");
            drop(p);
        }

        // One noisy tenant floods 500 distinct oversized client-chosen run IDs.
        for i in 0..500usize {
            let huge_run = format!("client_run_{i}_{}", "x".repeat(4096));
            let _tg = QueryTenantGuard::enter("tenant_spammer", Some(huge_run));
            let ctx = current_query_tenant_context().unwrap();
            assert!(
                ctx.run_id.as_ref().unwrap().len() <= MAX_RUN_ID_BYTES,
                "run_id in thread context must be length-bounded"
            );
            let p = gov.try_acquire_lane(QueryLane::Fast).expect("spammer");
            drop(p);
        }
        {
            let st = gov.state.lock().unwrap();
            let spam_tk = tenant_key_for(Some("tenant_spammer"));
            let legit_tk = tenant_key_for(Some("tenant_legit"));
            assert!(
                st.tenant_run_service.get(&spam_tk).unwrap().len() <= MAX_TRACKED_RUNS_PER_TENANT,
                "single tenant must be capped at MAX_TRACKED_RUNS_PER_TENANT"
            );
            assert_eq!(
                st.tenant_run_service.get(&legit_tk).unwrap().len(),
                2,
                "spammer run flood must not evict another tenant's run history"
            );
        }

        // Flood 6,000 distinct tenants with distinct run IDs: both tables stay strictly bounded.
        for i in 0..6_000usize {
            let _tg = QueryTenantGuard::enter(format!("tenant_{i}"), Some(format!("run_{i}")));
            let p = gov.try_acquire_lane(QueryLane::Fast).expect("tenant");
            drop(p);
        }
        assert!(
            gov.tracked_tenant_entries() <= MAX_TRACKED_TENANT_SERVICE_ENTRIES,
            "tenant_service exceeded cap: {}",
            gov.tracked_tenant_entries()
        );
        assert!(
            gov.tracked_run_entries() <= MAX_TRACKED_RUN_SERVICE_ENTRIES,
            "tenant_run_service exceeded cap: {}",
            gov.tracked_run_entries()
        );
        let st = gov.state.lock().unwrap();
        let actual_sum: usize = st.tenant_run_service.values().map(HashMap::len).sum();
        assert_eq!(st.run_service_total_entries, actual_sum);
    }

    #[test]
    fn unattributed_caller_cannot_jump_ahead_of_idle_authenticated_tenant() {
        let gov = Arc::new(QueryConcurrencyGovernor::with_lanes(4, 1));
        // Unattributed caller holds the only heavy slot; another unattributed caller queues,
        // then an idle authenticated tenant queues. The idle authenticated tenant must win first.
        let h1 = gov.try_acquire_lane(QueryLane::Heavy).expect("unattr slot");
        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        let g_u = Arc::clone(&gov);
        let o_u = Arc::clone(&order);
        let unattr_waiter = std::thread::spawn(move || {
            set_thread_wait_class(WaitClass::PerConnection);
            let p = g_u
                .acquire_lane_timeout(QueryLane::Heavy, Duration::from_secs(5))
                .expect("unattr waiter");
            o_u.lock().unwrap().push("unattributed");
            std::thread::sleep(Duration::from_millis(10));
            drop(p);
        });
        wait_until("unattributed waiter queued", &gov, |s| s.heavy_waiting == 1);

        let g_t = Arc::clone(&gov);
        let o_t = Arc::clone(&order);
        let tenant_waiter = std::thread::spawn(move || {
            set_thread_wait_class(WaitClass::PerConnection);
            let _tg = QueryTenantGuard::enter("tenant_victim", None);
            let p = g_t
                .acquire_lane_timeout(QueryLane::Heavy, Duration::from_secs(5))
                .expect("tenant waiter");
            o_t.lock().unwrap().push("tenant_victim");
            drop(p);
        });
        wait_until("both waiters queued", &gov, |s| s.heavy_waiting == 2);

        // Give h1 measurable service time (> 1ms) so unattributed bucket has strictly higher debit
        // than idle tenant_victim upon release!
        std::thread::sleep(Duration::from_millis(5));
        drop(h1);

        tenant_waiter.join().unwrap();
        unattr_waiter.join().unwrap();
        let res = order.lock().unwrap().clone();
        assert_eq!(
            res.first().copied(),
            Some("tenant_victim"),
            "idle authenticated tenant must beat busy unattributed bucket; order={res:?}"
        );
    }
}
