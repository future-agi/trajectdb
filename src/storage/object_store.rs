//! Pluggable ObjectStore abstraction for local filesystem, in-memory ephemeral mode,
//! and S3-compatible HTTP object stores (with full pure-Rust AWS SigV4 request signing).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::codec::base64::hex_encode;
use crate::crypto::blake3::{hmac_sha256, sha256};
use crate::crypto::tls::{MaybeTlsStream, TlsClientConfig};
use crate::error::{DbError, Result};

/// Default maximum gap between adjacent byte ranges to coalesce into a single ObjectStore GET (`128 KiB`).
pub const DEFAULT_COALESCE_MAX_GAP_BYTES: u64 = 128 * 1024;
/// Default maximum merged byte length for a single coalesced ObjectStore GET (`4 MiB`).
pub const DEFAULT_COALESCE_MAX_MERGED_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum concurrent worker threads for parallel multi-range coalesced ObjectStore fetches
/// (capped at 3 to avoid GCS/S3 TLS handshake burst storms when 8 shards × multi-segment queries
/// run concurrently while still delivering 3× speedup across 2–3 disjoint column/attribute clusters).
const MAX_PARALLEL_COALESCE_WORKERS: usize = 3;

/// Default minimum adaptive hedge delay for cold object-store Range-GETs (`180 ms`).
pub const DEFAULT_HEDGE_MIN_DELAY_MS: u64 = 180;
/// Default maximum adaptive hedge delay for cold object-store Range-GETs (`1,500 ms`).
pub const DEFAULT_HEDGE_MAX_DELAY_MS: u64 = 1_500;
/// Default concurrent hedged request budget ratio (`15%` cap prevents retry amplification storms).
pub const DEFAULT_HEDGE_MAX_RATIO_PCT: u64 = 15;
const HEDGE_SAMPLE_WINDOW: usize = 256;
const HEDGE_COLD_START_MIN_SAMPLES: usize = 8;

/// Configuration for Dean & Barroso ("The Tail at Scale", CACM 2013) adaptive hedged Range-GETs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HedgeConfig {
    /// Enable adaptive hedged Range-GETs (default `true`; disabled if `TRAJECTDB_DISABLE_HEDGE=1`).
    pub enabled: bool,
    /// Lower clamp for rolling P95 hedge trigger delay in milliseconds (`TRAJECTDB_HEDGE_MIN_MS`).
    pub min_delay_ms: u64,
    /// Upper clamp for rolling P95 hedge trigger delay in milliseconds (`TRAJECTDB_HEDGE_MAX_MS`).
    pub max_delay_ms: u64,
    /// Maximum percentage of concurrent requests allowed to spawn a backup hedge (`15` = 15%).
    pub max_hedge_ratio_pct: u64,
}

impl Default for HedgeConfig {
    fn default() -> Self {
        Self::from_env()
    }
}

impl HedgeConfig {
    /// Construct hedge config honoring `TRAJECTDB_DISABLE_HEDGE`, `TRAJECTDB_HEDGE_MIN_MS`,
    /// `TRAJECTDB_HEDGE_MAX_MS`, and optional `TRAJECTDB_HEDGE_MAX_RATIO_PCT`.
    pub fn from_env() -> Self {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    /// Deterministic environment parser used by [`HedgeConfig::from_env`] and unit tests.
    pub fn from_env_with<F>(get_var: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let disabled = get_var("TRAJECTDB_DISABLE_HEDGE").is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        });
        let min_delay_ms = get_var("TRAJECTDB_HEDGE_MIN_MS")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_HEDGE_MIN_DELAY_MS)
            .max(1);
        let max_delay_ms = get_var("TRAJECTDB_HEDGE_MAX_MS")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_HEDGE_MAX_DELAY_MS)
            .max(min_delay_ms);
        let max_hedge_ratio_pct = get_var("TRAJECTDB_HEDGE_MAX_RATIO_PCT")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_HEDGE_MAX_RATIO_PCT)
            .min(100);
        Self {
            enabled: !disabled,
            min_delay_ms,
            max_delay_ms,
            max_hedge_ratio_pct,
        }
    }

    /// Return a config with hedging explicitly disabled.
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            min_delay_ms: DEFAULT_HEDGE_MIN_DELAY_MS,
            max_delay_ms: DEFAULT_HEDGE_MAX_DELAY_MS,
            max_hedge_ratio_pct: DEFAULT_HEDGE_MAX_RATIO_PCT,
        }
    }

    /// Return an enabled config with explicit `[min_delay_ms, max_delay_ms]` and ratio cap.
    pub fn new(min_delay_ms: u64, max_delay_ms: u64, max_hedge_ratio_pct: u64) -> Self {
        let min_ms = min_delay_ms.max(1);
        let max_ms = max_delay_ms.max(min_ms);
        Self {
            enabled: true,
            min_delay_ms: min_ms,
            max_delay_ms: max_ms,
            max_hedge_ratio_pct: max_hedge_ratio_pct.min(100),
        }
    }

    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    pub fn with_min_delay_ms(mut self, min_delay_ms: u64) -> Self {
        self.min_delay_ms = min_delay_ms.max(1);
        self.max_delay_ms = self.max_delay_ms.max(self.min_delay_ms);
        self
    }

    pub fn with_max_delay_ms(mut self, max_delay_ms: u64) -> Self {
        self.max_delay_ms = max_delay_ms.max(self.min_delay_ms);
        self
    }

    pub fn with_max_hedge_ratio_pct(mut self, pct: u64) -> Self {
        self.max_hedge_ratio_pct = pct.min(100);
        self
    }
}

/// Snapshot of adaptive hedging metrics from [`HedgeTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HedgeStats {
    pub requests_total: u64,
    pub hedges_fired: u64,
    pub hedges_won: u64,
    pub p95_us: u64,
}

/// RAII concurrency guard that decrements `hedges_inflight` on `Drop`.
#[derive(Debug)]
pub struct HedgeBudgetGuard {
    hedges_inflight: Arc<AtomicUsize>,
}

impl Drop for HedgeBudgetGuard {
    fn drop(&mut self) {
        self.hedges_inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII concurrency guard that decrements `total_inflight` on `Drop`.
#[derive(Debug)]
pub struct HedgeRequestGuard {
    total_inflight: Arc<AtomicUsize>,
}

impl Drop for HedgeRequestGuard {
    fn drop(&mut self) {
        self.total_inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Lock-free rolling 256-sample tail-latency tracker & concurrency-budgeted hedge controller.
///
/// Tracks recent successful Range-GET durations in microseconds in a fixed `[AtomicU64; 256]` ring
/// and bounds concurrent hedged requests to `max_hedge_ratio_pct` (while always permitting 1 hedge
/// on a single straggler when `hedges_inflight == 0`) to eliminate multi-second tail stalls without
/// triggering retry amplification storms.
pub struct HedgeTracker {
    config: HedgeConfig,
    samples: [AtomicU64; HEDGE_SAMPLE_WINDOW],
    cursor: AtomicUsize,
    total_inflight: Arc<AtomicUsize>,
    hedges_inflight: Arc<AtomicUsize>,
    requests_total: AtomicU64,
    hedges_fired: AtomicU64,
    hedges_won: AtomicU64,
}

impl HedgeTracker {
    pub fn new(config: HedgeConfig) -> Self {
        let min_ms = config.min_delay_ms.max(1);
        let max_ms = config.max_delay_ms.max(min_ms);
        let normalized = HedgeConfig {
            enabled: config.enabled,
            min_delay_ms: min_ms,
            max_delay_ms: max_ms,
            max_hedge_ratio_pct: config.max_hedge_ratio_pct.min(100),
        };
        Self {
            config: normalized,
            samples: std::array::from_fn(|_| AtomicU64::new(0)),
            cursor: AtomicUsize::new(0),
            total_inflight: Arc::new(AtomicUsize::new(0)),
            hedges_inflight: Arc::new(AtomicUsize::new(0)),
            requests_total: AtomicU64::new(0),
            hedges_fired: AtomicU64::new(0),
            hedges_won: AtomicU64::new(0),
        }
    }

    pub fn from_env() -> Self {
        Self::new(HedgeConfig::from_env())
    }

    #[inline]
    pub fn config(&self) -> HedgeConfig {
        self.config
    }

    #[inline]
    pub fn enabled(&self) -> bool {
        self.config.enabled
    }

    /// Track an active in-flight Range-GET request; decrements `total_inflight` on `Drop`.
    pub fn enter_request(&self) -> HedgeRequestGuard {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        self.total_inflight.fetch_add(1, Ordering::AcqRel);
        HedgeRequestGuard {
            total_inflight: Arc::clone(&self.total_inflight),
        }
    }

    /// Record a successful Range-GET latency in the lock-free 256-sample rolling ring.
    pub fn record_latency(&self, elapsed: Duration) {
        let us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX).max(1);
        let slot = self.cursor.fetch_add(1, Ordering::Relaxed) & (HEDGE_SAMPLE_WINDOW - 1);
        self.samples[slot].store(us, Ordering::Relaxed);
    }

    /// Increment count of dispatched backup hedge requests.
    pub fn record_hedge_fired(&self) {
        self.hedges_fired.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment count of requests where the backup hedge returned a valid payload before primary.
    pub fn record_hedge_won(&self) {
        self.hedges_won.fetch_add(1, Ordering::Relaxed);
    }

    fn compute_rolling_p95_us(&self) -> (usize, u64) {
        let count = self.cursor.load(Ordering::Relaxed).min(HEDGE_SAMPLE_WINDOW);
        if count == 0 {
            return (0, 0);
        }
        let mut vals = Vec::with_capacity(count);
        for slot in &self.samples[..count] {
            let v = slot.load(Ordering::Relaxed);
            if v > 0 {
                vals.push(v);
            }
        }
        if vals.is_empty() {
            return (0, 0);
        }
        vals.sort_unstable();
        let idx = ((vals.len() * 95).div_ceil(100))
            .saturating_sub(1)
            .min(vals.len() - 1);
        (vals.len(), vals[idx])
    }

    /// Compute current adaptive hedge trigger delay: rolling P95 clamped to
    /// `[min_delay_ms, max_delay_ms]`, or `min_delay_ms` during cold start (`< 8` samples).
    pub fn hedge_delay(&self) -> Duration {
        let (sample_count, p95_us) = self.compute_rolling_p95_us();
        if sample_count < HEDGE_COLD_START_MIN_SAMPLES {
            return Duration::from_millis(self.config.min_delay_ms);
        }
        let min_us = self.config.min_delay_ms.saturating_mul(1_000);
        let max_us = self.config.max_delay_ms.saturating_mul(1_000);
        Duration::from_micros(p95_us.clamp(min_us, max_us))
    }

    /// Attempt to acquire a concurrency permit for firing a backup hedge request.
    ///
    /// Grants a permit ONLY if hedging is enabled (`max_hedge_ratio_pct > 0`) AND EITHER:
    /// - `hedges_inflight == 0` (a single straggler on a quiet query ALWAYS gets hedged), OR
    /// - `(hedges_inflight + 1) * 100 <= max(total_inflight, 1) * max_hedge_ratio_pct`.
    pub fn try_acquire_hedge_budget(&self) -> Option<HedgeBudgetGuard> {
        if !self.config.enabled || self.config.max_hedge_ratio_pct == 0 {
            return None;
        }
        let total = self.total_inflight.load(Ordering::Acquire).max(1) as u64;
        let ratio = self.config.max_hedge_ratio_pct;
        loop {
            let cur = self.hedges_inflight.load(Ordering::Acquire);
            let allowed = cur == 0
                || ((cur as u64)
                    .saturating_add(1)
                    .saturating_mul(100)
                    <= total.saturating_mul(ratio));
            if !allowed {
                return None;
            }
            if self
                .hedges_inflight
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(HedgeBudgetGuard {
                    hedges_inflight: Arc::clone(&self.hedges_inflight),
                });
            }
        }
    }

    /// Return `(total_inflight, hedges_inflight)` concurrency counts.
    pub fn inflight_counts(&self) -> (usize, usize) {
        (
            self.total_inflight.load(Ordering::Acquire),
            self.hedges_inflight.load(Ordering::Acquire),
        )
    }

    /// Atomic snapshot of hedging counters and rolling P95 latency in microseconds.
    pub fn stats(&self) -> HedgeStats {
        let (_, p95_us) = self.compute_rolling_p95_us();
        HedgeStats {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            hedges_fired: self.hedges_fired.load(Ordering::Relaxed),
            hedges_won: self.hedges_won.load(Ordering::Relaxed),
            p95_us,
        }
    }
}

/// Half-open byte range `[offset, offset + len)` for coalesced multi-range ObjectStore reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ByteRange {
    pub offset: u64,
    pub len: u64,
}

impl ByteRange {
    pub const fn new(offset: u64, len: u64) -> Self {
        Self { offset, len }
    }

    pub const fn end_exclusive(&self) -> Option<u64> {
        self.offset.checked_add(self.len)
    }
}

/// Telemetry from a coalesced multi-range GET proving HTTP/FS GET amplification reduction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CoalescedGetStats {
    pub original_range_requests: usize,
    pub coalesced_get_calls: usize,
    pub requested_bytes: u64,
    pub fetched_bytes: u64,
}

/// One planned contiguous merged byte-range GET covering one or more original `ByteRange` indices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoalescedRangePlan {
    pub offset: u64,
    pub len: u64,
    pub member_indices: Vec<usize>,
}

/// Sort and merge nearby `[offset, offset + len)` byte ranges within `max_gap_bytes`,
/// capping each merged GET at `max_merged_bytes` (while still permitting single ranges larger than
/// `max_merged_bytes` and ranges wholly contained within an already-planned span).
pub fn plan_coalesced_ranges(
    ranges: &[ByteRange],
    max_gap_bytes: u64,
    max_merged_bytes: u64,
) -> Result<Vec<CoalescedRangePlan>> {
    let mut non_empty: Vec<(usize, u64, u64)> = Vec::with_capacity(ranges.len());
    for (idx, r) in ranges.iter().enumerate() {
        let end_exclusive = r.end_exclusive().ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "byte range overflow: offset={} len={}",
                r.offset, r.len
            ))
        })?;
        if r.len > 0 {
            non_empty.push((idx, r.offset, end_exclusive));
        }
    }
    non_empty.sort_unstable_by_key(|&(idx, start, end)| (start, end, idx));

    let mut plans: Vec<CoalescedRangePlan> = Vec::new();
    for (orig_idx, start, end_exclusive) in non_empty {
        if let Some(last) = plans.last_mut() {
            let last_end = last.offset + last.len;
            let within_gap = start <= last_end.saturating_add(max_gap_bytes);
            let new_end = last_end.max(end_exclusive);
            let new_len = new_end - last.offset;
            if within_gap && (end_exclusive <= last_end || new_len <= max_merged_bytes) {
                last.len = new_len;
                last.member_indices.push(orig_idx);
                continue;
            }
        }
        plans.push(CoalescedRangePlan {
            offset: start,
            len: end_exclusive - start,
            member_indices: vec![orig_idx],
        });
    }
    Ok(plans)
}

fn coalesce_and_fetch_ranges<S: ObjectStore + ?Sized>(
    store: &S,
    key: &str,
    ranges: &[ByteRange],
    max_gap_bytes: u64,
    max_merged_bytes: u64,
) -> Result<(Vec<Vec<u8>>, CoalescedGetStats)> {
    if ranges.is_empty() {
        return Ok((Vec::new(), CoalescedGetStats::default()));
    }
    let plans = plan_coalesced_ranges(ranges, max_gap_bytes, max_merged_bytes)?;
    let mut results = vec![Vec::new(); ranges.len()];
    let mut requested_bytes = 0u64;
    for r in ranges {
        requested_bytes = requested_bytes.saturating_add(r.len);
    }

    // Validate & collect all non-empty fetch tasks `(plan_idx, offset, end_inclusive)`.
    let mut fetch_tasks: Vec<(usize, u64, u64)> = Vec::with_capacity(plans.len());
    for (pi, plan) in plans.iter().enumerate() {
        if plan.len == 0 {
            continue;
        }
        let end_inclusive = plan
            .offset
            .checked_add(plan.len - 1)
            .ok_or_else(|| DbError::InvalidArgument("coalesced byte range overflow".into()))?;
        fetch_tasks.push((pi, plan.offset, end_inclusive));
    }

    let mut fetched_slots: Vec<Option<Vec<u8>>> = (0..plans.len()).map(|_| None).collect();
    if fetch_tasks.len() >= 2 {
        let workers = fetch_tasks.len().min(MAX_PARALLEL_COALESCE_WORKERS);
        let next_idx = AtomicUsize::new(0);
        let failed = AtomicBool::new(false);
        let tasks_ref = &fetch_tasks;
        let worker_batches: Vec<Vec<(usize, Result<Vec<u8>>)>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let next_ref = &next_idx;
                let failed_ref = &failed;
                handles.push(s.spawn(move || {
                    let mut local_out: Vec<(usize, Result<Vec<u8>>)> = Vec::new();
                    loop {
                        if failed_ref.load(Ordering::Acquire) {
                            break;
                        }
                        let ti = next_ref.fetch_add(1, Ordering::Relaxed);
                        if ti >= tasks_ref.len() {
                            break;
                        }
                        let (pi, off, end_inc) = tasks_ref[ti];
                        let res = store.get_range(key, off, end_inc);
                        if res.is_err() {
                            failed_ref.store(true, Ordering::Release);
                            local_out.push((pi, res));
                            break;
                        }
                        local_out.push((pi, res));
                    }
                    local_out
                }));
            }
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        vec![(
                            usize::MAX,
                            Err(DbError::Io(std::io::Error::other(
                                "parallel coalesced range worker panicked",
                            ))),
                        )]
                    })
                })
                .collect()
        });

        let mut first_err: Option<(usize, DbError)> = None;
        for batch in worker_batches {
            for (pi, res) in batch {
                match res {
                    Ok(buf) => {
                        if pi < fetched_slots.len() {
                            fetched_slots[pi] = Some(buf);
                        }
                    }
                    Err(e) => {
                        if first_err.as_ref().is_none_or(|(prev_pi, _)| pi < *prev_pi) {
                            first_err = Some((pi, e));
                        }
                    }
                }
            }
        }
        if let Some((_, err)) = first_err {
            return Err(err);
        }
    } else if let Some(&(pi, off, end_inc)) = fetch_tasks.first() {
        fetched_slots[pi] = Some(store.get_range(key, off, end_inc)?);
    }

    let mut coalesced_get_calls = 0usize;
    let mut fetched_bytes = 0u64;
    for (pi, plan) in plans.into_iter().enumerate() {
        let Some(buf) = fetched_slots[pi].take() else {
            continue;
        };
        coalesced_get_calls += 1;
        fetched_bytes = fetched_bytes.saturating_add(buf.len() as u64);

        for orig_idx in plan.member_indices {
            let r = ranges[orig_idx];
            if r.len == 0 {
                continue;
            }
            let rel_start_u64 = r.offset.saturating_sub(plan.offset);
            let rel_start = usize::try_from(rel_start_u64)
                .map_err(|_| DbError::InvalidArgument("byte range offset exceeds usize".into()))?;
            let r_len = usize::try_from(r.len)
                .map_err(|_| DbError::InvalidArgument("byte range length exceeds usize".into()))?;
            if rel_start >= buf.len() {
                results[orig_idx] = Vec::new();
            } else {
                let rel_end = rel_start.saturating_add(r_len).min(buf.len());
                results[orig_idx] = buf[rel_start..rel_end].to_vec();
            }
        }
    }

    let stats = CoalescedGetStats {
        original_range_requests: ranges.len(),
        coalesced_get_calls,
        requested_bytes,
        fetched_bytes,
    };
    Ok((results, stats))
}

pub trait ObjectStore: Send + Sync {
    /// External URI for the directory or bucket holding this store's keys.
    /// Shared keyspaces (including the in-memory store) keep the bucket in the key.
    fn uri_root(&self) -> Result<Option<String>> {
        Ok(None)
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<()>;
    /// Conditional atomic create-if-absent (`If-None-Match: *` on S3, atomic `hard_link` /
    /// `OpenOptions::create_new(true)` on POSIX, write-locked `Vacant` insert in memory).
    /// Returns `Ok(true)` if created atomically, `Ok(false)` if an object at `key` already exists!
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool>;
    /// Semantic alias for [`ObjectStore::put_if_none_match`] used by optimistic-CAS manifest writers.
    fn put_if_absent(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>>;
    /// Probe an object's exact byte length without downloading payload bytes (e.g. HTTP `HEAD`
    /// on S3, GCS metadata `GET`, `stat(2)` on local FS). Returns `Ok(Some(len))` when the object
    /// exists and its length is known, or `Ok(None)` when absent or unsupported.
    fn head_size(&self, _key: &str) -> Result<Option<u64>> {
        Ok(None)
    }
    /// Probe an object's server-side or filesystem last-modified Unix timestamp in seconds
    /// without downloading payload bytes (HTTP `Last-Modified` on S3, JSON `updated` on GCS,
    /// `stat(2)` mtime on local FS). Returns `Ok(None)` when absent or unsupported (`TRA-20`).
    fn last_modified_secs(&self, _key: &str) -> Result<Option<u64>> {
        Ok(None)
    }
    /// Fetch an entire object while strictly capping payload size at `max_bytes`.
    /// Uses `head_size` + exact `[0, len - 1]` range when supported so production S3/GCS stores
    /// never fail with HTTP 206 length mismatches or over-fetch oversized objects!
    fn get_bounded(&self, key: &str, max_bytes: u64) -> Result<Vec<u8>> {
        if let Some(len) = self.head_size(key)? {
            if len > max_bytes {
                return Err(DbError::PayloadTooLarge(format!(
                    "object '{key}' size {len} exceeds max_bytes cap {max_bytes}"
                )));
            }
            if len == 0 {
                return Ok(Vec::new());
            }
            return self.get_range(key, 0, len - 1);
        }
        let data = self.get(key)?;
        if (data.len() as u64) > max_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "object '{key}' size {} exceeds max_bytes cap {max_bytes}",
                data.len()
            )));
        }
        Ok(data)
    }
    /// Byte-range GET `[start, end_inclusive]` for footer-only / column-only / row-group cold reads.
    /// Required method (no full-object fallback!) so adapters can never silently download entire objects.
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>>;
    /// Coalesced multi-range GET: merges nearby ranges within `max_gap_bytes` (capped at
    /// `max_merged_bytes`), issues minimal `get_range` calls, slices exact per-range payloads in
    /// original caller order, and returns [`CoalescedGetStats`].
    fn get_ranges_coalesced_with_stats(
        &self,
        key: &str,
        ranges: &[ByteRange],
        max_gap_bytes: u64,
        max_merged_bytes: u64,
    ) -> Result<(Vec<Vec<u8>>, CoalescedGetStats)> {
        coalesce_and_fetch_ranges(self, key, ranges, max_gap_bytes, max_merged_bytes)
    }
    /// Coalesced multi-range GET returning exact per-range byte slices in original caller order.
    fn get_ranges_coalesced(
        &self,
        key: &str,
        ranges: &[ByteRange],
        max_gap_bytes: u64,
        max_merged_bytes: u64,
    ) -> Result<Vec<Vec<u8>>> {
        let (chunks, _) =
            self.get_ranges_coalesced_with_stats(key, ranges, max_gap_bytes, max_merged_bytes)?;
        Ok(chunks)
    }
    fn exists(&self, key: &str) -> Result<bool>;
    fn delete(&self, key: &str) -> Result<()>;
    fn list(&self, prefix: &str) -> Result<Vec<String>>;
    /// Drop any bytes for `key` held by a local cache layer (NVMe range cache, block LRU cache,
    /// RAM range cache) WITHOUT touching the backing object. Caching wrappers evict their own
    /// entries and forward to their inner store; stores with no cache do nothing (`TRA-203`:
    /// retired stateless segments must leave local caches once a refreshed manifest drops them).
    fn invalidate_cached(&self, _key: &str) {}
    /// Drop the bytes of every object whose key is not in `live` from any local cache layer that
    /// keeps entries across restarts (the NVMe range cache), WITHOUT touching backing objects.
    /// Caching wrappers forward to their inner store; stores with no such cache do nothing
    /// (`TRA-203`: a stateless reader calls this on its first manifest install, which has no
    /// previous manifest to diff against, so segments retired while the process was down
    /// cannot stay in a reloaded NVMe cache).
    fn retain_cached_objects(&self, _live: &std::collections::HashSet<String>) {}
}

/// Atomic local-filesystem object store (temp write + sync + atomic rename).
pub struct LocalFsObjectStore {
    root: PathBuf,
}

impl LocalFsObjectStore {
    pub fn new(root: impl AsRef<Path>) -> Result<Self> {
        fs::create_dir_all(root.as_ref())?;
        Ok(Self {
            root: root.as_ref().to_path_buf(),
        })
    }

    fn resolve(&self, key: &str) -> Result<PathBuf> {
        let clean = key.trim_start_matches('/');
        if clean.contains("..") {
            return Err(DbError::InvalidArgument(format!("unsafe object key: {key}")));
        }
        Ok(self.root.join(clean))
    }
}

impl ObjectStore for LocalFsObjectStore {
    fn uri_root(&self) -> Result<Option<String>> {
        Ok(Some(crate::storage::iceberg::local_file_uri(&fs::canonicalize(&self.root)?)))
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        let path = self.resolve(key)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension(format!(
            "tmp.{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(data)?;
            f.sync_data()?;
        }
        fs::rename(&tmp, &path)?;
        if let Some(parent) = path.parent() {
            crate::storage::kernel_io::sync_dir(parent)?;
        }
        Ok(())
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        let path = self.resolve(key)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension(format!(
            "tmp.{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(data)?;
            f.sync_data()?;
        }
        // POSIX `link(2)` is atomic and fails with AlreadyExists if `path` already exists,
        // guaranteeing readers never observe an empty/partial file!
        let linked = fs::hard_link(&tmp, &path);
        let _ = fs::remove_file(&tmp);
        match linked {
            Ok(()) => {
                if let Some(parent) = path.parent() {
                    crate::storage::kernel_io::sync_dir(parent)?;
                }
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                // Fallback for filesystems that do not support POSIX hard links (e.g. FUSE/FAT):
                // `O_CREAT | O_EXCL` (`create_new(true)`) still guarantees single-winner creation.
                match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                {
                    Ok(mut f) => {
                        f.write_all(data)?;
                        f.sync_data()?;
                        if let Some(parent) = path.parent() {
                            crate::storage::kernel_io::sync_dir(parent)?;
                        }
                        Ok(true)
                    }
                    Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                    Err(ce) => Err(ce.into()),
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        let path = self.resolve(key)?;
        if !path.exists() {
            return Err(DbError::NotFound(format!("object '{key}'")));
        }
        Ok(fs::read(path)?)
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        let path = self.resolve(key)?;
        match fs::metadata(&path) {
            Ok(meta) => Ok(Some(meta.len())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        let path = self.resolve(key)?;
        match fs::metadata(&path) {
            Ok(meta) => Ok(meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn get_bounded(&self, key: &str, max_bytes: u64) -> Result<Vec<u8>> {
        let path = self.resolve(key)?;
        let f = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(DbError::NotFound(format!("object '{key}'")));
            }
            Err(e) => return Err(e.into()),
        };
        let len = f.metadata()?.len();
        if len > max_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "object '{key}' size {len} exceeds max_bytes cap {max_bytes}"
            )));
        }
        let mut buf = Vec::with_capacity(len.min(64 * 1024) as usize);
        f.take(max_bytes.saturating_add(1)).read_to_end(&mut buf)?;
        if (buf.len() as u64) > max_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "object '{key}' size {} exceeds max_bytes cap {max_bytes}",
                buf.len()
            )));
        }
        Ok(buf)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        use std::io::{Seek, SeekFrom};
        let path = self.resolve(key)?;
        if !path.exists() {
            return Err(DbError::NotFound(format!("object '{key}'")));
        }
        let mut f = fs::File::open(path)?;
        let len = f.metadata()?.len();
        if start >= len || end_inclusive < start {
            return Ok(Vec::new());
        }
        let take = end_inclusive.min(len - 1) - start + 1;
        f.seek(SeekFrom::Start(start))?;
        let mut buf = vec![0u8; take as usize];
        f.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        Ok(self.resolve(key)?.exists())
    }

    fn delete(&self, key: &str) -> Result<()> {
        let path = self.resolve(key)?;
        if path.exists() {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let mut results = Vec::new();
        let clean_prefix = prefix.trim_start_matches('/');
        walk_dir(&self.root, &self.root, clean_prefix, &mut results)?;
        results.sort();
        Ok(results)
    }
}

fn walk_dir(root: &Path, dir: &Path, prefix: &str, out: &mut Vec<String>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            walk_dir(root, &p, prefix, out)?;
        } else if let Ok(rel) = p.strip_prefix(root) {
            let key = rel.to_string_lossy().replace('\\', "/");
            if key.starts_with(prefix) && !key.contains(".tmp.") {
                out.push(key);
            }
        }
    }
    Ok(())
}

/// Thread-safe in-memory object store (ideal for testing and ephemeral CI mode).
#[derive(Default)]
pub struct InMemoryObjectStore {
    data: RwLock<BTreeMap<String, Vec<u8>>>,
    mtimes: RwLock<BTreeMap<String, u64>>,
}

impl InMemoryObjectStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Explicitly override the simulated `last_modified_secs` metadata for `key` in tests.
    pub fn set_last_modified_secs(&self, key: &str, unix_secs: u64) {
        if let Ok(mut mt) = self.mtimes.write() {
            mt.insert(key.trim_start_matches('/').to_string(), unix_secs);
        }
    }
}

impl ObjectStore for InMemoryObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        let clean = key.trim_start_matches('/').to_string();
        let mut guard = self
            .data
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard.insert(clean, data.to_vec());
        Ok(())
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        let mut guard = self
            .data
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let clean = key.trim_start_matches('/').to_string();
        if let std::collections::btree_map::Entry::Vacant(e) = guard.entry(clean) {
            e.insert(data.to_vec());
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        let guard = self
            .data
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard
            .get(key.trim_start_matches('/'))
            .cloned()
            .ok_or_else(|| DbError::NotFound(format!("object '{key}'")))
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        let guard = self
            .data
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(guard
            .get(key.trim_start_matches('/'))
            .map(|v| v.len() as u64))
    }

    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        let guard = self
            .mtimes
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(guard.get(key.trim_start_matches('/')).copied())
    }

    fn get_bounded(&self, key: &str, max_bytes: u64) -> Result<Vec<u8>> {
        let guard = self
            .data
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let obj = guard
            .get(key.trim_start_matches('/'))
            .ok_or_else(|| DbError::NotFound(format!("object '{key}'")))?;
        if (obj.len() as u64) > max_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "object '{key}' size {} exceeds max_bytes cap {max_bytes}",
                obj.len()
            )));
        }
        Ok(obj.clone())
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        let guard = self
            .data
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let obj = guard
            .get(key.trim_start_matches('/'))
            .ok_or_else(|| DbError::NotFound(format!("object '{key}'")))?;
        if start >= obj.len() as u64 || end_inclusive < start {
            return Ok(Vec::new());
        }
        let s = start as usize;
        let e = ((end_inclusive as usize).saturating_add(1)).min(obj.len());
        Ok(obj[s..e].to_vec())
    }

    fn exists(&self, key: &str) -> Result<bool> {
        let guard = self
            .data
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(guard.contains_key(key.trim_start_matches('/')))
    }

    fn delete(&self, key: &str) -> Result<()> {
        let clean = key.trim_start_matches('/');
        let mut guard = self
            .data
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard.remove(clean);
        if let Ok(mut mt) = self.mtimes.write() {
            mt.remove(clean);
        }
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let guard = self
            .data
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let p = prefix.trim_start_matches('/');
        Ok(guard.keys().filter(|k| k.starts_with(p)).cloned().collect())
    }
}

/// Production S3-compatible HTTP/HTTPS ObjectStore with AWS Signature Version 4 (SigV4),
/// native TLS 1.3 (`rustls`), conditional `If-None-Match: *` CAS commits, and S3 Multipart Upload (>5 MiB).
#[derive(Debug, Clone)]
pub struct S3HttpConfig {
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    /// Optional AWS STS temporary session token (`AWS_SESSION_TOKEN` -> `X-Amz-Security-Token` SigV4 header).
    pub session_token: Option<String>,
    pub timeout_secs: u64,
    /// Enable native TLS 1.3 HTTPS transport to S3 / GCS / MinIO.
    pub use_tls: bool,
    /// Custom TLS client config (CA bundle / optional mTLS client cert) when `use_tls = true`.
    pub tls_config: Option<TlsClientConfig>,
}

/// Resolved short-lived or static AWS S3 SigV4 credentials.
#[derive(Debug, Clone)]
pub struct S3Credentials {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
}

/// Dynamic S3 credential provider supporting static keys, rotating secret files (Vault CSI /
/// ExternalSecrets / AWS credentials file), and live AWS EKS IRSA (`AssumeRoleWithWebIdentity`).
#[derive(Debug, Clone)]
pub enum S3CredentialSource {
    /// Static `access_key` / `secret_key` / optional `session_token` from `S3HttpConfig`.
    Static,
    /// Reloads JSON (`{"AccessKeyId","SecretAccessKey","SessionToken"}`) or INI credentials file
    /// automatically whenever modified or every 60s without restarting pods!
    RotatingFile(PathBuf),
    /// Native AWS EKS IRSA: exchanges projected OIDC JWT (`AWS_WEB_IDENTITY_TOKEN_FILE`) against
    /// AWS STS `AssumeRoleWithWebIdentity` over TLS 1.3 and auto-refreshes 5 min before expiry!
    AwsWebIdentity {
        token_file: PathBuf,
        role_arn: String,
        role_session_name: String,
        sts_host: String,
        sts_port: u16,
        use_tls: bool,
    },
}

struct CachedS3Creds {
    creds: S3Credentials,
    expires_at: SystemTime,
}

/// AWS S3 minimum multipart upload part size (5 MiB).
pub const S3_MULTIPART_MIN_PART_BYTES: usize = 5 * 1024 * 1024;

/// Convenience alias matching stateless S3 architecture docs.
pub type S3ObjectStore = S3HttpObjectStore;

pub struct S3HttpObjectStore {
    cfg: S3HttpConfig,
    cred_source: S3CredentialSource,
    cached_creds: RwLock<Option<CachedS3Creds>>,
}

impl S3HttpObjectStore {
    pub fn new(cfg: S3HttpConfig) -> Self {
        Self {
            cfg,
            cred_source: S3CredentialSource::Static,
            cached_creds: RwLock::new(None),
        }
    }

    pub fn with_credential_source(mut self, source: S3CredentialSource) -> Self {
        self.cred_source = source;
        self
    }

    /// Resolve active S3 credentials, transparently reloading rotating files or refreshing
    /// EKS IRSA STS tokens before expiry (zero pod restarts!).
    pub fn resolve_credentials(&self) -> Result<S3Credentials> {
        match &self.cred_source {
            S3CredentialSource::Static => Ok(S3Credentials {
                access_key: self.cfg.access_key.clone(),
                secret_key: self.cfg.secret_key.clone(),
                session_token: self
                    .cfg
                    .session_token
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            }),
            S3CredentialSource::RotatingFile(path) => {
                let now = SystemTime::now();
                if let Ok(guard) = self.cached_creds.read()
                    && let Some(ref c) = *guard
                    && now < c.expires_at
                {
                    return Ok(c.creds.clone());
                }
                let raw = fs::read_to_string(path).map_err(|e| {
                    DbError::Storage(format!(
                        "failed to read rotating S3 credentials '{}': {e}",
                        path.display()
                    ))
                })?;
                let creds = parse_s3_credentials_file(&raw)?;
                if let Ok(mut w) = self.cached_creds.write() {
                    *w = Some(CachedS3Creds {
                        creds: creds.clone(),
                        expires_at: now + Duration::from_secs(60),
                    });
                }
                Ok(creds)
            }
            S3CredentialSource::AwsWebIdentity {
                token_file,
                role_arn,
                role_session_name,
                sts_host,
                sts_port,
                use_tls,
            } => {
                let now = SystemTime::now();
                if let Ok(guard) = self.cached_creds.read()
                    && let Some(ref c) = *guard
                    && now + Duration::from_secs(300) < c.expires_at
                {
                    return Ok(c.creds.clone());
                }
                let jwt = fs::read_to_string(token_file)
                    .map_err(|e| {
                        DbError::Storage(format!(
                            "failed to read AWS_WEB_IDENTITY_TOKEN_FILE '{}': {e}",
                            token_file.display()
                        ))
                    })?
                    .trim()
                    .to_string();
                let (creds, ttl_secs) = self.fetch_sts_web_identity(
                    sts_host,
                    *sts_port,
                    *use_tls,
                    role_arn,
                    role_session_name,
                    &jwt,
                )?;
                if let Ok(mut w) = self.cached_creds.write() {
                    *w = Some(CachedS3Creds {
                        creds: creds.clone(),
                        expires_at: now + Duration::from_secs(ttl_secs.max(60)),
                    });
                }
                Ok(creds)
            }
        }
    }

    fn fetch_sts_web_identity(
        &self,
        sts_host: &str,
        sts_port: u16,
        use_tls: bool,
        role_arn: &str,
        session_name: &str,
        web_identity_token: &str,
    ) -> Result<(S3Credentials, u64)> {
        let form = format!(
            "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn={}&RoleSessionName={}&WebIdentityToken={}&DurationSeconds=3600",
            aws_uri_encode(role_arn),
            aws_uri_encode(session_name),
            aws_uri_encode(web_identity_token),
        );
        let addr = format!("{sts_host}:{sts_port}");
        let tcp = TcpStream::connect(&addr)?;
        let timeout = Some(Duration::from_secs(self.cfg.timeout_secs.max(10)));
        let _ = tcp.set_read_timeout(timeout);
        let _ = tcp.set_write_timeout(timeout);
        let mut stream = if use_tls {
            let tls = match self.cfg.tls_config.as_ref() {
                Some(t) => t.clone(),
                None => TlsClientConfig::from_pem_files(None, None, None)?,
            };
            tls.connect(sts_host, tcp)?
        } else {
            if !is_loopback_host(sts_host) {
                return Err(DbError::InvalidArgument(format!(
                    "refusing plaintext STS WebIdentity call to non-loopback host '{sts_host}'"
                )));
            }
            MaybeTlsStream::Plain(tcp)
        };
        let req = format!(
            "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
            form.len()
        );
        stream.write_all(req.as_bytes())?;
        stream.flush()?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw)?;
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| DbError::Http("malformed STS HTTP response".into()))?;
        let head = String::from_utf8_lossy(&raw[..split]);
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(500);
        let xml = String::from_utf8_lossy(&raw[split + 4..]);
        if !(200..300).contains(&status) {
            return Err(DbError::Storage(format!(
                "STS AssumeRoleWithWebIdentity failed (HTTP {status}): {}",
                xml.chars().take(256).collect::<String>()
            )));
        }
        let ak = extract_xml_tag(&xml, "AccessKeyId")
            .ok_or_else(|| DbError::Storage("STS response missing <AccessKeyId>".into()))?;
        let sk = extract_xml_tag(&xml, "SecretAccessKey")
            .ok_or_else(|| DbError::Storage("STS response missing <SecretAccessKey>".into()))?;
        let st = extract_xml_tag(&xml, "SessionToken")
            .ok_or_else(|| DbError::Storage("STS response missing <SessionToken>".into()))?;
        Ok((
            S3Credentials {
                access_key: ak,
                secret_key: sk,
                session_token: Some(st),
            },
            3600,
        ))
    }

    /// Generate AWS SigV4 Authorization + X-Amz-Content-Sha256 headers.
    pub fn sign_sigv4(
        &self,
        method: &str,
        canonical_uri: &str,
        canonical_query: &str,
        payload: &[u8],
        amz_date: &str,
        date_stamp: &str,
    ) -> (String, String) {
        let creds = S3Credentials {
            access_key: self.cfg.access_key.clone(),
            secret_key: self.cfg.secret_key.clone(),
            session_token: self.cfg.session_token.clone(),
        };
        self.sign_sigv4_with_creds(
            method,
            canonical_uri,
            canonical_query,
            payload,
            amz_date,
            date_stamp,
            None,
            &creds,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_sigv4_with_creds(
        &self,
        method: &str,
        canonical_uri: &str,
        canonical_query: &str,
        payload: &[u8],
        amz_date: &str,
        date_stamp: &str,
        if_none_match: Option<&str>,
        creds: &S3Credentials,
    ) -> (String, String) {
        let payload_hash = hex_encode(&sha256(payload));
        let host_header = format!("{}:{}", self.cfg.endpoint_host, self.cfg.endpoint_port);
        let session_tok = creds
            .session_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        // Strict AWS SigV4 lexicographical order:
        // host < if-none-match (opt) < x-amz-content-sha256 < x-amz-date < x-amz-security-token (opt)
        let mut canonical_headers = format!("host:{host_header}\n");
        let mut signed_parts: Vec<&str> = vec!["host"];
        if let Some(inm) = if_none_match {
            canonical_headers.push_str(&format!("if-none-match:{inm}\n"));
            signed_parts.push("if-none-match");
        }
        canonical_headers.push_str(&format!(
            "x-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
        ));
        signed_parts.push("x-amz-content-sha256");
        signed_parts.push("x-amz-date");
        if let Some(tok) = session_tok {
            canonical_headers.push_str(&format!("x-amz-security-token:{tok}\n"));
            signed_parts.push("x-amz-security-token");
        }
        let signed_headers = signed_parts.join(";");
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", self.cfg.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
            hex_encode(&sha256(canonical_request.as_bytes()))
        );

        let k_secret = format!("AWS4{}", creds.secret_key);
        let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
        let k_region = hmac_sha256(&k_date, self.cfg.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
            creds.access_key
        );
        (auth, payload_hash)
    }

    fn request_once(
        &self,
        method: &str,
        key: &str,
        query: &str,
        body: &[u8],
        range_hdr: Option<&str>,
        if_none_match: Option<&str>,
    ) -> Result<(u16, HashMap<String, String>, Vec<u8>)> {
        let creds = self.resolve_credentials()?;
        let (amz_date, date_stamp) = current_amz_dates();
        let uri = if key.is_empty() {
            format!("/{}", aws_uri_encode(&self.cfg.bucket))
        } else {
            format!(
                "/{}/{}",
                aws_uri_encode(&self.cfg.bucket),
                aws_uri_encode_path(key.trim_start_matches('/'))
            )
        };
        let (auth, payload_hash) = self.sign_sigv4_with_creds(
            method,
            &uri,
            query,
            body,
            &amz_date,
            &date_stamp,
            if_none_match,
            &creds,
        );
        let req_target = if query.is_empty() {
            uri.clone()
        } else {
            format!("{uri}?{query}")
        };
        let addr = format!("{}:{}", self.cfg.endpoint_host, self.cfg.endpoint_port);
        let tcp = TcpStream::connect(&addr)?;
        let timeout = Some(Duration::from_secs(self.cfg.timeout_secs.max(5)));
        tcp.set_read_timeout(timeout)?;
        tcp.set_write_timeout(timeout)?;
        let mut stream = if self.cfg.use_tls {
            let tls_cfg = self.cfg.tls_config.as_ref().ok_or_else(|| {
                DbError::InvalidArgument(
                    "S3 HTTPS (use_tls=true) requires tls_config with trusted CA certificates"
                        .into(),
                )
            })?;
            tls_cfg.connect(&self.cfg.endpoint_host, tcp)?
        } else {
            if !is_loopback_host(&self.cfg.endpoint_host) {
                return Err(DbError::InvalidArgument(format!(
                    "refusing plain-HTTP S3 request with credentials to non-loopback host '{}'; enable use_tls=true",
                    self.cfg.endpoint_host
                )));
            }
            MaybeTlsStream::Plain(tcp)
        };

        let range_line = range_hdr
            .map(|r| format!("Range: {r}\r\n"))
            .unwrap_or_default();
        let inm_line = if_none_match
            .map(|v| format!("If-None-Match: {v}\r\n"))
            .unwrap_or_default();
        let st_line = creds
            .session_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|t| format!("X-Amz-Security-Token: {t}\r\n"))
            .unwrap_or_default();
        let req_head = format!(
            "{method} {req_target} HTTP/1.1\r\nHost: {addr}\r\nX-Amz-Date: {amz_date}\r\nX-Amz-Content-Sha256: {payload_hash}\r\n{st_line}Authorization: {auth}\r\n{inm_line}{range_line}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(req_head.as_bytes())?;
        if !body.is_empty() {
            stream.write_all(body)?;
        }
        stream.flush()?;

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw)?;
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| DbError::Http("malformed S3 HTTP response".into()))?;
        let head = std::str::from_utf8(&raw[..split])
            .map_err(|e| DbError::Http(format!("invalid S3 header utf8: {e}")))?;
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| DbError::Http("missing S3 status code".into()))?;
        let mut resp_headers = HashMap::new();
        for l in head.lines().skip(1) {
            if let Some((k, v)) = l.split_once(':') {
                resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let is_chunked = resp_headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let expected_cl: Option<usize> = resp_headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok());
        let raw_body = &raw[split + 4..];
        let body_out = if is_chunked {
            decode_http_chunked(raw_body)?
        } else {
            // Verify full Content-Length arrived (except on HEAD where body is always empty)
            if !method.eq_ignore_ascii_case("HEAD")
                && let Some(cl) = expected_cl
                && raw_body.len() != cl
            {
                return Err(DbError::Http(format!(
                    "S3 truncated response body: expected {cl} bytes, got {}",
                    raw_body.len()
                )));
            }
            raw_body.to_vec()
        };
        Ok((status, resp_headers, body_out))
    }

    fn request(
        &self,
        method: &str,
        key: &str,
        query: &str,
        body: &[u8],
        range_hdr: Option<&str>,
    ) -> Result<(u16, Vec<u8>)> {
        let (st, _, b) = self.request_with_headers(method, key, query, body, range_hdr, None)?;
        Ok((st, b))
    }

    fn request_with_headers(
        &self,
        method: &str,
        key: &str,
        query: &str,
        body: &[u8],
        range_hdr: Option<&str>,
        if_none_match: Option<&str>,
    ) -> Result<(u16, HashMap<String, String>, Vec<u8>)> {
        let mut last_err = DbError::Storage("S3 request failed".into());
        for attempt in 0..3u32 {
            match self.request_once(method, key, query, body, range_hdr, if_none_match) {
                Ok((status, _, _))
                    if matches!(status, 429 | 500 | 502 | 503 | 504) && attempt < 2 =>
                {
                    last_err = DbError::Storage(format!("S3 transient HTTP {status}"));
                    std::thread::sleep(Duration::from_millis(50 * (1u64 << attempt)));
                }
                Ok(ok) => return Ok(ok),
                Err(e) if attempt < 2 => {
                    last_err = e;
                    std::thread::sleep(Duration::from_millis(50 * (1u64 << attempt)));
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err)
    }

    /// Perform an S3 Multipart Upload (`CreateMultipartUpload` -> `UploadPart` x N -> `CompleteMultipartUpload`),
    /// aborting cleanly via `AbortMultipartUpload` on any error so no orphaned parts leak storage cost.
    pub fn put_multipart_with_part_size(
        &self,
        key: &str,
        data: &[u8],
        part_size: usize,
    ) -> Result<()> {
        let chunk_sz = part_size.max(1);
        let (init_st, _, init_body) =
            self.request_with_headers("POST", key, "uploads=", &[], None, None)?;
        if !(200..300).contains(&init_st) {
            return Err(DbError::Storage(format!(
                "S3 CreateMultipartUpload {key} failed with HTTP {init_st}"
            )));
        }
        let init_xml = String::from_utf8_lossy(&init_body);
        let upload_id = extract_xml_tag(&init_xml, "UploadId").ok_or_else(|| {
            DbError::Storage("S3 CreateMultipartUpload response missing <UploadId>".into())
        })?;
        let enc_uid = aws_uri_encode(&upload_id);

        let mut parts: Vec<(usize, String)> = Vec::new();
        for (idx, chunk) in data.chunks(chunk_sz).enumerate() {
            let part_num = idx + 1;
            let q = format!("partNumber={part_num}&uploadId={enc_uid}");
            let res = self.request_with_headers("PUT", key, &q, chunk, None, None);
            match res {
                Ok((st, hdrs, _)) if (200..300).contains(&st) => {
                    let Some(etag) = hdrs.get("etag").cloned().filter(|e| !e.trim().is_empty())
                    else {
                        let _ =
                            self.request("DELETE", key, &format!("uploadId={enc_uid}"), &[], None);
                        return Err(DbError::Storage(format!(
                            "S3 UploadPart {key} part {part_num} missing required ETag response header"
                        )));
                    };
                    parts.push((part_num, etag));
                }
                Ok((st, _, _)) => {
                    let _ = self.request("DELETE", key, &format!("uploadId={enc_uid}"), &[], None);
                    return Err(DbError::Storage(format!(
                        "S3 UploadPart {key} part {part_num} failed with HTTP {st}"
                    )));
                }
                Err(e) => {
                    let _ = self.request("DELETE", key, &format!("uploadId={enc_uid}"), &[], None);
                    return Err(e);
                }
            }
        }

        let mut complete_xml = String::from("<CompleteMultipartUpload>");
        for (part_num, etag) in &parts {
            let clean_etag = etag.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
            complete_xml.push_str(&format!(
                "<Part><PartNumber>{part_num}</PartNumber><ETag>{clean_etag}</ETag></Part>"
            ));
        }
        complete_xml.push_str("</CompleteMultipartUpload>");

        // NEVER blindly retry non-idempotent CompleteMultipartUpload (retrying a lost 200 yields NoSuchUpload!).
        match self.request_once(
            "POST",
            key,
            &format!("uploadId={enc_uid}"),
            complete_xml.as_bytes(),
            None,
            None,
        ) {
            Ok((comp_st, _, comp_body)) => {
                let comp_str = String::from_utf8_lossy(&comp_body);
                if !(200..300).contains(&comp_st) || comp_str.contains("<Error>") {
                    let _ = self.request("DELETE", key, &format!("uploadId={enc_uid}"), &[], None);
                    return Err(DbError::Storage(format!(
                        "S3 CompleteMultipartUpload {key} failed (HTTP {comp_st})"
                    )));
                }
                Ok(())
            }
            Err(e) => {
                // Ambiguous transport error on CompleteMultipartUpload: check if object actually landed!
                if self.exists(key).unwrap_or(false) {
                    Ok(())
                } else {
                    let _ = self.request("DELETE", key, &format!("uploadId={enc_uid}"), &[], None);
                    Err(e)
                }
            }
        }
    }
}

impl ObjectStore for S3HttpObjectStore {
    fn uri_root(&self) -> Result<Option<String>> {
        Ok(Some(format!("s3://{}", self.cfg.bucket)))
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        if data.len() > S3_MULTIPART_MIN_PART_BYTES {
            return self.put_multipart_with_part_size(key, data, S3_MULTIPART_MIN_PART_BYTES);
        }
        let (status, _) = self.request("PUT", key, "", data, None)?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(DbError::Storage(format!("S3 PUT {key} failed with HTTP {status}")))
        }
    }

    /// Single-shot conditional `PUT If-None-Match: *` — NEVER blindly retries on ambiguous network/5xx
    /// errors so a lost 200 response can never turn into a false 412 conflict!
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        let (status, _, _) =
            self.request_once("PUT", key, "", data, None, Some("*"))?;
        match status {
            200..=299 => Ok(true),
            412 | 409 => Ok(false),
            other => Err(DbError::Storage(format!(
                "S3 conditional PUT {key} (If-None-Match: *) failed with HTTP {other}"
            ))),
        }
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        let (status, body) = self.request("GET", key, "", &[], None)?;
        if status == 404 {
            return Err(DbError::NotFound(format!("S3 object '{key}'")));
        }
        if (200..300).contains(&status) {
            Ok(body)
        } else {
            Err(DbError::Storage(format!(
                "S3 GET {key} on {}:{} (region {}) failed with HTTP {status}",
                self.cfg.endpoint_host, self.cfg.endpoint_port, self.cfg.region
            )))
        }
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        let (status, headers, _) = self.request_with_headers("HEAD", key, "", &[], None, None)?;
        match status {
            200..=299 => {
                let len = headers
                    .get("content-length")
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .ok_or_else(|| {
                        DbError::Storage(format!(
                            "S3 HEAD {key} succeeded (HTTP {status}) without valid Content-Length header"
                        ))
                    })?;
                Ok(Some(len))
            }
            404 => Ok(None),
            other => Err(DbError::Storage(format!(
                "S3 HEAD {key} failed with HTTP {other}"
            ))),
        }
    }

    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        let (status, headers, _) = self.request_with_headers("HEAD", key, "", &[], None, None)?;
        match status {
            200..=299 => Ok(headers
                .get("last-modified")
                .and_then(|v| parse_http_date_unix_secs(v))),
            404 => Ok(None),
            other => Err(DbError::Storage(format!(
                "S3 HEAD {key} failed with HTTP {other}"
            ))),
        }
    }

    fn get_bounded(&self, key: &str, max_bytes: u64) -> Result<Vec<u8>> {
        let Some(len) = self.head_size(key)? else {
            return Err(DbError::NotFound(format!("S3 object '{key}'")));
        };
        if len > max_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "S3 object '{key}' size {len} exceeds max_bytes cap {max_bytes}"
            )));
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        self.get_range(key, 0, len - 1)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        if end_inclusive < start {
            return Err(DbError::InvalidArgument(format!(
                "invalid S3 range {start}..={end_inclusive}"
            )));
        }
        let expected_len = (end_inclusive - start + 1) as usize;
        let range = format!("bytes={start}-{end_inclusive}");
        let (status, body) = self.request("GET", key, "", &[], Some(&range))?;
        if status == 404 {
            return Err(DbError::NotFound(format!("S3 object '{key}'")));
        }
        // Strictly require HTTP 206 Partial Content and exact requested byte length!
        if status != 206 {
            return Err(DbError::Storage(format!(
                "S3 ranged GET {key} ({range}) expected HTTP 206 Partial Content, got HTTP {status}"
            )));
        }
        if body.len() != expected_len {
            return Err(DbError::Storage(format!(
                "S3 ranged GET {key} ({range}) returned {} bytes, expected {expected_len}",
                body.len()
            )));
        }
        Ok(body)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        let (status, _) = self.request("HEAD", key, "", &[], None)?;
        match status {
            200..=299 => Ok(true),
            404 => Ok(false),
            other => Err(DbError::Storage(format!(
                "S3 HEAD {key} failed with HTTP {other}"
            ))),
        }
    }

    fn delete(&self, key: &str) -> Result<()> {
        let (status, _) = self.request("DELETE", key, "", &[], None)?;
        if (200..300).contains(&status) || status == 404 {
            Ok(())
        } else {
            Err(DbError::Storage(format!("S3 DELETE {key} failed with HTTP {status}")))
        }
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let mut keys = Vec::new();
        let enc_prefix = aws_uri_encode(prefix.trim_start_matches('/'));
        let mut token: Option<String> = None;
        for _page in 0..10_000 {
            // AWS SigV4 requires canonical query params sorted lexicographically by key!
            let q = match &token {
                Some(tok) => format!(
                    "continuation-token={}&list-type=2&prefix={enc_prefix}",
                    aws_uri_encode(tok)
                ),
                None => format!("list-type=2&prefix={enc_prefix}"),
            };
            let (status, body) = self.request("GET", "", &q, &[], None)?;
            if !(200..300).contains(&status) {
                return Err(DbError::Storage(format!(
                    "S3 LIST on {}:{} (region {}) failed with HTTP {status}",
                    self.cfg.endpoint_host, self.cfg.endpoint_port, self.cfg.region
                )));
            }
            let xml = String::from_utf8_lossy(&body);
            let mut rest = xml.as_ref();
            while let Some(s) = rest.find("<Key>") {
                rest = &rest[s + 5..];
                if let Some(e) = rest.find("</Key>") {
                    keys.push(xml_unescape(&rest[..e]));
                    rest = &rest[e + 6..];
                } else {
                    break;
                }
            }
            let truncated = xml.contains("<IsTruncated>true</IsTruncated>");
            if !truncated {
                break;
            }
            if let Some(ts) = xml.find("<NextContinuationToken>") {
                let after = &xml[ts + 23..];
                if let Some(te) = after.find("</NextContinuationToken>") {
                    token = Some(xml_unescape(&after[..te]));
                    continue;
                }
            }
            break;
        }
        Ok(keys)
    }
}

/// Parse an RFC 7231 IMF-fixdate HTTP `Last-Modified` header (`"Sun, 06 Nov 1994 08:49:37 GMT"`)
/// into Unix epoch seconds without external crates (`TRA-20`).
pub(crate) fn parse_http_date_unix_secs(header: &str) -> Option<u64> {
    let mut parts = header.split_whitespace();
    let _dow = parts.next()?;
    let day: i64 = parts.next()?.parse().ok()?;
    let mon: i64 = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    let time_str = parts.next()?;
    let mut tparts = time_str.split(':');
    let hour: i64 = tparts.next()?.parse().ok()?;
    let min: i64 = tparts.next()?.parse().ok()?;
    let sec: i64 = tparts.next()?.parse().ok()?;
    if !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
        || year < 1970
    {
        return None;
    }
    let y = year - if mon <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = mon + if mon > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let total = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)?;
    u64::try_from(total).ok()
}

/// Decode HTTP/1.1 `Transfer-Encoding: chunked` body cleanly, strictly requiring the terminating `0` chunk.
pub fn decode_http_chunked(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut saw_terminator = false;
    while pos < data.len() {
        let Some(rel_end) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(DbError::Http("truncated HTTP chunk size line".into()));
        };
        let sz_str = std::str::from_utf8(&data[pos..pos + rel_end])
            .map_err(|_| DbError::Http("non-utf8 HTTP chunk size".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(sz_str, 16)
            .map_err(|_| DbError::Http(format!("invalid hex chunk size '{sz_str}'")))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            saw_terminator = true;
            break;
        }
        if pos + chunk_len > data.len() {
            return Err(DbError::Http("truncated HTTP chunk body".into()));
        }
        out.extend_from_slice(&data[pos..pos + chunk_len]);
        pos += chunk_len;
        if pos + 2 > data.len() || &data[pos..pos + 2] != b"\r\n" {
            return Err(DbError::Http("missing CRLF after HTTP chunk body".into()));
        }
        pos += 2;
    }
    if !saw_terminator {
        return Err(DbError::Http(
            "truncated HTTP chunked stream: missing terminating 0-length chunk".into(),
        ));
    }
    Ok(out)
}

fn aws_uri_encode_path(path: &str) -> String {
    path.split('/')
        .map(aws_uri_encode)
        .collect::<Vec<_>>()
        .join("/")
}

fn aws_uri_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn parse_s3_credentials_file(raw: &str) -> Result<S3Credentials> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        let v = crate::codec::json::parse(trimmed)?;
        let ak = v
            .get("AccessKeyId")
            .or_else(|| v.get("access_key_id"))
            .or_else(|| v.get("AWS_ACCESS_KEY_ID"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let sk = v
            .get("SecretAccessKey")
            .or_else(|| v.get("secret_access_key"))
            .or_else(|| v.get("AWS_SECRET_ACCESS_KEY"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let st = v
            .get("SessionToken")
            .or_else(|| v.get("session_token"))
            .or_else(|| v.get("AWS_SESSION_TOKEN"))
            .and_then(|x| x.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if ak.is_empty() || sk.is_empty() {
            return Err(DbError::InvalidArgument(
                "rotating S3 credentials JSON missing AccessKeyId/SecretAccessKey".into(),
            ));
        }
        return Ok(S3Credentials {
            access_key: ak,
            secret_key: sk,
            session_token: st,
        });
    }
    let mut ak = String::new();
    let mut sk = String::new();
    let mut st: Option<String> = None;
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            match key.as_str() {
                "aws_access_key_id" | "access_key_id" => ak = val,
                "aws_secret_access_key" | "secret_access_key" => sk = val,
                "aws_session_token" | "session_token" if !val.is_empty() => {
                    st = Some(val);
                }
                _ => {}
            }
        }
    }
    if ak.is_empty() || sk.is_empty() {
        return Err(DbError::InvalidArgument(
            "rotating S3 credentials file missing aws_access_key_id / aws_secret_access_key".into(),
        ));
    }
    Ok(S3Credentials {
        access_key: ak,
        secret_key: sk,
        session_token: st,
    })
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(|c| c == '[' || c == ']');
    h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1"
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml_unescape(&xml[start..start + end]))
}

fn current_amz_dates() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (y, m, d, hh, mm, ss) = unix_secs_to_ymd_hms(secs);
    let date_stamp = format!("{y:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hh:02}{mm:02}{ss:02}Z");
    (amz_date, date_stamp)
}

fn unix_secs_to_ymd_hms(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = (rem / 3600) as u32;
    let mm = ((rem % 3600) / 60) as u32;
    let ss = (rem % 60) as u32;
    // Howard Hinnant civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32, hh, mm, ss)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sigv4_signing_deterministic() {
        let store = S3HttpObjectStore::new(S3HttpConfig {
            endpoint_host: "localhost".into(),
            endpoint_port: 9000,
            bucket: "trajectdb".into(),
            region: "us-east-1".into(),
            access_key: "minioadmin".into(),
            secret_key: "minioadmin".into(),
            session_token: Some("IQoJb3JpZ2luX2VjEC0=".into()),
            timeout_secs: 5,
            use_tls: false,
            tls_config: None,
        });
        let (auth, hash) = store.sign_sigv4(
            "PUT",
            "/trajectdb/seg_01.tseg",
            "",
            b"payload",
            "20261128T120000Z",
            "20261128",
        );
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=minioadmin/20261128/us-east-1/s3/aws4_request"));
        assert!(auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token"));
        assert_eq!(hash.len(), 64);
    }

    #[test]
    fn test_coalesced_multi_range_preserves_order_and_reduces_gets() {
        let store = InMemoryObjectStore::new();
        let payload: Vec<u8> = (0..200_000u32).map(|i| (i.wrapping_mul(31) & 0xFF) as u8).collect();
        store.put("seg/test.tseg", &payload).unwrap();

        // 10 ranges in scrambled order across 2 clusters separated by > 64 KiB
        let ranges = vec![
            ByteRange::new(150_500, 128),
            ByteRange::new(1_000, 64),
            ByteRange::new(150_000, 256),
            ByteRange::new(0, 128),
            ByteRange::new(152_000, 512),
            ByteRange::new(2_500, 300),
            ByteRange::new(500, 0), // zero-length edge case
            ByteRange::new(150_100, 100), // overlapping with 150_000..150_256
            ByteRange::new(4_000, 1024),
            ByteRange::new(154_000, 64),
        ];

        let (chunks, stats) = store
            .get_ranges_coalesced_with_stats(
                "seg/test.tseg",
                &ranges,
                DEFAULT_COALESCE_MAX_GAP_BYTES,
                DEFAULT_COALESCE_MAX_MERGED_BYTES,
            )
            .unwrap();
        assert_eq!(chunks.len(), ranges.len());
        assert_eq!(stats.original_range_requests, 10);
        assert_eq!(stats.coalesced_get_calls, 2);
        for (i, r) in ranges.iter().enumerate() {
            let expected = &payload[r.offset as usize..(r.offset + r.len) as usize];
            assert_eq!(chunks[i].as_slice(), expected, "range index {i} mismatch");
        }
    }

    #[test]
    fn test_put_if_absent_local_fs_and_memory() {
        let mem = InMemoryObjectStore::new();
        assert!(mem.put_if_absent("manifests/v1.json", b"v1").unwrap());
        assert!(!mem.put_if_absent("manifests/v1.json", b"v1-dup").unwrap());
        assert_eq!(mem.get("manifests/v1.json").unwrap(), b"v1");

        let dir = std::env::temp_dir().join(format!(
            "tdb_objstore_cas_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let fs_store = LocalFsObjectStore::new(&dir).unwrap();
        assert!(fs_store.put_if_absent("manifests/v1.json", b"first").unwrap());
        assert!(!fs_store.put_if_absent("manifests/v1.json", b"second").unwrap());
        assert_eq!(fs_store.get("manifests/v1.json").unwrap(), b"first");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_s3_object_store_put_if_absent_and_coalesced_range_get_over_http() {
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let seen_inm: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let range_req_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let st_srv = Arc::clone(&state);
        let inm_srv = Arc::clone(&seen_inm);
        let rng_srv = Arc::clone(&range_req_count);

        // Serve exactly 4 HTTP requests: 2 conditional PUTs + 1 regular PUT + 1 coalesced Range GET.
        let srv = std::thread::spawn(move || {
            for _ in 0..4 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = sock.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        for line in head.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(he) = header_end
                        && raw.len() >= he + content_len
                    {
                        break;
                    }
                }
                let he = header_end.unwrap();
                let head = String::from_utf8_lossy(&raw[..he - 4]).to_string();
                let body = raw[he..he + content_len].to_vec();
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("").to_string();
                let mut headers = HashMap::new();
                for line in head.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                match method {
                    "PUT" => {
                        if let Some(inm) = headers.get("if-none-match") {
                            inm_srv.lock().unwrap().push(inm.clone());
                            let mut map = st_srv.lock().unwrap();
                            if let std::collections::hash_map::Entry::Vacant(e) = map.entry(path) {
                                e.insert(body);
                                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                                let _ = sock.write_all(resp.as_bytes());
                            } else {
                                let resp = "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                                let _ = sock.write_all(resp.as_bytes());
                            }
                        } else {
                            st_srv.lock().unwrap().insert(path, body);
                            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes());
                        }
                    }
                    "GET" => {
                        rng_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let data = st_srv.lock().unwrap().get(&path).cloned().unwrap_or_default();
                        let rng = headers.get("range").cloned().unwrap_or_default();
                        let bounds = rng.strip_prefix("bytes=").unwrap();
                        let (s, e) = bounds.split_once('-').unwrap();
                        let start: usize = s.parse().unwrap();
                        let end: usize = e.parse().unwrap();
                        let slice = &data[start..=end];
                        let resp_head = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            slice.len()
                        );
                        let _ = sock.write_all(resp_head.as_bytes());
                        let _ = sock.write_all(slice);
                    }
                    _ => {}
                }
            }
        });

        let store = S3ObjectStore::new(S3HttpConfig {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: port,
            bucket: "tdb".into(),
            region: "us-east-1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            session_token: None,
            timeout_secs: 5,
            use_tls: false,
            tls_config: None,
        });

        // 1 & 2: Conditional PUT If-None-Match: *
        assert!(store.put_if_absent("manifests/v0000000001.json", b"{\"version\":1}").unwrap());
        assert!(!store.put_if_absent("manifests/v0000000001.json", b"{\"version\":1}").unwrap());

        // 3 & 4: Upload object + 5 nearby range reads coalesced into 1 HTTP 206 Range GET!
        let obj: Vec<u8> = (0..16_384u32).map(|i| (i & 0xFF) as u8).collect();
        store.put("segments/seg_1.tseg", &obj).unwrap();
        let ranges = vec![
            ByteRange::new(4000, 64),
            ByteRange::new(100, 32),
            ByteRange::new(800, 128),
            ByteRange::new(2000, 64),
            ByteRange::new(9000, 256),
        ];
        let (chunks, stats) = store
            .get_ranges_coalesced_with_stats(
                "segments/seg_1.tseg",
                &ranges,
                DEFAULT_COALESCE_MAX_GAP_BYTES,
                DEFAULT_COALESCE_MAX_MERGED_BYTES,
            )
            .unwrap();
        srv.join().unwrap();

        assert_eq!(seen_inm.lock().unwrap().as_slice(), &["*", "*"]);
        assert_eq!(stats.original_range_requests, 5);
        assert_eq!(stats.coalesced_get_calls, 1);
        assert_eq!(range_req_count.load(std::sync::atomic::Ordering::SeqCst), 1);
        for (i, r) in ranges.iter().enumerate() {
            assert_eq!(chunks[i].as_slice(), &obj[r.offset as usize..(r.offset + r.len) as usize]);
        }
    }

    #[test]
    fn test_coalesced_multi_range_parallel_8_disjoint_order_stats_and_fail_fast() {
        struct InstrumentedRangeStore {
            inner: InMemoryObjectStore,
            in_flight: AtomicUsize,
            max_in_flight: AtomicUsize,
            calls: AtomicUsize,
            fail_offset: Option<u64>,
            delay: Duration,
        }

        impl ObjectStore for InstrumentedRangeStore {
            fn put(&self, key: &str, data: &[u8]) -> Result<()> {
                self.inner.put(key, data)
            }
            fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
                self.inner.put_if_none_match(key, data)
            }
            fn get(&self, key: &str) -> Result<Vec<u8>> {
                self.inner.get(key)
            }
            fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                let _ = self
                    .max_in_flight
                    .fetch_max(cur, Ordering::SeqCst);
                if !self.delay.is_zero() {
                    std::thread::sleep(self.delay);
                }
                let res = if self.fail_offset == Some(start) {
                    Err(DbError::Io(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        format!("injected failure at offset {start}"),
                    )))
                } else {
                    self.inner.get_range(key, start, end_inclusive)
                };
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                res
            }
            fn exists(&self, key: &str) -> Result<bool> {
                self.inner.exists(key)
            }
            fn delete(&self, key: &str) -> Result<()> {
                self.inner.delete(key)
            }
            fn list(&self, prefix: &str) -> Result<Vec<String>> {
                self.inner.list(prefix)
            }
        }

        assert_eq!(DEFAULT_COALESCE_MAX_GAP_BYTES, 128 * 1024);
        assert_eq!(MAX_PARALLEL_COALESCE_WORKERS, 3);

        // 8 disjoint clusters separated by 256 KiB (> 128 KiB gap) so we get 8 independent plans!
        let stride = 256 * 1024usize;
        let payload: Vec<u8> = (0..(stride * 8 + 4096))
            .map(|i| ((i.wrapping_mul(131) ^ (i >> 7)) & 0xFF) as u8)
            .collect();
        let store = InstrumentedRangeStore {
            inner: InMemoryObjectStore::new(),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
            fail_offset: None,
            delay: Duration::from_millis(8),
        };
        store.put("seg/parallel8.tseg", &payload).unwrap();

        // Scrambled order across all 8 disjoint clusters + a zero-length range + an overlapping subrange.
        let scrambled = [6usize, 1, 7, 0, 4, 2, 5, 3];
        let mut ranges: Vec<ByteRange> = scrambled
            .iter()
            .enumerate()
            .map(|(k, &c)| ByteRange::new((c * stride + 64) as u64, 512 + (k as u64) * 37))
            .collect();
        ranges.push(ByteRange::new(128, 0)); // zero-length edge case
        ranges.push(ByteRange::new((3 * stride + 100) as u64, 96)); // overlaps cluster 3

        let (chunks, stats) = store
            .get_ranges_coalesced_with_stats(
                "seg/parallel8.tseg",
                &ranges,
                DEFAULT_COALESCE_MAX_GAP_BYTES,
                DEFAULT_COALESCE_MAX_MERGED_BYTES,
            )
            .unwrap();

        assert_eq!(chunks.len(), ranges.len());
        assert_eq!(stats.original_range_requests, ranges.len());
        assert_eq!(stats.coalesced_get_calls, 8);
        assert_eq!(store.calls.load(Ordering::SeqCst), 8);
        assert_eq!(
            stats.requested_bytes,
            ranges.iter().map(|r| r.len).sum::<u64>()
        );
        // Cluster 3's extra range is wholly inside cluster 3's span, so fetched_bytes equals sum of the 8 cluster spans.
        let expected_fetched: u64 = ranges[..8].iter().map(|r| r.len).sum();
        assert_eq!(stats.fetched_bytes, expected_fetched);
        let max_conc = store.max_in_flight.load(Ordering::SeqCst);
        assert!(
            (2..=MAX_PARALLEL_COALESCE_WORKERS).contains(&max_conc),
            "expected bounded parallel concurrency in 2..={MAX_PARALLEL_COALESCE_WORKERS}, got {max_conc}"
        );
        for (i, r) in ranges.iter().enumerate() {
            let expected = &payload[r.offset as usize..(r.offset + r.len) as usize];
            assert_eq!(chunks[i].as_slice(), expected, "parallel range index {i} mismatch");
        }

        // Verify fail-fast error propagation when one of the 8 disjoint range fetches fails.
        let failing_offset = (2 * stride + 64) as u64;
        let failing_store = InstrumentedRangeStore {
            inner: InMemoryObjectStore::new(),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
            fail_offset: Some(failing_offset),
            delay: Duration::from_millis(2),
        };
        failing_store.put("seg/parallel8.tseg", &payload).unwrap();
        let err = failing_store
            .get_ranges_coalesced_with_stats(
                "seg/parallel8.tseg",
                &ranges,
                DEFAULT_COALESCE_MAX_GAP_BYTES,
                DEFAULT_COALESCE_MAX_MERGED_BYTES,
            )
            .expect_err("expected error propagation from failing range");
        assert!(
            err.to_string().contains(&format!("offset {failing_offset}")),
            "unexpected error message: {err}"
        );
    }

    #[test]
    fn test_hedge_config_env_parsing_and_disable_flag() {
        let def = HedgeConfig::from_env_with(|_| None);
        assert!(def.enabled);
        assert_eq!(def.min_delay_ms, 180);
        assert_eq!(def.max_delay_ms, 1_500);
        assert_eq!(def.max_hedge_ratio_pct, 15);

        let disabled = HedgeConfig::from_env_with(|k| match k {
            "TRAJECTDB_DISABLE_HEDGE" => Some("1".into()),
            "TRAJECTDB_HEDGE_MIN_MS" => Some("90".into()),
            "TRAJECTDB_HEDGE_MAX_MS" => Some("750".into()),
            _ => None,
        });
        assert!(!disabled.enabled);
        assert_eq!(disabled.min_delay_ms, 90);
        assert_eq!(disabled.max_delay_ms, 750);
    }

    #[test]
    fn test_hedge_tracker_p95_clamping_and_15pct_budget_cap() {
        let tracker = HedgeTracker::new(HedgeConfig::new(100, 1_000, 15));

        // Cold start (< 8 samples) returns `min_delay_ms`.
        for _ in 0..7 {
            tracker.record_latency(Duration::from_millis(500));
        }
        assert_eq!(tracker.hedge_delay(), Duration::from_millis(100));

        // After 20 samples (19 at 300ms, 1 at 400ms), P95 = 300ms (within [100, 1000]).
        let t2 = HedgeTracker::new(HedgeConfig::new(100, 1_000, 15));
        for _ in 0..19 {
            t2.record_latency(Duration::from_millis(300));
        }
        t2.record_latency(Duration::from_millis(400));
        assert_eq!(t2.hedge_delay(), Duration::from_millis(300));
        assert_eq!(t2.stats().p95_us, 300_000);

        // Clamp low (below min_delay_ms) and high (above max_delay_ms).
        let t_low = HedgeTracker::new(HedgeConfig::new(180, 1_500, 15));
        for _ in 0..20 {
            t_low.record_latency(Duration::from_millis(25));
        }
        assert_eq!(t_low.hedge_delay(), Duration::from_millis(180));

        let t_high = HedgeTracker::new(HedgeConfig::new(180, 1_500, 15));
        for _ in 0..20 {
            t_high.record_latency(Duration::from_millis(4_000));
        }
        assert_eq!(t_high.hedge_delay(), Duration::from_millis(1_500));

        // Single quiet straggler (`total_inflight = 1`): 1st hedge ALWAYS granted, 2nd denied!
        let req1 = tracker.enter_request();
        let h1 = tracker
            .try_acquire_hedge_budget()
            .expect("single straggler must always receive a hedge permit");
        assert!(
            tracker.try_acquire_hedge_budget().is_none(),
            "2nd hedge on 1 in-flight request must be denied"
        );
        assert_eq!(tracker.inflight_counts(), (1, 1));
        drop(h1);
        assert_eq!(tracker.inflight_counts(), (1, 0));
        drop(req1);

        // 100-request burst: strict <= 15% concurrency cap (15 permits granted, 16th denied)!
        let mut req_guards = Vec::with_capacity(100);
        for _ in 0..100 {
            req_guards.push(tracker.enter_request());
        }
        let mut hedge_guards = Vec::new();
        for _ in 0..25 {
            if let Some(g) = tracker.try_acquire_hedge_budget() {
                hedge_guards.push(g);
            }
        }
        assert_eq!(
            hedge_guards.len(),
            15,
            "100-request burst must cap concurrent hedges at exactly 15% (15)"
        );
        assert_eq!(tracker.inflight_counts(), (100, 15));
        // Dropping 1 permit frees exactly 1 slot.
        hedge_guards.pop();
        assert!(tracker.try_acquire_hedge_budget().is_some());
        drop(hedge_guards);
        drop(req_guards);
        assert_eq!(tracker.inflight_counts(), (0, 0));

        // Disabled tracker never grants hedge permits.
        let disabled = HedgeTracker::new(HedgeConfig::disabled());
        let _r = disabled.enter_request();
        assert!(disabled.try_acquire_hedge_budget().is_none());
    }
}
