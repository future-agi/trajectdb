//! Lock-striped, trace-affinity partitioned in-memory span buffer (`StripedSpanMemTable`).
//!
//! Spans are deterministically partitioned across `N` power-of-two stripes (`DEFAULT_MEMTABLE_STRIPES = 16`)
//! by hashing `trace_id`, guaranteeing that:
//! - Every span of a given `TraceId` lands in the exact same stripe (preserving strict per-trace
//!   insertion order and enabling O(1/N) single-trace lookups and LWW resolution).
//! - Concurrent writer threads pre-partition batches off-lock and append across stripes in strictly
//!   ascending stripe-ID order (`0 < 1 < ... < N-1`), eliminating global write-lock bottlenecks.
//! - Global lock-free atomic counters (`total_rows`, `total_bytes`, `has_lww_attrs`,
//!   `has_raw_id_attrs`, `cdc_attr_count`) power O(1) flush-threshold and query fast-path checks.
//! - Zero-gap flush (`drain_for_flush`) atomically transitions all active stripes into an immutable
//!   flushing snapshot while letting writers immediately populate fresh empty stripes off-lock.
//!
//! ## Lock Hierarchy (Deadlock-Free Proof)
//! Internal locks are strict leaf locks and are ALWAYS acquired in the total order:
//! `flushing_lock` -> `stripes[0]` -> `stripes[1]` -> ... -> `stripes[N-1]`.
//! No operation ever acquires locks out of this order, making ABBA deadlocks impossible.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use crate::codec::json::JsonValue;
use crate::engine::{span_is_deleted, span_lww_version, ATTR_CDC_JSON_PREFIX, ATTR_CDC_STR_PREFIX};
use crate::model::ids::{SpanId, TraceId};
use crate::model::span::{
    lww_winner_replaces, Span, SpanLwwKey, SpanLwwMerger, ATTR_RAW_PARENT_SPAN_ID,
    ATTR_RAW_SPAN_ID, ATTR_RAW_TRACE_ID,
};

/// Default number of lock-striped partitions (power of two).
pub const DEFAULT_MEMTABLE_STRIPES: usize = 16;

/// Deterministically map a 128-bit `TraceId` to a stripe index in `[0, stripe_mask]`
/// using a SplitMix64 avalanche mixer over both 64-bit halves so sequential or UUIDv7
/// trace IDs distribute uniformly while all spans of a trace stay co-located.
#[inline]
pub fn stripe_index_for_trace(trace_id: &TraceId, stripe_mask: usize) -> usize {
    let hi = u64::from_le_bytes(trace_id.0[0..8].try_into().unwrap());
    let lo = u64::from_le_bytes(trace_id.0[8..16].try_into().unwrap());
    let mut h = hi ^ lo.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^= h >> 31;
    (h as usize) & stripe_mask
}

/// Inspect a span's attributes for LWW versioning, lossless raw IDs, and CDC-offloaded attribute keys.
#[inline]
fn scan_span_meta(sp: &Span) -> (bool, bool, Vec<String>) {
    let has_lww = sp.attributes.contains_key("_version")
        || sp.attributes.contains_key("_peerdb_version")
        || sp.attributes.contains_key("is_deleted")
        || sp.attributes.contains_key("_peerdb_is_deleted");
    let has_raw = sp.attributes.contains_key(ATTR_RAW_SPAN_ID)
        || sp.attributes.contains_key(ATTR_RAW_TRACE_ID)
        || sp.attributes.contains_key(ATTR_RAW_PARENT_SPAN_ID);
    let mut cdc_keys = Vec::new();
    for (ak, av) in &sp.attributes {
        if let JsonValue::String(s) = av
            && (s.starts_with(ATTR_CDC_STR_PREFIX) || s.starts_with(ATTR_CDC_JSON_PREFIX))
        {
            cdc_keys.push(ak.clone());
        }
    }
    (has_lww, has_raw, cdc_keys)
}

/// Per-stripe mutable state guarded by its own `RwLock`.
#[derive(Debug)]
pub struct MemTableStripe {
    pub spans: Vec<Arc<Span>>,
    pub id_set: HashSet<(TraceId, SpanId)>,
    pub approx_bytes: usize,
    pub has_lww_attrs: bool,
    pub has_raw_id_attrs: bool,
    pub cdc_attr_keys: HashSet<String>,
    pub min_lsn: u64,
    pub max_lsn: u64,
}

impl Default for MemTableStripe {
    fn default() -> Self {
        Self {
            spans: Vec::new(),
            id_set: HashSet::new(),
            approx_bytes: 0,
            has_lww_attrs: false,
            has_raw_id_attrs: false,
            cdc_attr_keys: HashSet::new(),
            min_lsn: u64::MAX,
            max_lsn: 0,
        }
    }
}

impl MemTableStripe {
    fn clear(&mut self) {
        self.spans.clear();
        self.id_set.clear();
        self.approx_bytes = 0;
        self.has_lww_attrs = false;
        self.has_raw_id_attrs = false;
        self.cdc_attr_keys.clear();
        self.min_lsn = u64::MAX;
        self.max_lsn = 0;
    }

    fn rebuild_metadata(&mut self) {
        self.id_set.clear();
        self.id_set.reserve(self.spans.len());
        self.has_lww_attrs = false;
        self.has_raw_id_attrs = false;
        self.cdc_attr_keys.clear();
        if self.spans.is_empty() {
            self.approx_bytes = 0;
            self.min_lsn = u64::MAX;
            self.max_lsn = 0;
            return;
        }
        for sp in &self.spans {
            self.id_set.insert((sp.trace_id, sp.span_id));
            let (lww, raw, cdc) = scan_span_meta(sp);
            self.has_lww_attrs |= lww;
            self.has_raw_id_attrs |= raw;
            for k in cdc {
                self.cdc_attr_keys.insert(k);
            }
        }
    }
}

/// Cache-line padded stripe lock preventing false sharing across writer threads.
#[repr(align(64))]
struct PaddedStripe {
    lock: RwLock<MemTableStripe>,
}

impl PaddedStripe {
    fn new() -> Self {
        Self {
            lock: RwLock::new(MemTableStripe::default()),
        }
    }
}

#[derive(Debug)]
struct FlushingSnapshotState {
    spans: Arc<Vec<Arc<Span>>>,
    id_set: HashSet<(TraceId, SpanId)>,
    approx_bytes: usize,
    has_lww_attrs: bool,
    has_raw_id_attrs: bool,
    cdc_attr_keys: HashSet<String>,
    min_lsn: u64,
    max_lsn: u64,
}

impl Default for FlushingSnapshotState {
    fn default() -> Self {
        Self {
            spans: Arc::new(Vec::new()),
            id_set: HashSet::new(),
            approx_bytes: 0,
            has_lww_attrs: false,
            has_raw_id_attrs: false,
            cdc_attr_keys: HashSet::new(),
            min_lsn: u64::MAX,
            max_lsn: 0,
        }
    }
}

/// Pre-partitioned, lock-free prepared batch grouped in strictly ascending stripe order.
pub struct PreparedStripedBatch {
    buckets: Vec<PreparedStripeBucket>,
    total_rows: usize,
    total_bytes: usize,
}

struct PreparedStripeBucket {
    stripe_idx: usize,
    spans: Vec<Arc<Span>>,
    approx_bytes: usize,
    has_lww_attrs: bool,
    has_raw_id_attrs: bool,
    cdc_attr_keys: Vec<String>,
}

impl PreparedStripedBatch {
    #[inline]
    pub fn len(&self) -> usize {
        self.total_rows
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.total_rows == 0
    }

    #[inline]
    pub fn approx_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Iterate over all spans in this prepared batch (used when evaluating triggers off-lock).
    pub fn iter_spans(&self) -> impl Iterator<Item = &Arc<Span>> {
        self.buckets.iter().flat_map(|b| b.spans.iter())
    }
}

/// Result returned by [`StripedSpanMemTable::drain_for_flush`] when active stripes have been
/// atomically moved into the immutable flushing snapshot.
#[derive(Debug, Clone)]
pub struct DrainedFlushBatch {
    pub spans: Arc<Vec<Arc<Span>>>,
    pub approx_bytes: usize,
    pub min_lsn: u64,
    pub max_lsn: u64,
}

struct StripedMemTableInner {
    stripes: Box<[PaddedStripe]>,
    stripe_mask: usize,
    flushing: RwLock<FlushingSnapshotState>,
    // Active lock-free atomic counters
    total_rows: AtomicUsize,
    total_bytes: AtomicUsize,
    has_lww_attrs: AtomicBool,
    has_raw_id_attrs: AtomicBool,
    cdc_attr_count: AtomicUsize,
    min_lsn: AtomicU64,
    max_lsn: AtomicU64,
    /// Number of concurrent multi-stripe inserts currently in progress (used by query cache
    /// linearizability checks so mid-insert partial batches are never cached as quiescent state).
    in_flight_inserts: AtomicUsize,
    // Flushing lock-free atomic counters
    flushing_rows: AtomicUsize,
    flushing_has_lww_attrs: AtomicBool,
    flushing_has_raw_id_attrs: AtomicBool,
    flushing_cdc_attr_count: AtomicUsize,
}

/// Shared lock-striped span memtable handle (`Clone` is a cheap `Arc` increment).
#[derive(Clone)]
pub struct StripedSpanMemTable {
    inner: Arc<StripedMemTableInner>,
}

/// Lightweight view over the immutable flushing snapshot paired with a [`StripedSpanMemTable`].
#[derive(Clone)]
pub struct FlushingSpanMemTable {
    inner: Arc<StripedMemTableInner>,
}

/// Zero-copy owned iterator over an immutable flushing snapshot (`Arc<Vec<Arc<Span>>>`).
pub struct FlushingSpanIter {
    spans: Arc<Vec<Arc<Span>>>,
    idx: usize,
}

impl Iterator for FlushingSpanIter {
    type Item = Arc<Span>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let sp = self.spans.get(self.idx)?;
        self.idx += 1;
        Some(Arc::clone(sp))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.spans.len().saturating_sub(self.idx);
        (rem, Some(rem))
    }
}

impl ExactSizeIterator for FlushingSpanIter {}

impl FlushingSpanMemTable {
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.flushing_rows.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Return `(min_lsn, max_lsn)` across the immutable flushing snapshot (`(u64::MAX, 0)` when empty).
    #[inline]
    pub fn lsn_bounds(&self) -> (u64, u64) {
        let fg = match self.inner.flushing.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if fg.spans.is_empty() {
            (u64::MAX, 0)
        } else {
            (fg.min_lsn, fg.max_lsn)
        }
    }

    #[inline]
    pub fn iter(&self) -> FlushingSpanIter {
        let spans = match self.inner.flushing.read() {
            Ok(g) => Arc::clone(&g.spans),
            Err(poisoned) => Arc::clone(&poisoned.into_inner().spans),
        };
        FlushingSpanIter { spans, idx: 0 }
    }
}

impl Default for StripedSpanMemTable {
    fn default() -> Self {
        Self::new()
    }
}

impl StripedSpanMemTable {
    /// Construct a new `StripedSpanMemTable` with `DEFAULT_MEMTABLE_STRIPES` (16) stripes.
    pub fn new() -> Self {
        Self::with_stripes(DEFAULT_MEMTABLE_STRIPES)
    }

    /// Construct a new `StripedSpanMemTable` with `num_stripes` partitions.
    /// `num_stripes` is rounded up to the next power of two (minimum 1).
    pub fn with_stripes(num_stripes: usize) -> Self {
        let n = num_stripes.max(1).next_power_of_two();
        let stripes: Vec<PaddedStripe> = (0..n).map(|_| PaddedStripe::new()).collect();
        Self {
            inner: Arc::new(StripedMemTableInner {
                stripes: stripes.into_boxed_slice(),
                stripe_mask: n - 1,
                flushing: RwLock::new(FlushingSnapshotState::default()),
                total_rows: AtomicUsize::new(0),
                total_bytes: AtomicUsize::new(0),
                has_lww_attrs: AtomicBool::new(false),
                has_raw_id_attrs: AtomicBool::new(false),
                cdc_attr_count: AtomicUsize::new(0),
                min_lsn: AtomicU64::new(u64::MAX),
                max_lsn: AtomicU64::new(0),
                in_flight_inserts: AtomicUsize::new(0),
                flushing_rows: AtomicUsize::new(0),
                flushing_has_lww_attrs: AtomicBool::new(false),
                flushing_has_raw_id_attrs: AtomicBool::new(false),
                flushing_cdc_attr_count: AtomicUsize::new(0),
            }),
        }
    }

    /// Obtain a lightweight handle to the paired immutable flushing snapshot.
    pub fn flushing_view(&self) -> FlushingSpanMemTable {
        FlushingSpanMemTable {
            inner: Arc::clone(&self.inner),
        }
    }

    #[inline]
    pub fn num_stripes(&self) -> usize {
        self.inner.stripes.len()
    }

    #[inline]
    pub fn stripe_for_trace(&self, trace_id: &TraceId) -> usize {
        stripe_index_for_trace(trace_id, self.inner.stripe_mask)
    }

    /// Total rows currently readable across both active stripes and any in-flight flushing snapshot.
    #[inline]
    pub fn len(&self) -> usize {
        self.total_len()
    }

    /// Returns `true` when both active stripes and flushing snapshot contain zero spans.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.total_len() == 0
    }

    /// O(1) lock-free count of concurrent striped memtable inserts currently in progress.
    #[inline]
    pub fn in_flight_inserts(&self) -> usize {
        self.inner.in_flight_inserts.load(Ordering::SeqCst)
    }

    /// O(1) lock-free active row count across all stripes.
    #[inline]
    pub fn active_len(&self) -> usize {
        self.inner.total_rows.load(Ordering::Acquire)
    }

    /// O(1) lock-free check whether all active stripes are empty.
    #[inline]
    pub fn active_is_empty(&self) -> bool {
        self.active_len() == 0
    }

    /// O(1) lock-free row count in the immutable flushing snapshot.
    #[inline]
    pub fn flushing_len(&self) -> usize {
        self.inner.flushing_rows.load(Ordering::Acquire)
    }

    /// O(1) lock-free check whether the immutable flushing snapshot is empty.
    #[inline]
    pub fn flushing_is_empty(&self) -> bool {
        self.flushing_len() == 0
    }

    /// O(1) lock-free total row count (`flushing + active`).
    #[inline]
    pub fn total_len(&self) -> usize {
        self.active_len().saturating_add(self.flushing_len())
    }

    /// O(1) lock-free approximate raw byte footprint across all active stripes.
    #[inline]
    pub fn active_bytes(&self) -> usize {
        self.inner.total_bytes.load(Ordering::Acquire)
    }

    /// O(1) lock-free flush-threshold check.
    #[inline]
    pub fn should_flush(&self, max_rows: usize, max_bytes: usize) -> bool {
        let rows = self.active_len();
        if rows == 0 {
            return false;
        }
        rows >= max_rows || self.active_bytes() >= max_bytes
    }

    /// O(1) check whether `(trace_id, span_id)` is already present in active or flushing memtable.
    pub fn contains_span_id(&self, trace_id: &TraceId, span_id: &SpanId) -> bool {
        if self.inner.flushing_rows.load(Ordering::Acquire) > 0 {
            let fg = match self.inner.flushing.read() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if fg.id_set.contains(&(*trace_id, *span_id)) {
                return true;
            }
        }
        if self.inner.total_rows.load(Ordering::Acquire) == 0 {
            return false;
        }
        let stripe_idx = self.stripe_for_trace(trace_id);
        let sg = match self.inner.stripes[stripe_idx].lock.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        sg.id_set.contains(&(*trace_id, *span_id))
    }

    /// O(1) lock-free check whether any active or flushing span carries LWW version/delete attrs.
    #[inline]
    pub fn has_lww_attrs(&self) -> bool {
        self.inner.has_lww_attrs.load(Ordering::Acquire)
            || self.inner.flushing_has_lww_attrs.load(Ordering::Acquire)
    }

    /// O(1) lock-free check whether any active or flushing span carries lossless raw ID attrs.
    #[inline]
    pub fn has_raw_id_attrs(&self) -> bool {
        self.inner.has_raw_id_attrs.load(Ordering::Acquire)
            || self.inner.flushing_has_raw_id_attrs.load(Ordering::Acquire)
    }

    /// Check whether `key` is known to hold a CDC-offloaded Merkle attribute value in active or
    /// flushing spans (O(1) lock-free fast-path returning `false` when no CDC attrs exist).
    #[inline]
    pub fn has_cdc_attr_key(&self, key: &str) -> bool {
        if self.inner.flushing_cdc_attr_count.load(Ordering::Acquire) > 0 {
            let fg = match self.inner.flushing.read() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if fg.cdc_attr_keys.contains(key) {
                return true;
            }
        }
        if self.inner.cdc_attr_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        for stripe in self.inner.stripes.iter() {
            let sg = match stripe.lock.read() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if sg.cdc_attr_keys.contains(key) {
                return true;
            }
        }
        false
    }

    /// Return `(min_lsn, max_lsn)` across all active stripes (`(u64::MAX, 0)` when empty).
    #[inline]
    pub fn active_lsn_bounds(&self) -> (u64, u64) {
        (
            self.inner.min_lsn.load(Ordering::Acquire),
            self.inner.max_lsn.load(Ordering::Acquire),
        )
    }

    /// Pre-partition an incoming span batch completely lock-free on the caller's thread.
    ///
    /// Buckets are emitted in strictly ascending `stripe_idx` order (`0 < 1 < ... < N-1`).
    pub fn prepare_batch(
        &self,
        spans: Vec<Span>,
        per_span_bytes: Option<&[usize]>,
        total_approx_bytes: usize,
    ) -> PreparedStripedBatch {
        if spans.is_empty() {
            return PreparedStripedBatch {
                buckets: Vec::new(),
                total_rows: 0,
                total_bytes: 0,
            };
        }
        let n_stripes = self.inner.stripes.len();
        let mask = self.inner.stripe_mask;
        let total_rows = spans.len();
        let avg_bytes = total_approx_bytes / total_rows.max(1);
        let remainder_bytes = total_approx_bytes % total_rows.max(1);

        let mut slots: Vec<Option<PreparedStripeBucket>> = (0..n_stripes).map(|_| None).collect();

        for (i, sp) in spans.into_iter().enumerate() {
            let stripe_idx = stripe_index_for_trace(&sp.trace_id, mask);
            let (lww, raw, cdc) = scan_span_meta(&sp);
            let sp_bytes = match per_span_bytes.and_then(|s| s.get(i).copied()) {
                Some(b) => b,
                None => avg_bytes + usize::from(i < remainder_bytes),
            };
            let arc_sp = Arc::new(sp);
            let slot = &mut slots[stripe_idx];
            let bucket = slot.get_or_insert_with(|| PreparedStripeBucket {
                stripe_idx,
                spans: Vec::new(),
                approx_bytes: 0,
                has_lww_attrs: false,
                has_raw_id_attrs: false,
                cdc_attr_keys: Vec::new(),
            });
            bucket.spans.push(arc_sp);
            bucket.approx_bytes = bucket.approx_bytes.saturating_add(sp_bytes);
            bucket.has_lww_attrs |= lww;
            bucket.has_raw_id_attrs |= raw;
            if !cdc.is_empty() {
                bucket.cdc_attr_keys.extend(cdc);
            }
        }

        let mut buckets = Vec::with_capacity(n_stripes.min(total_rows));
        let mut computed_bytes = 0usize;
        for b in slots.into_iter().flatten() {
            computed_bytes = computed_bytes.saturating_add(b.approx_bytes);
            buckets.push(b);
        }

        PreparedStripedBatch {
            buckets,
            total_rows,
            total_bytes: computed_bytes,
        }
    }

    /// Append a pre-partitioned batch into ONLY its touched stripes in strictly ascending
    /// stripe-ID order (`0 < 1 < ... < N-1`), enabling parallel lock-striped ingestion across
    /// concurrent writer threads without global lock contention.
    pub fn insert_prepared_batch(
        &self,
        batch: PreparedStripedBatch,
        min_lsn: u64,
        max_lsn: u64,
    ) {
        self.insert_prepared_batch_with_epoch(batch, min_lsn, max_lsn, None);
    }

    /// Same as [`Self::insert_prepared_batch`], additionally bracketing stripe mutations with an
    /// external monotonic `epoch` counter strictly inside `in_flight_inserts` (`in_flight += 1 ->
    /// epoch += 1 -> stripes -> epoch += 1 -> in_flight -= 1`) so concurrent query caches can
    /// guarantee 100% linearizable quiescence without acquiring any write lock.
    pub fn insert_prepared_batch_with_epoch(
        &self,
        batch: PreparedStripedBatch,
        min_lsn: u64,
        max_lsn: u64,
        epoch: Option<&AtomicU64>,
    ) -> bool {
        if batch.is_empty() {
            return false;
        }
        struct InFlightGuard<'a> {
            in_flight: &'a AtomicUsize,
            epoch: Option<&'a AtomicU64>,
        }
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                if let Some(ep) = self.epoch {
                    ep.fetch_add(1, Ordering::SeqCst);
                }
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
            }
        }
        self.inner.in_flight_inserts.fetch_add(1, Ordering::SeqCst);
        if let Some(ep) = epoch {
            ep.fetch_add(1, Ordering::SeqCst);
        }
        let _in_flight = InFlightGuard {
            in_flight: &self.inner.in_flight_inserts,
            epoch,
        };

        let mut duplicate_seen = false;
        // Pipelined ascending stripe acquisition: holds at most one stripe write lock at a time
        // in strictly ascending stripe order, keeping every trace atomic inside its stripe while
        // allowing 16+ writers to pipeline across all stripes concurrently with zero deadlocks.
        for bucket in batch.buckets {
            let stripe_idx = bucket.stripe_idx;
            let n_rows = bucket.spans.len();
            let b_bytes = bucket.approx_bytes;
            let mut sg = match self.inner.stripes[stripe_idx].lock.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            sg.spans.reserve(n_rows);
            sg.id_set.reserve(n_rows);
            let mut bucket_dup = false;
            for sp in bucket.spans {
                if !sg.id_set.insert((sp.trace_id, sp.span_id)) {
                    bucket_dup = true;
                }
                sg.spans.push(sp);
            }
            if bucket_dup {
                duplicate_seen = true;
            }
            sg.approx_bytes = sg.approx_bytes.saturating_add(b_bytes);
            if bucket.has_lww_attrs || bucket_dup {
                sg.has_lww_attrs = true;
                self.inner.has_lww_attrs.store(true, Ordering::Release);
            }
            if bucket.has_raw_id_attrs {
                sg.has_raw_id_attrs = true;
                self.inner.has_raw_id_attrs.store(true, Ordering::Release);
            }
            if !bucket.cdc_attr_keys.is_empty() {
                let mut newly_added = 0usize;
                for k in bucket.cdc_attr_keys {
                    if sg.cdc_attr_keys.insert(k) {
                        newly_added += 1;
                    }
                }
                if newly_added > 0 {
                    self.inner
                        .cdc_attr_count
                        .fetch_add(newly_added, Ordering::Release);
                }
            }
            if min_lsn != u64::MAX {
                sg.min_lsn = sg.min_lsn.min(min_lsn);
                self.inner.min_lsn.fetch_min(min_lsn, Ordering::Release);
            }
            if max_lsn > 0 {
                sg.max_lsn = sg.max_lsn.max(max_lsn);
                self.inner.max_lsn.fetch_max(max_lsn, Ordering::Release);
            }
            // Update global row/byte atomics strictly while holding the stripe lock so
            // `drain_for_flush` (which acquires all stripe locks) always sees exact totals.
            self.inner.total_rows.fetch_add(n_rows, Ordering::Release);
            self.inner.total_bytes.fetch_add(b_bytes, Ordering::Release);
            drop(sg);
        }
        duplicate_seen
    }

    /// Convenience method: pre-partition `spans` by `trace_id` stripe and insert in ascending
    /// stripe-ID order.
    pub fn insert_batch(&self, spans: Vec<Span>, min_lsn: u64, max_lsn: u64, approx_bytes: usize) {
        let prepared = self.prepare_batch(spans, None, approx_bytes);
        self.insert_prepared_batch(prepared, min_lsn, max_lsn);
    }

    /// Convenience method matching [`Self::insert_prepared_batch_with_epoch`].
    pub fn insert_batch_with_epoch(
        &self,
        spans: Vec<Span>,
        min_lsn: u64,
        max_lsn: u64,
        approx_bytes: usize,
        epoch: &AtomicU64,
    ) -> bool {
        let prepared = self.prepare_batch(spans, None, approx_bytes);
        self.insert_prepared_batch_with_epoch(prepared, min_lsn, max_lsn, Some(epoch))
    }

    /// Insert a single span directly into its trace's stripe (used for WAL replay / replication).
    pub fn insert_one(&self, sp: Span, lsn: u64, approx_bytes: usize) {
        struct InFlightGuard<'a>(&'a AtomicUsize);
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        self.inner.in_flight_inserts.fetch_add(1, Ordering::AcqRel);
        let _in_flight = InFlightGuard(&self.inner.in_flight_inserts);

        let stripe_idx = self.stripe_for_trace(&sp.trace_id);
        let (has_lww, has_raw, cdc) = scan_span_meta(&sp);
        let arc_sp = Arc::new(sp);
        let mut sg = match self.inner.stripes[stripe_idx].lock.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let is_dup = !sg.id_set.insert((arc_sp.trace_id, arc_sp.span_id));
        sg.spans.push(arc_sp);
        sg.approx_bytes = sg.approx_bytes.saturating_add(approx_bytes);
        if has_lww || is_dup {
            sg.has_lww_attrs = true;
            self.inner.has_lww_attrs.store(true, Ordering::Release);
        }
        if has_raw {
            sg.has_raw_id_attrs = true;
            self.inner.has_raw_id_attrs.store(true, Ordering::Release);
        }
        if !cdc.is_empty() {
            let mut added = 0usize;
            for k in cdc {
                if sg.cdc_attr_keys.insert(k) {
                    added += 1;
                }
            }
            if added > 0 {
                self.inner.cdc_attr_count.fetch_add(added, Ordering::Release);
            }
        }
        if lsn != u64::MAX {
            sg.min_lsn = sg.min_lsn.min(lsn);
            self.inner.min_lsn.fetch_min(lsn, Ordering::Release);
        }
        if lsn > 0 {
            sg.max_lsn = sg.max_lsn.max(lsn);
            self.inner.max_lsn.fetch_max(lsn, Ordering::Release);
        }
        self.inner.total_rows.fetch_add(1, Ordering::Release);
        self.inner
            .total_bytes
            .fetch_add(approx_bytes, Ordering::Release);
    }

    /// Bulk-load pre-existing `Arc<Span>`s (e.g. during WAL crash recovery at DB open).
    pub fn insert_arcs(
        &self,
        spans: Vec<Arc<Span>>,
        min_lsn: u64,
        max_lsn: u64,
        total_approx_bytes: usize,
    ) {
        if spans.is_empty() {
            return;
        }
        let n_stripes = self.inner.stripes.len();
        let mask = self.inner.stripe_mask;
        let total_rows = spans.len();
        let avg_bytes = total_approx_bytes / total_rows.max(1);
        let rem = total_approx_bytes % total_rows.max(1);

        let mut slots: Vec<Option<PreparedStripeBucket>> = (0..n_stripes).map(|_| None).collect();
        for (i, arc_sp) in spans.into_iter().enumerate() {
            let stripe_idx = stripe_index_for_trace(&arc_sp.trace_id, mask);
            let (lww, raw, cdc) = scan_span_meta(&arc_sp);
            let sp_bytes = avg_bytes + usize::from(i < rem);
            let bucket = slots[stripe_idx].get_or_insert_with(|| PreparedStripeBucket {
                stripe_idx,
                spans: Vec::new(),
                approx_bytes: 0,
                has_lww_attrs: false,
                has_raw_id_attrs: false,
                cdc_attr_keys: Vec::new(),
            });
            bucket.spans.push(arc_sp);
            bucket.approx_bytes = bucket.approx_bytes.saturating_add(sp_bytes);
            bucket.has_lww_attrs |= lww;
            bucket.has_raw_id_attrs |= raw;
            if !cdc.is_empty() {
                bucket.cdc_attr_keys.extend(cdc);
            }
        }
        let buckets: Vec<PreparedStripeBucket> = slots.into_iter().flatten().collect();
        self.insert_prepared_batch(
            PreparedStripedBatch {
                buckets,
                total_rows,
                total_bytes: total_approx_bytes,
            },
            min_lsn,
            max_lsn,
        );
    }

    /// Atomically move all active stripes into the immutable flushing snapshot with ZERO visibility
    /// gap for readers and ZERO lock contention for subsequent writers on the fresh empty stripes.
    ///
    /// Returns `None` if a flushing snapshot is already in flight or if all active stripes are empty.
    pub fn drain_for_flush(&self) -> Option<DrainedFlushBatch> {
        // Lock order: `flushing` FIRST, then `stripes[0..N]` in strictly ascending order!
        let mut fg = match self.inner.flushing.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if !fg.spans.is_empty() {
            return None;
        }
        let mut stripe_guards = Vec::with_capacity(self.inner.stripes.len());
        let mut total_rows = 0usize;
        for stripe in self.inner.stripes.iter() {
            let sg = match stripe.lock.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            total_rows += sg.spans.len();
            stripe_guards.push(sg);
        }
        if total_rows == 0 {
            return None;
        }

        let mut all_spans = Vec::with_capacity(total_rows);
        let mut all_ids = HashSet::with_capacity(total_rows);
        let mut approx_bytes = 0usize;
        let mut has_lww = false;
        let mut has_raw = false;
        let mut cdc_keys = HashSet::new();
        let mut min_lsn = u64::MAX;
        let mut max_lsn = 0u64;

        for sg in stripe_guards.iter_mut() {
            if sg.spans.is_empty() {
                continue;
            }
            all_spans.append(&mut sg.spans);
            all_ids.extend(sg.id_set.drain());
            approx_bytes = approx_bytes.saturating_add(sg.approx_bytes);
            has_lww |= sg.has_lww_attrs;
            has_raw |= sg.has_raw_id_attrs;
            cdc_keys.extend(sg.cdc_attr_keys.drain());
            min_lsn = min_lsn.min(sg.min_lsn);
            max_lsn = max_lsn.max(sg.max_lsn);
            sg.clear();
        }

        // Reset active atomics while still holding ALL stripe write locks.
        self.inner.total_rows.store(0, Ordering::Release);
        self.inner.total_bytes.store(0, Ordering::Release);
        self.inner.has_lww_attrs.store(false, Ordering::Release);
        self.inner.has_raw_id_attrs.store(false, Ordering::Release);
        self.inner.cdc_attr_count.store(0, Ordering::Release);
        self.inner.min_lsn.store(u64::MAX, Ordering::Release);
        self.inner.max_lsn.store(0, Ordering::Release);

        let arc_spans = Arc::new(all_spans);
        let cdc_len = cdc_keys.len();
        fg.spans = Arc::clone(&arc_spans);
        fg.id_set = all_ids;
        fg.approx_bytes = approx_bytes;
        fg.has_lww_attrs = has_lww;
        fg.has_raw_id_attrs = has_raw;
        fg.cdc_attr_keys = cdc_keys;
        fg.min_lsn = min_lsn;
        fg.max_lsn = max_lsn;

        // Publish flushing atomics strictly before releasing locks.
        self.inner
            .flushing_rows
            .store(arc_spans.len(), Ordering::Release);
        self.inner
            .flushing_has_lww_attrs
            .store(has_lww, Ordering::Release);
        self.inner
            .flushing_has_raw_id_attrs
            .store(has_raw, Ordering::Release);
        self.inner
            .flushing_cdc_attr_count
            .store(cdc_len, Ordering::Release);

        drop(stripe_guards);
        drop(fg);

        Some(DrainedFlushBatch {
            spans: arc_spans,
            approx_bytes,
            min_lsn,
            max_lsn,
        })
    }

    /// Clear the immutable flushing snapshot after its `.tseg` segment has been atomically
    /// committed to the segment manifest.
    pub fn clear_flushing(&self) {
        let mut fg = match self.inner.flushing.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        fg.spans = Arc::new(Vec::new());
        fg.id_set.clear();
        fg.approx_bytes = 0;
        fg.has_lww_attrs = false;
        fg.has_raw_id_attrs = false;
        fg.cdc_attr_keys.clear();
        fg.min_lsn = u64::MAX;
        fg.max_lsn = 0;
        self.inner.flushing_rows.store(0, Ordering::Release);
        self.inner
            .flushing_has_lww_attrs
            .store(false, Ordering::Release);
        self.inner
            .flushing_has_raw_id_attrs
            .store(false, Ordering::Release);
        self.inner
            .flushing_cdc_attr_count
            .store(0, Ordering::Release);
    }

    /// Roll back a failed background flush by restoring all flushing spans ahead of any newer
    /// active spans inside their respective trace stripes (preserving exact chronological order!).
    pub fn restore_flushing_to_active(&self) {
        // Lock order: `flushing` FIRST, then `stripes[0..N]` in ascending order!
        let mut fg = match self.inner.flushing.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if fg.spans.is_empty() {
            return;
        }
        let restored_spans = std::mem::replace(&mut fg.spans, Arc::new(Vec::new()));
        let restored_min_lsn = fg.min_lsn;
        let restored_max_lsn = fg.max_lsn;
        let restored_approx_bytes = fg.approx_bytes;
        fg.id_set.clear();
        fg.approx_bytes = 0;
        fg.has_lww_attrs = false;
        fg.has_raw_id_attrs = false;
        fg.cdc_attr_keys.clear();
        fg.min_lsn = u64::MAX;
        fg.max_lsn = 0;

        let n_stripes = self.inner.stripes.len();
        let mask = self.inner.stripe_mask;
        let total = restored_spans.len();
        let avg_bytes = restored_approx_bytes / total.max(1);
        let rem = restored_approx_bytes % total.max(1);

        let mut per_stripe: Vec<Vec<Arc<Span>>> = (0..n_stripes).map(|_| Vec::new()).collect();
        let mut per_stripe_bytes: Vec<usize> = vec![0; n_stripes];
        for (i, sp) in restored_spans.iter().enumerate() {
            let sidx = stripe_index_for_trace(&sp.trace_id, mask);
            per_stripe[sidx].push(Arc::clone(sp));
            per_stripe_bytes[sidx] = per_stripe_bytes[sidx]
                .saturating_add(avg_bytes + usize::from(i < rem));
        }

        let mut stripe_guards = Vec::with_capacity(n_stripes);
        for stripe in self.inner.stripes.iter() {
            let sg = match stripe.lock.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            stripe_guards.push(sg);
        }

        let mut global_rows = 0usize;
        let mut global_bytes = 0usize;
        let mut global_lww = false;
        let mut global_raw = false;
        let mut global_cdc = 0usize;
        let mut global_min_lsn = u64::MAX;
        let mut global_max_lsn = 0u64;

        for (sidx, sg) in stripe_guards.iter_mut().enumerate() {
            let mut older = std::mem::take(&mut per_stripe[sidx]);
            if !older.is_empty() {
                older.append(&mut sg.spans);
                sg.spans = older;
                sg.approx_bytes = sg.approx_bytes.saturating_add(per_stripe_bytes[sidx]);
                sg.rebuild_metadata();
                if restored_min_lsn != u64::MAX {
                    sg.min_lsn = sg.min_lsn.min(restored_min_lsn);
                }
                if restored_max_lsn > 0 {
                    sg.max_lsn = sg.max_lsn.max(restored_max_lsn);
                }
            }
            global_rows = global_rows.saturating_add(sg.spans.len());
            global_bytes = global_bytes.saturating_add(sg.approx_bytes);
            global_lww |= sg.has_lww_attrs;
            global_raw |= sg.has_raw_id_attrs;
            global_cdc = global_cdc.saturating_add(sg.cdc_attr_keys.len());
            global_min_lsn = global_min_lsn.min(sg.min_lsn);
            global_max_lsn = global_max_lsn.max(sg.max_lsn);
        }

        self.inner.total_rows.store(global_rows, Ordering::Release);
        self.inner
            .total_bytes
            .store(global_bytes, Ordering::Release);
        self.inner
            .has_lww_attrs
            .store(global_lww, Ordering::Release);
        self.inner
            .has_raw_id_attrs
            .store(global_raw, Ordering::Release);
        self.inner
            .cdc_attr_count
            .store(global_cdc, Ordering::Release);
        self.inner.min_lsn.store(global_min_lsn, Ordering::Release);
        self.inner.max_lsn.store(global_max_lsn, Ordering::Release);

        self.inner.flushing_rows.store(0, Ordering::Release);
        self.inner
            .flushing_has_lww_attrs
            .store(false, Ordering::Release);
        self.inner
            .flushing_has_raw_id_attrs
            .store(false, Ordering::Release);
        self.inner
            .flushing_cdc_attr_count
            .store(0, Ordering::Release);
    }

    /// Clear all active stripes after a synchronous flush has committed them to disk.
    pub fn clear_active(&self) {
        let mut stripe_guards = Vec::with_capacity(self.inner.stripes.len());
        for stripe in self.inner.stripes.iter() {
            let sg = match stripe.lock.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            stripe_guards.push(sg);
        }
        for sg in stripe_guards.iter_mut() {
            sg.clear();
        }
        self.inner.total_rows.store(0, Ordering::Release);
        self.inner.total_bytes.store(0, Ordering::Release);
        self.inner.has_lww_attrs.store(false, Ordering::Release);
        self.inner.has_raw_id_attrs.store(false, Ordering::Release);
        self.inner.cdc_attr_count.store(0, Ordering::Release);
        self.inner.min_lsn.store(u64::MAX, Ordering::Release);
        self.inner.max_lsn.store(0, Ordering::Release);
    }

    /// Snapshot ONLY the immutable flushing spans (`Arc` clone, O(1)).
    pub fn flushing_snapshot(&self) -> Arc<Vec<Arc<Span>>> {
        match self.inner.flushing.read() {
            Ok(g) => Arc::clone(&g.spans),
            Err(p) => Arc::clone(&p.into_inner().spans),
        }
    }

    /// Snapshot ONLY the active spans across all stripes (in ascending stripe order).
    pub fn snapshot_active(&self) -> Vec<Arc<Span>> {
        let est = self.active_len();
        if est == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(est);
        for stripe in self.inner.stripes.iter() {
            let sg = match stripe.lock.read() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if !sg.spans.is_empty() {
                out.extend(sg.spans.iter().cloned());
            }
        }
        out
    }

    /// Atomically snapshot `flushing ∪ active` together with whether any snapshotted span may
    /// carry LWW attributes (`_version` / `_deleted`), capturing `fg.has_lww_attrs`, per-stripe
    /// `sg.has_lww_attrs`, and `self.inner.has_lww_attrs` strictly while holding `flushing.read()`
    /// so a concurrent `clear_flushing()` can NEVER cause LWW dedup or tombstone stripping to be
    /// skipped.
    ///
    /// Preserves strict chronological ordering per `TraceId` (`flushing` strictly precedes `active`,
    /// and all spans of the same `TraceId` live in insertion order within a single stripe).
    pub fn snapshot_all_with_lww_flag(&self) -> (Vec<Arc<Span>>, bool) {
        // Hold `flushing.read()` across scanning both `flushing` and `stripes[0..N]` so a
        // concurrent `drain_for_flush` or `clear_flushing` (which requires `flushing.write()`)
        // can neither hide/duplicate spans nor clear `fg.has_lww_attrs` across the boundary.
        let fg = match self.inner.flushing.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut has_lww = fg.has_lww_attrs || self.inner.has_lww_attrs.load(Ordering::Acquire);
        let flush_len = fg.spans.len();
        let active_est = self.active_len();
        let mut out = Vec::with_capacity(flush_len.saturating_add(active_est));
        if flush_len > 0 {
            out.extend(fg.spans.iter().cloned());
        }
        if active_est > 0 {
            for stripe in self.inner.stripes.iter() {
                let sg = match stripe.lock.read() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                if !sg.spans.is_empty() {
                    has_lww |= sg.has_lww_attrs;
                    out.extend(sg.spans.iter().cloned());
                }
            }
        }
        has_lww |= self.inner.has_lww_attrs.load(Ordering::Acquire);
        (out, has_lww)
    }

    /// Atomically snapshot `flushing ∪ active` with ZERO visibility gaps across concurrent
    /// `drain_for_flush` transitions!
    ///
    /// Preserves strict chronological ordering per `TraceId` (`flushing` strictly precedes `active`,
    /// and all spans of the same `TraceId` live in insertion order within a single stripe).
    pub fn snapshot_all(&self) -> Vec<Arc<Span>> {
        self.snapshot_all_with_lww_flag().0
    }

    /// Snapshot `active (reversed) ∪ flushing (reversed)` for newest-first secondary index rebuilds.
    pub fn snapshot_all_rev(&self) -> Vec<Arc<Span>> {
        let fg = match self.inner.flushing.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut out = Vec::with_capacity(fg.spans.len().saturating_add(self.active_len()));
        for stripe in self.inner.stripes.iter() {
            let sg = match stripe.lock.read() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if !sg.spans.is_empty() {
                out.extend(sg.spans.iter().rev().cloned());
            }
        }
        if !fg.spans.is_empty() {
            out.extend(fg.spans.iter().rev().cloned());
        }
        out
    }

    /// Snapshot `flushing ∪ active` with exact Last-Write-Wins (LWW) deduplication by
    /// `(tenant_scope, trace_id, span_id, raw_span_id)`, dropping winning delete tombstones.
    pub fn snapshot_all_lww(&self) -> Vec<Arc<Span>> {
        let (all, has_lww) = self.snapshot_all_with_lww_flag();
        if !has_lww {
            return all;
        }
        let mut winners: HashMap<SpanLwwKey, SpanLwwMerger> = HashMap::with_capacity(all.len());
        let mut zero_id_spans: Vec<Arc<Span>> = Vec::new();
        for (rank, sp) in all.into_iter().enumerate() {
            let ver = span_lww_version(&sp);
            let del = span_is_deleted(&sp);
            if sp.span_id.is_zero() {
                if !del {
                    zero_id_spans.push(sp);
                }
                continue;
            }
            let key = sp.lww_key();
            match winners.get_mut(&key) {
                Some(merger) => {
                    merger.push(ver, del, rank as u128, (*sp).clone());
                }
                None => {
                    winners.insert(key, SpanLwwMerger::new(ver, del, rank as u128, (*sp).clone()));
                }
            }
        }
        let mut live: Vec<(u128, Arc<Span>)> = winners
            .into_values()
            .filter_map(|merger| {
                let (_, del, rank, sp) = merger.finalize();
                if del {
                    None
                } else {
                    Some((rank, Arc::new(sp)))
                }
            })
            .collect();
        live.sort_unstable_by_key(|(rank, _)| *rank);
        let mut out: Vec<Arc<Span>> = live.into_iter().map(|(_, sp)| sp).collect();
        out.extend(zero_id_spans);
        out
    }

    /// O(1/N) single-trace lookup across `flushing ∪ active`: acquires ONLY the single stripe
    /// owning `trace_id`!
    pub fn spans_for_trace(&self, trace_id: &TraceId) -> Vec<Arc<Span>> {
        let fg = match self.inner.flushing.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut out = Vec::new();
        for sp in fg.spans.iter() {
            if sp.trace_id == *trace_id {
                out.push(Arc::clone(sp));
            }
        }
        let sidx = self.stripe_for_trace(trace_id);
        let sg = match self.inner.stripes[sidx].lock.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        for sp in &sg.spans {
            if sp.trace_id == *trace_id {
                out.push(Arc::clone(sp));
            }
        }
        out
    }

    /// Lookup spans matching any trace in `trace_ids` across `flushing ∪ active`, touching ONLY
    /// the stripes corresponding to `trace_ids` in strictly ascending order!
    pub fn spans_for_traces(&self, trace_ids: &HashSet<TraceId>) -> Vec<Arc<Span>> {
        if trace_ids.is_empty() {
            return Vec::new();
        }
        let fg = match self.inner.flushing.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut out = Vec::new();
        if !fg.spans.is_empty() {
            for sp in fg.spans.iter() {
                if trace_ids.contains(&sp.trace_id) {
                    out.push(Arc::clone(sp));
                }
            }
        }
        let mut touched = vec![false; self.inner.stripes.len()];
        for tid in trace_ids {
            touched[self.stripe_for_trace(tid)] = true;
        }
        for (sidx, &hit) in touched.iter().enumerate() {
            if !hit {
                continue;
            }
            let sg = match self.inner.stripes[sidx].lock.read() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            for sp in &sg.spans {
                if trace_ids.contains(&sp.trace_id) {
                    out.push(Arc::clone(sp));
                }
            }
        }
        out
    }

    /// O(1) per-pair probe checking whether the in-flight flushing snapshot contains any pair in `pairs`.
    pub fn flushing_contains_any_id_pair(&self, pairs: &HashSet<(TraceId, SpanId)>) -> bool {
        if self.flushing_is_empty() || pairs.is_empty() {
            return false;
        }
        let fg = match self.inner.flushing.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        !fg.id_set.is_empty() && pairs.iter().any(|p| fg.id_set.contains(p))
    }

    /// Return all in-flight flushing spans whose `(trace_id, span_id)` appears in `pairs`.
    pub fn flushing_matching_id_pairs(&self, pairs: &HashSet<(TraceId, SpanId)>) -> Vec<Arc<Span>> {
        if self.flushing_is_empty() || pairs.is_empty() {
            return Vec::new();
        }
        let fg = match self.inner.flushing.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if fg.id_set.is_empty() || !pairs.iter().any(|p| fg.id_set.contains(p)) {
            return Vec::new();
        }
        fg.spans
            .iter()
            .filter(|sp| pairs.contains(&(sp.trace_id, sp.span_id)))
            .map(Arc::clone)
            .collect()
    }

    /// Return all active spans whose `(trace_id, span_id)` appears in `pairs`.
    /// Only inspects stripes hashed to by `pairs` and skips any stripe whose `id_set` has no hit!
    pub fn active_matching_id_pairs(&self, pairs: &HashSet<(TraceId, SpanId)>) -> Vec<Arc<Span>> {
        if self.active_is_empty() || pairs.is_empty() {
            return Vec::new();
        }
        let n_stripes = self.inner.stripes.len();
        let mut by_stripe: Vec<Vec<(TraceId, SpanId)>> = (0..n_stripes).map(|_| Vec::new()).collect();
        for &p in pairs {
            by_stripe[self.stripe_for_trace(&p.0)].push(p);
        }
        let mut out = Vec::new();
        for (sidx, stripe_pairs) in by_stripe.into_iter().enumerate() {
            if stripe_pairs.is_empty() {
                continue;
            }
            let sg = match self.inner.stripes[sidx].lock.read() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if sg.id_set.is_empty() || !stripe_pairs.iter().any(|p| sg.id_set.contains(p)) {
                continue;
            }
            for sp in &sg.spans {
                if pairs.contains(&(sp.trace_id, sp.span_id)) {
                    out.push(Arc::clone(sp));
                }
            }
        }
        out
    }

    /// Retain only active spans satisfying `pred` across all stripes, recomputing stripe metadata
    /// and global atomic counters. Returns the number of removed spans.
    pub fn retain_active<F>(&self, mut pred: F) -> usize
    where
        F: FnMut(&Span) -> bool,
    {
        let mut stripe_guards = Vec::with_capacity(self.inner.stripes.len());
        for stripe in self.inner.stripes.iter() {
            let sg = match stripe.lock.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            stripe_guards.push(sg);
        }
        let mut removed = 0usize;
        let mut global_rows = 0usize;
        let mut global_bytes = 0usize;
        let mut global_lww = false;
        let mut global_raw = false;
        let mut global_cdc = 0usize;
        let mut global_min_lsn = u64::MAX;
        let mut global_max_lsn = 0u64;

        for sg in stripe_guards.iter_mut() {
            let before = sg.spans.len();
            if before > 0 {
                sg.spans.retain(|sp| pred(sp));
                let after = sg.spans.len();
                if after < before {
                    removed += before - after;
                    sg.approx_bytes = (sg.approx_bytes.saturating_mul(after)) / before;
                    sg.rebuild_metadata();
                }
            }
            global_rows = global_rows.saturating_add(sg.spans.len());
            global_bytes = global_bytes.saturating_add(sg.approx_bytes);
            global_lww |= sg.has_lww_attrs;
            global_raw |= sg.has_raw_id_attrs;
            global_cdc = global_cdc.saturating_add(sg.cdc_attr_keys.len());
            global_min_lsn = global_min_lsn.min(sg.min_lsn);
            global_max_lsn = global_max_lsn.max(sg.max_lsn);
        }

        if removed > 0 {
            self.inner.total_rows.store(global_rows, Ordering::Release);
            self.inner
                .total_bytes
                .store(global_bytes, Ordering::Release);
            self.inner
                .has_lww_attrs
                .store(global_lww, Ordering::Release);
            self.inner
                .has_raw_id_attrs
                .store(global_raw, Ordering::Release);
            self.inner
                .cdc_attr_count
                .store(global_cdc, Ordering::Release);
            self.inner.min_lsn.store(global_min_lsn, Ordering::Release);
            self.inner.max_lsn.store(global_max_lsn, Ordering::Release);
        }
        removed
    }

    /// Targeted retain over ONLY the stripes hashed to by `trace_ids` (used for trace purges
    /// and LWW live-update pruning). Acquires all stripes only when global metadata flags must
    /// be recomputed after a removal.
    pub fn retain_active_for_traces<F>(&self, trace_ids: &HashSet<TraceId>, pred: F) -> usize
    where
        F: Fn(&Span) -> bool,
    {
        if trace_ids.is_empty() || self.active_is_empty() {
            return 0;
        }
        let n_stripes = self.inner.stripes.len();
        let mut touched = vec![false; n_stripes];
        for tid in trace_ids {
            touched[self.stripe_for_trace(tid)] = true;
        }
        let mut removed = 0usize;
        let mut bytes_removed = 0usize;
        let mut need_flag_recompute = false;

        for (sidx, &hit) in touched.iter().enumerate() {
            if !hit {
                continue;
            }
            let mut sg = match self.inner.stripes[sidx].lock.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let before = sg.spans.len();
            if before == 0 {
                continue;
            }
            let had_meta = sg.has_lww_attrs || sg.has_raw_id_attrs || !sg.cdc_attr_keys.is_empty();
            let bytes_before = sg.approx_bytes;
            sg.spans.retain(|sp| pred(sp));
            let after = sg.spans.len();
            if after < before {
                let delta = before - after;
                removed += delta;
                sg.approx_bytes = (bytes_before.saturating_mul(after)) / before;
                bytes_removed = bytes_removed.saturating_add(bytes_before.saturating_sub(sg.approx_bytes));
                sg.rebuild_metadata();
                if had_meta {
                    need_flag_recompute = true;
                }
                self.inner.total_rows.fetch_sub(delta, Ordering::Release);
                self.inner
                    .total_bytes
                    .fetch_sub(bytes_before.saturating_sub(sg.approx_bytes), Ordering::Release);
            }
        }
        let _ = bytes_removed;

        if need_flag_recompute {
            let mut global_lww = false;
            let mut global_raw = false;
            let mut global_cdc = 0usize;
            for stripe in self.inner.stripes.iter() {
                let sg = match stripe.lock.read() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                global_lww |= sg.has_lww_attrs;
                global_raw |= sg.has_raw_id_attrs;
                global_cdc = global_cdc.saturating_add(sg.cdc_attr_keys.len());
            }
            self.inner
                .has_lww_attrs
                .store(global_lww, Ordering::Release);
            self.inner
                .has_raw_id_attrs
                .store(global_raw, Ordering::Release);
            self.inner
                .cdc_attr_count
                .store(global_cdc, Ordering::Release);
        }
        removed
    }

    /// Prune superseded LWW copies from active stripes touched by `trace_ids`, keeping at most the
    /// single latest winning span (by [`lww_winner_replaces`]) per matched key whose version is at
    /// least `min_ver`. Runs in two linear passes per touched stripe while holding only that
    /// stripe's write lock, so equal-`_version` later writes supersede earlier copies atomically
    /// in insertion order.
    pub fn prune_lww_superseded_for_traces<F>(
        &self,
        trace_ids: &HashSet<TraceId>,
        key_and_min_ver: F,
    ) -> usize
    where
        F: Fn(&Span) -> Option<(SpanLwwKey, u64)>,
    {
        if trace_ids.is_empty() || self.active_is_empty() {
            return 0;
        }
        let n_stripes = self.inner.stripes.len();
        let mut touched = vec![false; n_stripes];
        for tid in trace_ids {
            touched[self.stripe_for_trace(tid)] = true;
        }
        let mut removed = 0usize;
        let mut need_flag_recompute = false;

        for (sidx, &hit) in touched.iter().enumerate() {
            if !hit {
                continue;
            }
            let mut sg = match self.inner.stripes[sidx].lock.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let before = sg.spans.len();
            if before == 0 {
                continue;
            }
            let mut winners: HashMap<SpanLwwKey, (u64, bool, usize)> = HashMap::new();
            let mut matched: Vec<Option<(SpanLwwKey, u64)>> = Vec::with_capacity(before);
            for (idx, sp) in sg.spans.iter().enumerate() {
                let m = key_and_min_ver(sp);
                if let Some((ref key, _)) = m {
                    let ver = span_lww_version(sp);
                    let del = span_is_deleted(sp);
                    match winners.get(key) {
                        Some(&(ex_ver, ex_del, ex_idx)) => {
                            if lww_winner_replaces(ex_ver, ex_del, ex_idx, ver, del, idx) {
                                winners.insert(key.clone(), (ver, del, idx));
                            }
                        }
                        None => {
                            winners.insert(key.clone(), (ver, del, idx));
                        }
                    }
                }
                matched.push(m);
            }
            if winners.is_empty() {
                continue;
            }
            let had_meta = sg.has_lww_attrs || sg.has_raw_id_attrs || !sg.cdc_attr_keys.is_empty();
            let bytes_before = sg.approx_bytes;
            let mut idx = 0usize;
            sg.spans.retain(|sp| {
                let cur = idx;
                idx += 1;
                match &matched[cur] {
                    None => true,
                    Some((key, min_ver)) => {
                        span_lww_version(sp) >= *min_ver
                            && winners
                                .get(key)
                                .is_some_and(|&(_, _, win_idx)| win_idx == cur)
                    }
                }
            });
            let after = sg.spans.len();
            if after < before {
                let delta = before - after;
                removed += delta;
                sg.approx_bytes = (bytes_before.saturating_mul(after)) / before;
                sg.rebuild_metadata();
                if had_meta {
                    need_flag_recompute = true;
                }
                self.inner.total_rows.fetch_sub(delta, Ordering::Release);
                self.inner
                    .total_bytes
                    .fetch_sub(bytes_before.saturating_sub(sg.approx_bytes), Ordering::Release);
            }
        }

        if need_flag_recompute {
            let mut global_lww = false;
            let mut global_raw = false;
            let mut global_cdc = 0usize;
            for stripe in self.inner.stripes.iter() {
                let sg = match stripe.lock.read() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                global_lww |= sg.has_lww_attrs;
                global_raw |= sg.has_raw_id_attrs;
                global_cdc = global_cdc.saturating_add(sg.cdc_attr_keys.len());
            }
            self.inner
                .has_lww_attrs
                .store(global_lww, Ordering::Release);
            self.inner
                .has_raw_id_attrs
                .store(global_raw, Ordering::Release);
            self.inner
                .cdc_attr_count
                .store(global_cdc, Ordering::Release);
        }
        removed
    }

    /// Check whether active stripes contain enough distinct projects (>= 32) and attribute keys
    /// (>= 2,048) across >= 1,024 rows to warrant multi-tenant affinity partitioning on flush.
    pub fn needs_affinity_split(&self) -> bool {
        if self.active_len() < 1_024 {
            return false;
        }
        let mut distinct_projects: HashSet<String> = HashSet::new();
        let mut sample_attr_keys: HashSet<String> = HashSet::new();
        for stripe in self.inner.stripes.iter() {
            let sg = match stripe.lock.read() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            for sp in &sg.spans {
                if let Some(JsonValue::String(pid)) = sp.attributes.get("project_id")
                    && !pid.is_empty()
                    && distinct_projects.len() < 32
                    && !distinct_projects.contains(pid.as_str())
                {
                    distinct_projects.insert(pid.clone());
                }
                if sample_attr_keys.len() < 2_048 {
                    for k in sp.attributes.keys() {
                        if sample_attr_keys.len() >= 2_048 {
                            break;
                        }
                        if !sample_attr_keys.contains(k.as_str()) {
                            sample_attr_keys.insert(k.clone());
                        }
                    }
                }
                if distinct_projects.len() >= 32 && sample_attr_keys.len() >= 2_048 {
                    return true;
                }
            }
        }
        distinct_projects.len() >= 32 && sample_attr_keys.len() >= 2_048
    }
}

/// Iterate active memtable spans (`&StripedSpanMemTable`) so `flushing_span_memtable.iter().chain(&span_memtable)`
/// works seamlessly across the query engine with zero duplicate yields.
impl IntoIterator for &StripedSpanMemTable {
    type Item = Arc<Span>;
    type IntoIter = std::vec::IntoIter<Arc<Span>>;

    fn into_iter(self) -> Self::IntoIter {
        self.snapshot_active().into_iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Barrier;
    use std::thread;

    fn make_span(trace_seq: u64, span_seq: u64, model: &str) -> Span {
        let mut tid = [0u8; 16];
        tid[0..8].copy_from_slice(&trace_seq.to_be_bytes());
        tid[8..16].copy_from_slice(&(trace_seq.wrapping_mul(0x9E37_79B9)).to_be_bytes());
        let sid = (span_seq.max(1)).to_be_bytes();
        Span {
            trace_id: TraceId(tid),
            span_id: SpanId(sid),
            name: format!("span_{trace_seq}_{span_seq}"),
            model: model.to_string(),
            start_ns: 1_700_000_000_000_000_000 + span_seq * 1_000_000,
            end_ns: 1_700_000_000_000_000_000 + span_seq * 1_000_000 + 500_000,
            ..Span::default()
        }
    }

    fn make_lww_span(
        trace_seq: u64,
        span_seq: u64,
        version: u64,
        is_deleted: bool,
        model: &str,
    ) -> Span {
        let mut sp = make_span(trace_seq, span_seq, model);
        let mut attrs = BTreeMap::new();
        attrs.insert("_version".into(), JsonValue::Int(version as i64));
        if is_deleted {
            attrs.insert("is_deleted".into(), JsonValue::Bool(true));
        }
        sp.attributes = attrs;
        sp
    }

    #[test]
    fn test_trace_affinity_and_uniform_stripe_distribution() {
        let mt = StripedSpanMemTable::new();
        assert_eq!(mt.num_stripes(), DEFAULT_MEMTABLE_STRIPES);

        // All spans of the same trace land deterministically in the same stripe.
        let s1 = make_span(42, 1, "claude-sonnet-4");
        let s2 = make_span(42, 2, "claude-sonnet-4");
        assert_eq!(
            mt.stripe_for_trace(&s1.trace_id),
            mt.stripe_for_trace(&s2.trace_id)
        );

        // Sequential trace IDs distribute across all 16 stripes.
        let mut counts = [0usize; DEFAULT_MEMTABLE_STRIPES];
        for t in 0..1_600u64 {
            let sp = make_span(t, 1, "gpt-4o");
            counts[mt.stripe_for_trace(&sp.trace_id)] += 1;
        }
        for (i, &c) in counts.iter().enumerate() {
            assert!(
                (50..=160).contains(&c),
                "stripe {i} skewed: got {c} out of 1600 traces"
            );
        }
    }

    #[test]
    fn test_zero_gap_flush_and_restore_rollback() {
        let mt = StripedSpanMemTable::new();
        let batch1: Vec<Span> = (1..=64).map(|i| make_span(i % 16, i, "model-a")).collect();
        mt.insert_batch(batch1, 1, 64, 64 * 256);
        assert_eq!(mt.active_len(), 64);
        assert_eq!(mt.flushing_len(), 0);
        assert_eq!(mt.total_len(), 64);
        assert_eq!(mt.active_lsn_bounds(), (1, 64));

        // Drain active -> flushing: active becomes 0, flushing becomes 64, total stays 64!
        let drained = mt.drain_for_flush().expect("must drain 64 spans");
        assert_eq!(drained.spans.len(), 64);
        assert_eq!(drained.min_lsn, 1);
        assert_eq!(drained.max_lsn, 64);
        assert_eq!(mt.active_len(), 0);
        assert_eq!(mt.flushing_len(), 64);
        assert_eq!(mt.total_len(), 64);
        assert!(mt.drain_for_flush().is_none(), "second drain while in-flight must return None");

        // Concurrent writers immediately append into fresh active stripes!
        let batch2: Vec<Span> = (65..=100).map(|i| make_span(i % 16, i, "model-b")).collect();
        mt.insert_batch(batch2, 65, 100, 36 * 256);
        assert_eq!(mt.active_len(), 36);
        assert_eq!(mt.flushing_len(), 64);
        assert_eq!(mt.total_len(), 100);
        assert_eq!(mt.snapshot_all().len(), 100);

        // Simulate flush failure -> restore flushing back ahead of newer active spans!
        mt.restore_flushing_to_active();
        assert_eq!(mt.flushing_len(), 0);
        assert_eq!(mt.active_len(), 100);
        assert_eq!(mt.total_len(), 100);
        assert_eq!(mt.active_lsn_bounds(), (1, 100));

        // Drain again and clear cleanly.
        let drained2 = mt.drain_for_flush().expect("must drain all 100 spans");
        assert_eq!(drained2.spans.len(), 100);
        mt.clear_flushing();
        assert!(mt.is_empty());
        assert_eq!(mt.snapshot_all().len(), 0);
    }

    #[test]
    fn test_lww_deduplication_across_flush_boundary() {
        let mt = StripedSpanMemTable::new();
        // Insert v1 live spans and move them into flushing snapshot.
        let v1_spans = vec![
            make_lww_span(7, 1, 1, false, "v1-a"),
            make_lww_span(7, 2, 1, false, "v1-b"),
            make_lww_span(8, 1, 2, false, "v2-c"),
        ];
        mt.insert_batch(v1_spans, 1, 3, 1024);
        assert!(mt.has_lww_attrs());

        let _drained = mt.drain_for_flush().unwrap();
        assert!(mt.has_lww_attrs(), "flushing snapshot must preserve has_lww_attrs flag");

        // While v1 is in flushing, write:
        // - v2 update for (7, 1) -> must supersede v1!
        // - v2 delete tombstone for (7, 2) -> must suppress (7, 2)!
        // - stale v1 update for (8, 1) -> must NOT override v2!
        let newer = vec![
            make_lww_span(7, 1, 2, false, "v2-a"),
            make_lww_span(7, 2, 2, true, "del-b"),
            make_lww_span(8, 1, 1, false, "stale-c"),
        ];
        mt.insert_batch(newer, 4, 6, 1024);

        let resolved = mt.snapshot_all_lww();
        assert_eq!(resolved.len(), 2, "tombstoned span (7,2) must be suppressed");
        let by_model: HashMap<String, String> = resolved
            .iter()
            .map(|s| (s.name.clone(), s.model.clone()))
            .collect();
        assert_eq!(by_model.get("span_7_1").map(String::as_str), Some("v2-a"));
        assert_eq!(by_model.get("span_8_1").map(String::as_str), Some("v2-c"));
    }

    #[test]
    fn test_prune_lww_superseded_equal_version_keeps_later_write() {
        let mt = StripedSpanMemTable::new();
        let first = make_lww_span(7, 1, 7, false, "first_v7");
        let other = make_lww_span(7, 2, 7, false, "other_v7");
        let second = make_lww_span(7, 1, 7, false, "second_v7");
        let target_key = first.lww_key();
        let target_tid = first.trace_id;
        mt.insert_batch(vec![first, other, second], 1, 3, 768);
        assert_eq!(mt.active_len(), 3);

        let tids: HashSet<TraceId> = [target_tid].into_iter().collect();
        let pruned = mt.prune_lww_superseded_for_traces(&tids, |sp| {
            let k = sp.lww_key();
            (k == target_key).then_some((k, 7))
        });
        assert_eq!(pruned, 1, "only the earlier equal-version copy must be pruned");
        let active = mt.snapshot_active();
        assert_eq!(active.len(), 2);
        let by_name: HashMap<String, String> = active
            .iter()
            .map(|s| (s.name.clone(), s.model.clone()))
            .collect();
        assert_eq!(by_name.get("span_7_1").map(String::as_str), Some("second_v7"));
        assert_eq!(by_name.get("span_7_2").map(String::as_str), Some("other_v7"));
    }

    #[test]
    fn test_16_writer_concurrent_ingest_readers_and_flushes_zero_loss() {
        const NUM_WRITERS: usize = 16;
        const BATCHES_PER_WRITER: usize = 40;
        const BATCH_SIZE: usize = 25;
        const EXPECTED_TOTAL: usize = NUM_WRITERS * BATCHES_PER_WRITER * BATCH_SIZE; // 16,000 spans

        let mt = StripedSpanMemTable::new();
        let committed_flushed: Arc<RwLock<Vec<Arc<Span>>>> = Arc::new(RwLock::new(Vec::new()));
        let writers_done = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(Barrier::new(NUM_WRITERS + 5)); // 16 writers + 4 readers + 1 flusher
        let reader_checks = Arc::new(AtomicUsize::new(0));
        let flush_cycles = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();

        // 16 concurrent writer threads verifying immediate read-your-own-writes after every batch!
        for w in 0..NUM_WRITERS {
            let mt_w = mt.clone();
            let flushed_w = Arc::clone(&committed_flushed);
            let bar = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                bar.wait();
                for b in 0..BATCHES_PER_WRITER {
                    let base = (w * BATCHES_PER_WRITER + b) * BATCH_SIZE;
                    let mut batch = Vec::with_capacity(BATCH_SIZE);
                    for i in 0..BATCH_SIZE {
                        let seq = (base + i + 1) as u64;
                        let trace_seq = (w as u64) * 1_000 + (b as u64);
                        batch.push(make_span(trace_seq, seq, "concurrent-model"));
                    }
                    let probe_tid = batch[0].trace_id;
                    let probe_sid = batch[0].span_id;
                    let min_lsn = (base + 1) as u64;
                    let max_lsn = (base + BATCH_SIZE) as u64;
                    mt_w.insert_batch(batch, min_lsn, max_lsn, BATCH_SIZE * 200);

                    // Strict read-your-own-writes check across active ∪ flushing ∪ committed_flushed:
                    let in_mem = mt_w
                        .spans_for_trace(&probe_tid)
                        .iter()
                        .any(|sp| sp.span_id == probe_sid);
                    if !in_mem {
                        let in_disk = flushed_w
                            .read()
                            .unwrap()
                            .iter()
                            .any(|sp| sp.trace_id == probe_tid && sp.span_id == probe_sid);
                        assert!(
                            in_disk,
                            "READ-YOUR-OWN-WRITES VIOLATION: writer {w} batch {b} span lost!"
                        );
                    }
                }
            }));
        }

        // 1 concurrent flusher cycling drain_for_flush -> simulated disk commit -> clear_flushing!
        {
            let mt_f = mt.clone();
            let flushed_f = Arc::clone(&committed_flushed);
            let done_f = Arc::clone(&writers_done);
            let cycles_f = Arc::clone(&flush_cycles);
            let bar = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                bar.wait();
                loop {
                    if let Some(drained) = mt_f.drain_for_flush() {
                        // Simulate off-lock .tseg build while writers continue appending!
                        let cloned: Vec<Arc<Span>> = drained.spans.iter().cloned().collect();
                        {
                            // Commit to simulated disk BEFORE clearing flushing (zero-gap protocol!).
                            let mut disk = flushed_f.write().unwrap();
                            disk.extend(cloned);
                            mt_f.clear_flushing();
                        }
                        cycles_f.fetch_add(1, Ordering::Relaxed);
                    } else if done_f.load(Ordering::Acquire) {
                        break;
                    } else {
                        thread::yield_now();
                    }
                }
            }));
        }

        // 4 concurrent reader threads continuously snapshotting active ∪ flushing!
        for _ in 0..4 {
            let mt_r = mt.clone();
            let done_r = Arc::clone(&writers_done);
            let checks_r = Arc::clone(&reader_checks);
            let bar = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                bar.wait();
                while !done_r.load(Ordering::Acquire) {
                    let snap = mt_r.snapshot_all();
                    // Verify no duplicate (TraceId, SpanId) inside snapshot_all!
                    let mut seen = HashSet::with_capacity(snap.len());
                    for sp in &snap {
                        assert!(
                            seen.insert((sp.trace_id, sp.span_id)),
                            "DUPLICATE span observed in snapshot_all during concurrent flush!"
                        );
                    }
                    checks_r.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }

        // Join the 16 writers first, then signal flusher & readers to finish cleanly.
        for h in handles.drain(..NUM_WRITERS) {
            h.join().expect("writer thread panicked");
        }
        writers_done.store(true, Ordering::Release);
        for h in handles {
            h.join().expect("flusher/reader thread panicked");
        }

        // Drain any remaining active spans.
        if let Some(rem) = mt.drain_for_flush() {
            committed_flushed.write().unwrap().extend(rem.spans.iter().cloned());
            mt.clear_flushing();
        }
        assert!(mt.is_empty());

        // Verify 100% exact final count with ZERO lost spans and ZERO duplicates!
        let all_disk = committed_flushed.read().unwrap();
        assert_eq!(
            all_disk.len(),
            EXPECTED_TOTAL,
            "expected {EXPECTED_TOTAL} spans, got {}",
            all_disk.len()
        );
        let unique: HashSet<(TraceId, SpanId)> =
            all_disk.iter().map(|s| (s.trace_id, s.span_id)).collect();
        assert_eq!(unique.len(), EXPECTED_TOTAL, "duplicate spans detected!");
        assert!(flush_cycles.load(Ordering::Relaxed) >= 1);
        assert!(reader_checks.load(Ordering::Relaxed) >= 1);
    }

    #[test]
    fn test_retain_and_id_pair_probe_correctness() {
        let mt = StripedSpanMemTable::new();
        let mut batch = Vec::new();
        for t in 1..=32u64 {
            let mut sp = make_span(t, t * 10, "gpt-4o");
            sp.user_id = if t % 2 == 0 { "alice".into() } else { "bob".into() };
            if t == 5 {
                sp.attributes
                    .insert("_version".into(), JsonValue::Int(2));
            }
            if t == 9 {
                sp.attributes.insert(
                    "payload".into(),
                    JsonValue::String(format!("{ATTR_CDC_STR_PREFIX}deadbeef")),
                );
            }
            batch.push(sp);
        }
        mt.insert_batch(batch, 1, 32, 32 * 128);
        assert!(mt.has_lww_attrs());
        assert!(mt.has_cdc_attr_key("payload"));
        assert!(!mt.has_cdc_attr_key("nonexistent"));

        // Probe specific (TraceId, SpanId) pairs.
        let target5 = make_span(5, 50, "gpt-4o");
        let target9 = make_span(9, 90, "gpt-4o");
        let mut probe_pairs = HashSet::new();
        probe_pairs.insert((target5.trace_id, target5.span_id));
        probe_pairs.insert((target9.trace_id, target9.span_id));
        let hits = mt.active_matching_id_pairs(&probe_pairs);
        assert_eq!(hits.len(), 2);

        // Targeted trace retain removes trace 5 -> clears has_lww_attrs!
        let mut tset = HashSet::new();
        tset.insert(target5.trace_id);
        let removed_t5 = mt.retain_active_for_traces(&tset, |s| s.trace_id != target5.trace_id);
        assert_eq!(removed_t5, 1);
        assert_eq!(mt.active_len(), 31);
        assert!(!mt.has_lww_attrs(), "has_lww_attrs must clear once last LWW span removed");
        assert!(mt.has_cdc_attr_key("payload"));

        // Full retain removes all alice spans (16 spans).
        let removed_alice = mt.retain_active(|s| s.user_id != "alice");
        assert_eq!(removed_alice, 16);
        assert_eq!(mt.active_len(), 15);
    }

    #[test]
    fn test_snapshot_all_lww_never_skips_dedup_under_concurrent_clear_flushing() {
        let mt = StripedSpanMemTable::new();

        // Direct atomic check: flushing carries an LWW tombstone while active is empty.
        let sp_v1 = make_lww_span(42, 420, 1, false, "gpt-4o");
        let sp_del = make_lww_span(42, 420, 2, true, "gpt-4o");
        mt.insert_batch(vec![sp_v1, sp_del], 1, 2, 256);
        let _drained = mt.drain_for_flush().unwrap();
        let (raw_snap, has_lww) = mt.snapshot_all_with_lww_flag();
        assert_eq!(raw_snap.len(), 2);
        assert!(has_lww, "flushing LWW flag must be captured atomically under flushing.read()");
        assert!(mt.snapshot_all_lww().is_empty(), "tombstoned span must be stripped");
        mt.clear_flushing();

        // Concurrent stress: writer + flusher cycling tombstones through `flushing` while readers
        // call `snapshot_all_lww()` — no tombstoned span may EVER leak out of `snapshot_all_lww()`.
        let stop = Arc::new(AtomicBool::new(false));
        let mt_w = mt.clone();
        let stop_w = Arc::clone(&stop);
        let writer = thread::spawn(move || {
            for iter in 1..=200u64 {
                let v1 = make_lww_span(100 + iter, 1000 + iter, 1, false, "m1");
                let tomb = make_lww_span(100 + iter, 1000 + iter, 2, true, "m1");
                mt_w.insert_batch(vec![v1, tomb], iter * 2, iter * 2 + 1, 256);
                if mt_w.drain_for_flush().is_some() {
                    thread::yield_now();
                    mt_w.clear_flushing();
                }
            }
            stop_w.store(true, Ordering::Release);
        });

        let mut reader_iters = 0usize;
        while !stop.load(Ordering::Acquire) {
            let live = mt.snapshot_all_lww();
            for sp in &live {
                assert!(
                    !span_is_deleted(sp),
                    "delete tombstone leaked out of snapshot_all_lww during concurrent clear_flushing!"
                );
            }
            reader_iters += 1;
        }
        writer.join().unwrap();
        assert!(reader_iters >= 1);
    }
}
