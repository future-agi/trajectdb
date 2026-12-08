//! Morsel-Driven Lock-Free Parallel Execution Pipeline (Leis et al., SIGMOD '14).
//!
//! Built strictly on `std::thread::scope` and `std::sync::atomic` (zero external crates):
//! - [`MorselDispatcher`]: Lock-free work-stealing range allocator dispatching 4,096-row morsels
//!   with zero work imbalance even on severely skewed partitions.
//! - [`ParallelMorselHashJoin`]: Radix-partitioned cache-friendly hash join that builds both
//!   a flat per-partition hash directory (`u32` row indices) and a [`BloomJoinFilter`] for
//!   semi-join probe pushdown, supporting lock-free parallel `INNER`, `LEFT OUTER`, and `SEMI` probes.
//! - [`ParallelMorselGroupBy`]: Thread-local open-addressed hash aggregation over stolen 4,096-row
//!   morsels followed by lock-free parallel partitioned merge.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::codec::bp128::{BP128_BLOCK, Bp128Col};
use crate::codec::columnar::{AlpF64Col, DecodedF64Col, DecodedStringCol};
use crate::codec::simd_arch::{SimdCmpOp, simd_bitmask_and_hw};
use crate::query::cbo::{BloomJoinFilter, mix64};

/// Default number of rows per work-stealing morsel (Leis et al., SIGMOD '14).
pub const MORSEL_ROWS: usize = 4_096;

/// Sentinel build-side row index emitted by [`ParallelMorselHashJoin::probe_left_outer`]
/// for probe rows that matched zero build rows.
pub const UNMATCHED_ROW_SENTINEL: u32 = u32::MAX;

/// Number of radix partitions for parallel hash join builds (`64` keeps partitions L1/L2 resident).
const JOIN_RADIX_BITS: u32 = 6;
const JOIN_PARTITIONS: usize = 1 << JOIN_RADIX_BITS;
const JOIN_PART_SHIFT: u32 = 64 - JOIN_RADIX_BITS;
const PARALLEL_BUILD_THRESHOLD: usize = 16_384;

/// Resolve effective worker thread count (`0` defaults to available hardware parallelism),
/// capped so we never spawn idle threads beyond the number of morsels.
#[inline]
fn resolve_workers(num_threads: usize, total_items: usize, chunk_size: usize) -> usize {
    if total_items == 0 {
        return 0;
    }
    let requested = if num_threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        num_threads
    };
    let max_useful = total_items.div_ceil(chunk_size.max(1)).max(1);
    requested.clamp(1, max_useful)
}

// ── Lock-Free Work-Stealing Morsel Dispatcher ────────────────────────────────────────────────────

/// Lock-free work-stealing morsel range allocator backed by a single [`AtomicUsize`].
///
/// Splits `[0, total_rows)` into contiguous `[start, end)` morsels of up to `morsel_size` rows.
#[derive(Debug)]
pub struct MorselDispatcher {
    next_row: AtomicUsize,
    total_rows: usize,
    morsel_size: usize,
}

impl MorselDispatcher {
    /// Create a dispatcher with the default [`MORSEL_ROWS`] (4,096) morsel granularity.
    #[inline]
    pub fn new(total_rows: usize) -> Self {
        Self::with_morsel_size(total_rows, MORSEL_ROWS)
    }

    /// Create a dispatcher with a custom `morsel_size` (clamped to `>= 1`).
    #[inline]
    pub fn with_morsel_size(total_rows: usize, morsel_size: usize) -> Self {
        Self {
            next_row: AtomicUsize::new(0),
            total_rows,
            morsel_size: morsel_size.max(1),
        }
    }

    /// Total number of rows scheduled by this dispatcher.
    #[inline]
    pub fn total_rows(&self) -> usize {
        self.total_rows
    }

    /// Configured morsel size in rows.
    #[inline]
    pub fn morsel_size(&self) -> usize {
        self.morsel_size
    }

    /// Claim the next `[start, end)` morsel lock-free, returning `None` when exhausted.
    #[inline]
    pub fn next_morsel(&self) -> Option<(usize, usize)> {
        loop {
            let start = self.next_row.load(Ordering::Relaxed);
            if start >= self.total_rows {
                return None;
            }
            let end = start.saturating_add(self.morsel_size).min(self.total_rows);
            if self
                .next_row
                .compare_exchange_weak(start, end, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Some((start, end));
            }
        }
    }

    /// Execute `f(start, end)` across all morsels in `[0, total_rows)` using up to `num_threads`
    /// scoped worker threads with lock-free work stealing.
    pub fn parallel_for_each<F>(total_rows: usize, num_threads: usize, f: F)
    where
        F: Fn(usize, usize) + Sync,
    {
        Self::parallel_for_each_with_morsel_size(total_rows, MORSEL_ROWS, num_threads, f);
    }

    /// Execute `f(start, end)` with an explicit `morsel_size` across up to `num_threads` workers.
    pub fn parallel_for_each_with_morsel_size<F>(
        total_rows: usize,
        morsel_size: usize,
        num_threads: usize,
        f: F,
    ) where
        F: Fn(usize, usize) + Sync,
    {
        if total_rows == 0 {
            return;
        }
        let chunk = morsel_size.max(1);
        let workers = resolve_workers(num_threads, total_rows, chunk);
        let dispatcher = Self::with_morsel_size(total_rows, chunk);

        if workers <= 1 {
            while let Some((start, end)) = dispatcher.next_morsel() {
                f(start, end);
            }
            return;
        }

        std::thread::scope(|scope| {
            for _ in 0..(workers - 1) {
                let d = &dispatcher;
                let f_ref = &f;
                scope.spawn(move || {
                    while let Some((start, end)) = d.next_morsel() {
                        f_ref(start, end);
                    }
                });
            }
            // Participate on the calling thread to avoid wasting a worker slot.
            while let Some((start, end)) = dispatcher.next_morsel() {
                f(start, end);
            }
        });
    }
}

// ── Parallel Morsel-Driven Hash Join ─────────────────────────────────────────────────────────────

/// Flat cache-friendly hash directory for a single radix partition.
#[derive(Debug, Clone)]
struct PartitionTable {
    buckets: Vec<u32>,
    mask: usize,
    keys: Vec<u64>,
    row_ids: Vec<u32>,
    next: Vec<u32>,
}

impl PartitionTable {
    fn empty() -> Self {
        Self {
            buckets: Vec::new(),
            mask: 0,
            keys: Vec::new(),
            row_ids: Vec::new(),
            next: Vec::new(),
        }
    }

    fn from_entries(entries: &[(u64, u32)]) -> Self {
        let m = entries.len();
        if m == 0 {
            return Self::empty();
        }
        let cap = (m.saturating_mul(2)).next_power_of_two().max(4);
        let mask = cap - 1;
        let mut buckets = vec![UNMATCHED_ROW_SENTINEL; cap];
        let mut keys = Vec::with_capacity(m);
        let mut row_ids = Vec::with_capacity(m);
        let mut next = vec![UNMATCHED_ROW_SENTINEL; m];

        for &(k, r) in entries {
            keys.push(k);
            row_ids.push(r);
        }
        // Insert in reverse so traversing `head -> next` visits matching build rows in ascending order.
        for slot in (0..m).rev() {
            let b = (mix64(keys[slot]) as usize) & mask;
            next[slot] = buckets[b];
            buckets[b] = slot as u32;
        }

        Self {
            buckets,
            mask,
            keys,
            row_ids,
            next,
        }
    }

    #[inline]
    fn probe_matches(&self, key: u64, h: u64, probe_row: u32, out: &mut Vec<(u32, u32)>) -> bool {
        if self.buckets.is_empty() {
            return false;
        }
        let mut slot = self.buckets[(h as usize) & self.mask];
        let mut matched = false;
        while slot != UNMATCHED_ROW_SENTINEL {
            let idx = slot as usize;
            if self.keys[idx] == key {
                out.push((probe_row, self.row_ids[idx]));
                matched = true;
            }
            slot = self.next[idx];
        }
        matched
    }

    #[inline]
    fn contains(&self, key: u64, h: u64) -> bool {
        if self.buckets.is_empty() {
            return false;
        }
        let mut slot = self.buckets[(h as usize) & self.mask];
        while slot != UNMATCHED_ROW_SENTINEL {
            let idx = slot as usize;
            if self.keys[idx] == key {
                return true;
            }
            slot = self.next[idx];
        }
        false
    }
}

/// Radix-partitioned morsel-driven parallel hash join index with integrated
/// [`BloomJoinFilter`] semi-join probe pushdown.
///
/// Once constructed via [`ParallelMorselHashJoin::build`], all probe operations
/// (`probe_inner`, `probe_left_outer`, `probe_semi`) are 100% immutable and lock-free.
#[derive(Debug, Clone)]
pub struct ParallelMorselHashJoin {
    partitions: Vec<PartitionTable>,
    radix_shift: u32,
    bloom: BloomJoinFilter,
    build_rows: usize,
}

impl ParallelMorselHashJoin {
    /// Build a radix-partitioned hash index and semi-join [`BloomJoinFilter`] over `build_keys`.
    ///
    /// Panics if `build_keys.len() >= u32::MAX as usize` (reserved for `UNMATCHED_ROW_SENTINEL`).
    pub fn build(build_keys: &[u64], num_threads: usize) -> Self {
        assert!(
            build_keys.len() < UNMATCHED_ROW_SENTINEL as usize,
            "build side exceeds u32::MAX - 1 rows"
        );
        let n = build_keys.len();
        if n == 0 {
            return Self {
                partitions: vec![PartitionTable::empty()],
                radix_shift: 63,
                bloom: BloomJoinFilter::with_expected_items(0, 0.01),
                build_rows: 0,
            };
        }

        let workers = resolve_workers(num_threads, n, MORSEL_ROWS);

        // Fast single-partition path for small build sides or single-threaded execution.
        if workers <= 1 || n < PARALLEL_BUILD_THRESHOLD {
            let mut bloom = BloomJoinFilter::with_expected_items(n, 0.01);
            let mut entries = Vec::with_capacity(n);
            for (i, &k) in build_keys.iter().enumerate() {
                bloom.insert_hash(mix64(k));
                entries.push((k, i as u32));
            }
            let table = PartitionTable::from_entries(&entries);
            return Self {
                partitions: vec![table],
                radix_shift: 63,
                bloom,
                build_rows: n,
            };
        }

        // Phase 1: Parallel radix scatter (each worker processes a contiguous slice so row indices
        // within every partition remain naturally ordered) + concurrent Bloom filter construction.
        let chunk_len = n.div_ceil(workers);
        let mut per_worker_buckets: Vec<Vec<Vec<(u64, u32)>>> = Vec::with_capacity(workers);
        let mut bloom = BloomJoinFilter::with_expected_items(n, 0.01);

        std::thread::scope(|scope| {
            let bloom_ref = &mut bloom;
            let bloom_handle = scope.spawn(move || {
                for &k in build_keys {
                    bloom_ref.insert_hash(mix64(k));
                }
            });

            let mut scatter_handles = Vec::with_capacity(workers);
            for w in 0..workers {
                let start = w * chunk_len;
                let end = (start + chunk_len).min(n);
                scatter_handles.push(scope.spawn(move || {
                    let mut local: Vec<Vec<(u64, u32)>> =
                        (0..JOIN_PARTITIONS).map(|_| Vec::new()).collect();
                    if start < end {
                        let est_per_part = (end - start) / JOIN_PARTITIONS + 4;
                        for b in &mut local {
                            b.reserve(est_per_part);
                        }
                        for (offset, &k) in build_keys[start..end].iter().enumerate() {
                            let h = mix64(k);
                            let p = (h >> JOIN_PART_SHIFT) as usize;
                            local[p].push((k, (start + offset) as u32));
                        }
                    }
                    local
                }));
            }

            for h in scatter_handles {
                per_worker_buckets.push(h.join().expect("scatter worker panicked"));
            }
            bloom_handle.join().expect("bloom worker panicked");
        });

        // Phase 2: Lock-free parallel per-partition hash directory build.
        let next_part = AtomicUsize::new(0);
        let mut partitions: Vec<PartitionTable> = vec![PartitionTable::empty(); JOIN_PARTITIONS];

        let mut worker_built: Vec<Vec<(usize, PartitionTable)>> = Vec::with_capacity(workers);
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            let buckets_ref = &per_worker_buckets;
            let counter_ref = &next_part;
            for _ in 0..workers {
                handles.push(scope.spawn(move || {
                    let mut built = Vec::new();
                    loop {
                        let p = counter_ref.fetch_add(1, Ordering::Relaxed);
                        if p >= JOIN_PARTITIONS {
                            break;
                        }
                        let total_in_part: usize =
                            buckets_ref.iter().map(|wb| wb[p].len()).sum();
                        let mut combined = Vec::with_capacity(total_in_part);
                        for wb in buckets_ref {
                            combined.extend_from_slice(&wb[p]);
                        }
                        built.push((p, PartitionTable::from_entries(&combined)));
                    }
                    built
                }));
            }
            for h in handles {
                worker_built.push(h.join().expect("partition build worker panicked"));
            }
        });

        for chunk in worker_built {
            for (p, table) in chunk {
                partitions[p] = table;
            }
        }

        Self {
            partitions,
            radix_shift: JOIN_PART_SHIFT,
            bloom,
            build_rows: n,
        }
    }

    /// Reference to the build-side [`BloomJoinFilter`] for semi-join probe pushdown.
    #[inline]
    pub fn bloom_filter(&self) -> &BloomJoinFilter {
        &self.bloom
    }

    /// Number of rows indexed on the build side.
    #[inline]
    pub fn build_row_count(&self) -> usize {
        self.build_rows
    }

    /// Estimate the RAM footprint in bytes of a [`ParallelMorselHashJoin`] index for `build_rows`
    /// build-side rows (used by query execution to decide in-memory morsel join vs out-of-core
    /// `ExternalGraceHashJoin` spilling).
    #[inline]
    pub fn estimate_build_bytes(build_rows: usize) -> usize {
        // PartitionTable: ~2x u32 buckets (8B) + u64 key (8B) + u32 row_id (4B) + u32 next (4B) = 24B
        // + Bloom filter (~2B/key) + hash/key staging overhead (~32B/row)
        build_rows.saturating_mul(64)
    }

    /// Exact estimated heap bytes held by this constructed hash join index.
    pub fn estimated_memory_bytes(&self) -> usize {
        let part_bytes: usize = self
            .partitions
            .iter()
            .map(|p| {
                p.buckets.len().saturating_mul(4)
                    + p.keys.len().saturating_mul(8)
                    + p.row_ids.len().saturating_mul(4)
                    + p.next.len().saturating_mul(4)
            })
            .sum();
        part_bytes.saturating_add(self.build_rows.saturating_mul(2))
    }

    #[inline]
    fn partition_for(&self, h: u64) -> &PartitionTable {
        if self.partitions.len() == 1 {
            &self.partitions[0]
        } else {
            &self.partitions[(h >> self.radix_shift) as usize]
        }
    }

    /// Lock-free morsel-driven parallel INNER JOIN probe returning `(probe_row_idx, build_row_idx)` pairs.
    pub fn probe_inner(&self, probe_keys: &[u64], num_threads: usize) -> Vec<(u32, u32)> {
        self.probe_inner_with_options(probe_keys, num_threads, false)
    }

    /// Lock-free morsel-driven parallel INNER JOIN probe with optional deterministic `sort_output`.
    pub fn probe_inner_with_options(
        &self,
        probe_keys: &[u64],
        num_threads: usize,
        sort_output: bool,
    ) -> Vec<(u32, u32)> {
        if probe_keys.is_empty() || self.build_rows == 0 {
            return Vec::new();
        }
        let workers = resolve_workers(num_threads, probe_keys.len(), MORSEL_ROWS);
        let dispatcher = MorselDispatcher::new(probe_keys.len());

        let mut out = if workers <= 1 {
            let mut local = Vec::new();
            while let Some((start, end)) = dispatcher.next_morsel() {
                self.probe_inner_range(probe_keys, start, end, &mut local);
            }
            local
        } else {
            let mut partials: Vec<Vec<(u32, u32)>> = Vec::with_capacity(workers);
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers - 1);
                for _ in 0..(workers - 1) {
                    let d = &dispatcher;
                    handles.push(scope.spawn(move || {
                        let mut local = Vec::new();
                        while let Some((start, end)) = d.next_morsel() {
                            self.probe_inner_range(probe_keys, start, end, &mut local);
                        }
                        local
                    }));
                }
                let mut main_local = Vec::new();
                while let Some((start, end)) = dispatcher.next_morsel() {
                    self.probe_inner_range(probe_keys, start, end, &mut main_local);
                }
                partials.push(main_local);
                for h in handles {
                    partials.push(h.join().expect("probe_inner worker panicked"));
                }
            });
            let total: usize = partials.iter().map(Vec::len).sum();
            let mut merged = Vec::with_capacity(total);
            for p in partials {
                merged.extend_from_slice(&p);
            }
            merged
        };

        if sort_output {
            out.sort_unstable();
        }
        out
    }

    #[inline]
    fn probe_inner_range(
        &self,
        probe_keys: &[u64],
        start: usize,
        end: usize,
        out: &mut Vec<(u32, u32)>,
    ) {
        for (offset, &key) in probe_keys[start..end].iter().enumerate() {
            let h = mix64(key);
            if !self.bloom.may_contain_hash(h) {
                continue;
            }
            let part = self.partition_for(h);
            part.probe_matches(key, h, (start + offset) as u32, out);
        }
    }

    /// Lock-free morsel-driven parallel LEFT OUTER JOIN probe.
    ///
    /// Returns `(probe_row_idx, build_row_idx)` pairs where unmatched probe rows are emitted
    /// once with `build_row_idx = u32::MAX` ([`UNMATCHED_ROW_SENTINEL`]).
    pub fn probe_left_outer(&self, probe_keys: &[u64], num_threads: usize) -> Vec<(u32, u32)> {
        self.probe_left_outer_with_options(probe_keys, num_threads, false)
    }

    /// Lock-free morsel-driven parallel LEFT OUTER JOIN probe with optional deterministic `sort_output`.
    pub fn probe_left_outer_with_options(
        &self,
        probe_keys: &[u64],
        num_threads: usize,
        sort_output: bool,
    ) -> Vec<(u32, u32)> {
        if probe_keys.is_empty() {
            return Vec::new();
        }
        if self.build_rows == 0 {
            return (0..probe_keys.len() as u32)
                .map(|i| (i, UNMATCHED_ROW_SENTINEL))
                .collect();
        }
        let workers = resolve_workers(num_threads, probe_keys.len(), MORSEL_ROWS);
        let dispatcher = MorselDispatcher::new(probe_keys.len());

        let mut out = if workers <= 1 {
            let mut local = Vec::with_capacity(probe_keys.len());
            while let Some((start, end)) = dispatcher.next_morsel() {
                self.probe_left_outer_range(probe_keys, start, end, &mut local);
            }
            local
        } else {
            let mut partials: Vec<Vec<(u32, u32)>> = Vec::with_capacity(workers);
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers - 1);
                for _ in 0..(workers - 1) {
                    let d = &dispatcher;
                    handles.push(scope.spawn(move || {
                        let mut local = Vec::new();
                        while let Some((start, end)) = d.next_morsel() {
                            self.probe_left_outer_range(probe_keys, start, end, &mut local);
                        }
                        local
                    }));
                }
                let mut main_local = Vec::new();
                while let Some((start, end)) = dispatcher.next_morsel() {
                    self.probe_left_outer_range(probe_keys, start, end, &mut main_local);
                }
                partials.push(main_local);
                for h in handles {
                    partials.push(h.join().expect("probe_left_outer worker panicked"));
                }
            });
            let total: usize = partials.iter().map(Vec::len).sum();
            let mut merged = Vec::with_capacity(total);
            for p in partials {
                merged.extend_from_slice(&p);
            }
            merged
        };

        if sort_output {
            out.sort_unstable();
        }
        out
    }

    #[inline]
    fn probe_left_outer_range(
        &self,
        probe_keys: &[u64],
        start: usize,
        end: usize,
        out: &mut Vec<(u32, u32)>,
    ) {
        for (offset, &key) in probe_keys[start..end].iter().enumerate() {
            let probe_row = (start + offset) as u32;
            let h = mix64(key);
            if !self.bloom.may_contain_hash(h) {
                out.push((probe_row, UNMATCHED_ROW_SENTINEL));
                continue;
            }
            let part = self.partition_for(h);
            if !part.probe_matches(key, h, probe_row, out) {
                out.push((probe_row, UNMATCHED_ROW_SENTINEL));
            }
        }
    }

    /// Lock-free morsel-driven parallel SEMI-JOIN probe returning a 64-row packed selection bitmask
    /// (`bit i = 1` iff `probe_keys[i]` matches at least one key on the build side).
    pub fn probe_semi(&self, probe_keys: &[u64], num_threads: usize) -> Vec<u64> {
        let words = probe_keys.len().div_ceil(64);
        if words == 0 {
            return Vec::new();
        }
        if self.build_rows == 0 {
            return vec![0u64; words];
        }

        // Because MORSEL_ROWS = 4096 is an exact multiple of 64, every morsel owns a disjoint
        // contiguous range of 64-bit bitmap words (64 words = 512 bytes = 8 cache lines).
        let atomic_words: Vec<AtomicU64> = (0..words).map(|_| AtomicU64::new(0)).collect();
        MorselDispatcher::parallel_for_each(probe_keys.len(), num_threads, |start, end| {
            let first_word = start / 64;
            let last_word = (end - 1) / 64;
            for (w, dst) in atomic_words
                .iter()
                .enumerate()
                .take(last_word + 1)
                .skip(first_word)
            {
                let row_lo = w * 64;
                let row_hi = (row_lo + 64).min(end);
                let mut bits = 0u64;
                for (bit, &key) in probe_keys[row_lo..row_hi].iter().enumerate() {
                    let h = mix64(key);
                    if self.bloom.may_contain_hash(h) && self.partition_for(h).contains(key, h) {
                        bits |= 1u64 << bit;
                    }
                }
                dst.store(bits, Ordering::Relaxed);
            }
        });

        atomic_words
            .into_iter()
            .map(|w| w.load(Ordering::Relaxed))
            .collect()
    }

    /// Lock-free morsel-driven parallel ANTI-JOIN probe returning a 64-row packed selection bitmask
    /// (`bit i = 1` iff `probe_keys[i]` matches ZERO keys on the build side; unused tail bits are 0).
    pub fn probe_anti(&self, probe_keys: &[u64], num_threads: usize) -> Vec<u64> {
        let n = probe_keys.len();
        let words = n.div_ceil(64);
        if words == 0 {
            return Vec::new();
        }
        if self.build_rows == 0 {
            let mut out = vec![u64::MAX; words];
            let rem = n & 63;
            if rem != 0 {
                out[words - 1] = (1u64 << rem) - 1;
            }
            return out;
        }
        let mut semi = self.probe_semi(probe_keys, num_threads);
        for w in &mut semi {
            *w = !*w;
        }
        let rem = n & 63;
        if rem != 0 {
            semi[words - 1] &= (1u64 << rem) - 1;
        }
        semi
    }

    /// Lock-free morsel-driven parallel RIGHT OUTER JOIN probe returning
    /// `(matched_pairs, unmatched_build_row_indices)`.
    pub fn probe_right_outer(
        &self,
        probe_keys: &[u64],
        num_threads: usize,
    ) -> (Vec<(u32, u32)>, Vec<u32>) {
        self.probe_right_outer_with_options(probe_keys, num_threads, false)
    }

    /// Lock-free morsel-driven parallel RIGHT OUTER JOIN probe with optional deterministic sorting.
    pub fn probe_right_outer_with_options(
        &self,
        probe_keys: &[u64],
        num_threads: usize,
        sort_output: bool,
    ) -> (Vec<(u32, u32)>, Vec<u32>) {
        self.probe_outer_build_tracked(probe_keys, num_threads, false, sort_output)
    }

    /// Lock-free morsel-driven parallel FULL OUTER JOIN probe returning
    /// `(pairs_with_unmatched_probe_sentinel, unmatched_build_row_indices)`.
    pub fn probe_full_outer(
        &self,
        probe_keys: &[u64],
        num_threads: usize,
    ) -> (Vec<(u32, u32)>, Vec<u32>) {
        self.probe_full_outer_with_options(probe_keys, num_threads, false)
    }

    /// Lock-free morsel-driven parallel FULL OUTER JOIN probe with optional deterministic sorting.
    pub fn probe_full_outer_with_options(
        &self,
        probe_keys: &[u64],
        num_threads: usize,
        sort_output: bool,
    ) -> (Vec<(u32, u32)>, Vec<u32>) {
        self.probe_outer_build_tracked(probe_keys, num_threads, true, sort_output)
    }

    fn probe_outer_build_tracked(
        &self,
        probe_keys: &[u64],
        num_threads: usize,
        emit_unmatched_probe: bool,
        sort_output: bool,
    ) -> (Vec<(u32, u32)>, Vec<u32>) {
        if self.build_rows == 0 {
            let pairs = if emit_unmatched_probe {
                (0..probe_keys.len() as u32)
                    .map(|i| (i, UNMATCHED_ROW_SENTINEL))
                    .collect()
            } else {
                Vec::new()
            };
            return (pairs, Vec::new());
        }
        if probe_keys.is_empty() {
            return (Vec::new(), (0..self.build_rows as u32).collect());
        }

        let bwords = self.build_rows.div_ceil(64);
        let build_matched: Vec<AtomicU64> = (0..bwords).map(|_| AtomicU64::new(0)).collect();
        let workers = resolve_workers(num_threads, probe_keys.len(), MORSEL_ROWS);
        let dispatcher = MorselDispatcher::new(probe_keys.len());

        let mut pairs = if workers <= 1 {
            let mut local = Vec::new();
            while let Some((start, end)) = dispatcher.next_morsel() {
                self.probe_outer_range(
                    probe_keys,
                    start,
                    end,
                    emit_unmatched_probe,
                    &build_matched,
                    &mut local,
                );
            }
            local
        } else {
            let mut partials: Vec<Vec<(u32, u32)>> = Vec::with_capacity(workers);
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers - 1);
                let bm_ref = &build_matched;
                for _ in 0..(workers - 1) {
                    let d = &dispatcher;
                    handles.push(scope.spawn(move || {
                        let mut local = Vec::new();
                        while let Some((start, end)) = d.next_morsel() {
                            self.probe_outer_range(
                                probe_keys,
                                start,
                                end,
                                emit_unmatched_probe,
                                bm_ref,
                                &mut local,
                            );
                        }
                        local
                    }));
                }
                let mut main_local = Vec::new();
                while let Some((start, end)) = dispatcher.next_morsel() {
                    self.probe_outer_range(
                        probe_keys,
                        start,
                        end,
                        emit_unmatched_probe,
                        bm_ref,
                        &mut main_local,
                    );
                }
                partials.push(main_local);
                for h in handles {
                    partials.push(h.join().expect("probe_outer worker panicked"));
                }
            });
            let total: usize = partials.iter().map(Vec::len).sum();
            let mut merged = Vec::with_capacity(total);
            for p in partials {
                merged.extend_from_slice(&p);
            }
            merged
        };

        if sort_output {
            pairs.sort_unstable();
        }

        let mut unmatched_build = Vec::new();
        for (wi, word) in build_matched.iter().enumerate() {
            let bits = word.load(Ordering::Relaxed);
            let base = wi * 64;
            let limit = (base + 64).min(self.build_rows);
            let valid_cnt = limit - base;
            let valid_mask = if valid_cnt == 64 {
                u64::MAX
            } else {
                (1u64 << valid_cnt) - 1
            };
            let mut zeros = (!bits) & valid_mask;
            while zeros != 0 {
                let tz = zeros.trailing_zeros() as usize;
                unmatched_build.push((base + tz) as u32);
                zeros &= zeros - 1;
            }
        }
        (pairs, unmatched_build)
    }

    #[inline]
    fn probe_outer_range(
        &self,
        probe_keys: &[u64],
        start: usize,
        end: usize,
        emit_unmatched_probe: bool,
        build_matched: &[AtomicU64],
        out: &mut Vec<(u32, u32)>,
    ) {
        for (offset, &key) in probe_keys[start..end].iter().enumerate() {
            let probe_row = (start + offset) as u32;
            let h = mix64(key);
            if !self.bloom.may_contain_hash(h) {
                if emit_unmatched_probe {
                    out.push((probe_row, UNMATCHED_ROW_SENTINEL));
                }
                continue;
            }
            let part = self.partition_for(h);
            let before = out.len();
            if part.probe_matches(key, h, probe_row, out) {
                for &(_, b_row) in &out[before..] {
                    let bi = b_row as usize;
                    let mask = 1u64 << (bi & 63);
                    let slot = &build_matched[bi >> 6];
                    // Test-and-set avoids atomic RMW cache-line bouncing on skewed hot keys.
                    if (slot.load(Ordering::Relaxed) & mask) == 0 {
                        slot.fetch_or(mask, Ordering::Relaxed);
                    }
                }
            } else if emit_unmatched_probe {
                out.push((probe_row, UNMATCHED_ROW_SENTINEL));
            }
        }
    }
}

// ── Parallel Morsel-Driven Hash Group-By ─────────────────────────────────────────────────────────

/// Per-group numeric aggregate accumulator `(count, sum, min, max)`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GroupAggState {
    pub count: u64,
    pub sum: f64,
    pub min: f64,
    pub max: f64,
}

impl GroupAggState {
    #[inline]
    pub fn from_single(val: f64) -> Self {
        Self {
            count: 1,
            sum: val,
            min: val,
            max: val,
        }
    }

    #[inline]
    pub fn update(&mut self, val: f64) {
        self.count += 1;
        self.sum += val;
        self.min = self.min.min(val);
        self.max = self.max.max(val);
    }

    #[inline]
    pub fn merge(&mut self, other: &GroupAggState) {
        if other.count == 0 {
            return;
        }
        if self.count == 0 {
            *self = *other;
            return;
        }
        self.count += other.count;
        self.sum += other.sum;
        self.min = self.min.min(other.min);
        self.max = self.max.max(other.max);
    }
}

/// Fast thread-local open-addressed linear-probing hash table for `u64 -> GroupAggState`.
/// Uses `state.count == 0` as the empty-slot sentinel so `key == 0` requires no special case.
struct OpenAddressedAggTable {
    slots: Vec<(u64, GroupAggState)>,
    mask: usize,
    len: usize,
}

impl OpenAddressedAggTable {
    const EMPTY_STATE: GroupAggState = GroupAggState {
        count: 0,
        sum: 0.0,
        min: f64::INFINITY,
        max: f64::NEG_INFINITY,
    };

    fn with_capacity(cap_pow2: usize) -> Self {
        let cap = cap_pow2.next_power_of_two().max(16);
        Self {
            slots: vec![(0u64, Self::EMPTY_STATE); cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    fn maybe_grow(&mut self) {
        // Maintain load factor <= 70%.
        if self.len.saturating_mul(10) < self.slots.len().saturating_mul(7) {
            return;
        }
        let new_cap = self.slots.len().saturating_mul(2);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![(0u64, Self::EMPTY_STATE); new_cap];
        for &(k, st) in &self.slots {
            if st.count == 0 {
                continue;
            }
            let mut idx = (mix64(k) as usize) & new_mask;
            while new_slots[idx].1.count != 0 {
                idx = (idx + 1) & new_mask;
            }
            new_slots[idx] = (k, st);
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    fn accumulate(&mut self, key: u64, val: f64) {
        self.maybe_grow();
        let mut idx = (mix64(key) as usize) & self.mask;
        loop {
            let slot = &mut self.slots[idx];
            if slot.1.count == 0 {
                *slot = (key, GroupAggState::from_single(val));
                self.len += 1;
                return;
            }
            if slot.0 == key {
                slot.1.update(val);
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[inline]
    fn merge_entry(&mut self, key: u64, state: GroupAggState) {
        if state.count == 0 {
            return;
        }
        self.maybe_grow();
        let mut idx = (mix64(key) as usize) & self.mask;
        loop {
            let slot = &mut self.slots[idx];
            if slot.1.count == 0 {
                *slot = (key, state);
                self.len += 1;
                return;
            }
            if slot.0 == key {
                slot.1.merge(&state);
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    fn into_vec(self) -> Vec<(u64, GroupAggState)> {
        let mut out = Vec::with_capacity(self.len);
        for (k, st) in self.slots {
            if st.count != 0 {
                out.push((k, st));
            }
        }
        out
    }

    fn into_partitions(self, num_parts: usize) -> Vec<Vec<(u64, GroupAggState)>> {
        let part_mask = num_parts - 1;
        let mut parts: Vec<Vec<(u64, GroupAggState)>> = (0..num_parts).map(|_| Vec::new()).collect();
        for (k, st) in self.slots {
            if st.count != 0 {
                let p = ((mix64(k) >> 58) as usize) & part_mask;
                parts[p].push((k, st));
            }
        }
        parts
    }
}

/// Morsel-driven parallel hash aggregation:
/// 1. Each worker maintains a thread-local open-addressed hash table over stolen 4,096-row morsels.
/// 2. Workers radix-partition their local aggregates and execute a lock-free parallel partitioned merge.
pub struct ParallelMorselGroupBy;

impl ParallelMorselGroupBy {
    /// Aggregate `(count, sum, min, max)` per `u64` key across `keys` and `values` using
    /// up to `num_threads` morsel-stealing workers.
    pub fn aggregate(
        keys: &[u64],
        values: &[f64],
        num_threads: usize,
    ) -> Vec<(u64, GroupAggState)> {
        Self::aggregate_with_options(keys, values, None, num_threads, false)
    }

    /// Aggregate `(count, sum, min, max)` per `u64` key with optional validity bitmap
    /// (`1 = non-null`, `0 = skip NULL value`) and optional deterministic key sorting.
    pub fn aggregate_with_options(
        keys: &[u64],
        values: &[f64],
        validity: Option<&[u64]>,
        num_threads: usize,
        sort_by_key: bool,
    ) -> Vec<(u64, GroupAggState)> {
        let n = keys.len().min(values.len());
        if n == 0 {
            return Vec::new();
        }
        let workers = resolve_workers(num_threads, n, MORSEL_ROWS);
        let dispatcher = MorselDispatcher::new(n);

        // Single-threaded fast path (zero merge overhead).
        if workers <= 1 {
            let mut table = OpenAddressedAggTable::with_capacity(256);
            while let Some((start, end)) = dispatcher.next_morsel() {
                accumulate_range(&mut table, keys, values, validity, start, end);
            }
            let mut out = table.into_vec();
            if sort_by_key {
                out.sort_unstable_by_key(|&(k, _)| k);
            }
            return out;
        }

        // Stage 1: Morsel-driven per-worker local aggregation + local radix partitioning.
        let num_parts = (workers * 2).next_power_of_two().clamp(4, 64);
        let mut partitioned_locals: Vec<Vec<Vec<(u64, GroupAggState)>>> =
            Vec::with_capacity(workers);

        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers - 1);
            for _ in 0..(workers - 1) {
                let d = &dispatcher;
                handles.push(scope.spawn(move || {
                    let mut local = OpenAddressedAggTable::with_capacity(256);
                    while let Some((start, end)) = d.next_morsel() {
                        accumulate_range(&mut local, keys, values, validity, start, end);
                    }
                    local.into_partitions(num_parts)
                }));
            }
            let mut main_local = OpenAddressedAggTable::with_capacity(256);
            while let Some((start, end)) = dispatcher.next_morsel() {
                accumulate_range(&mut main_local, keys, values, validity, start, end);
            }
            partitioned_locals.push(main_local.into_partitions(num_parts));
            for h in handles {
                partitioned_locals.push(h.join().expect("group_by stage1 worker panicked"));
            }
        });

        // Stage 2: Lock-free parallel partitioned merge across workers.
        let next_part = AtomicUsize::new(0);
        let mut merged_chunks: Vec<Vec<(u64, GroupAggState)>> = Vec::with_capacity(workers);

        std::thread::scope(|scope| {
            let locals_ref = &partitioned_locals;
            let counter_ref = &next_part;
            let mut handles = Vec::with_capacity(workers - 1);
            for _ in 0..(workers - 1) {
                handles.push(scope.spawn(move || {
                    merge_partitions_worker(locals_ref, counter_ref, num_parts)
                }));
            }
            merged_chunks.push(merge_partitions_worker(locals_ref, counter_ref, num_parts));
            for h in handles {
                merged_chunks.push(h.join().expect("group_by stage2 worker panicked"));
            }
        });

        let total_groups: usize = merged_chunks.iter().map(Vec::len).sum();
        let mut out = Vec::with_capacity(total_groups);
        for chunk in merged_chunks {
            out.extend_from_slice(&chunk);
        }
        if sort_by_key {
            out.sort_unstable_by_key(|&(k, _)| k);
        }
        out
    }
}

#[inline]
fn accumulate_range(
    table: &mut OpenAddressedAggTable,
    keys: &[u64],
    values: &[f64],
    validity: Option<&[u64]>,
    start: usize,
    end: usize,
) {
    match validity {
        None => {
            for i in start..end {
                table.accumulate(keys[i], values[i]);
            }
        }
        Some(bitmap) => {
            for i in start..end {
                let word = bitmap.get(i >> 6).copied().unwrap_or(0);
                if ((word >> (i & 63)) & 1) != 0 {
                    table.accumulate(keys[i], values[i]);
                }
            }
        }
    }
}

fn merge_partitions_worker(
    partitioned_locals: &[Vec<Vec<(u64, GroupAggState)>>],
    next_part: &AtomicUsize,
    num_parts: usize,
) -> Vec<(u64, GroupAggState)> {
    let mut out = Vec::new();
    loop {
        let p = next_part.fetch_add(1, Ordering::Relaxed);
        if p >= num_parts {
            break;
        }
        let est: usize = partitioned_locals.iter().map(|wl| wl[p].len()).sum();
        if est == 0 {
            continue;
        }
        let mut table = OpenAddressedAggTable::with_capacity((est * 2).max(16));
        for wl in partitioned_locals {
            for &(k, st) in &wl[p] {
                table.merge_entry(k, st);
            }
        }
        out.extend(table.into_vec());
    }
    out
}

// ── v1.11.0: Compressed Late-Materialization SelectionVector & Filter Pushdown ───────────────────

/// Minimum tiles to enable multi-threaded work-stealing tile aggregation.
pub const TILE_PARALLEL_MIN_TILES: usize = 2;
/// Minimum total rows across tiles to enable multi-threaded work-stealing tile aggregation.
pub const TILE_PARALLEL_MIN_ROWS: usize = 32_768;

/// Compact sorted selection vector (`Vec<u32>`) produced by compressed-domain filter pushdown
/// (`BP128`, `ALP`, `FSST`, `Dict`) for late materialization of projected columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionVector {
    indices: Vec<u32>,
    row_count: usize,
}

impl SelectionVector {
    /// Construct a selection vector matching all rows `[0..row_count)`.
    pub fn all(row_count: usize) -> Self {
        Self {
            indices: (0..row_count as u32).collect(),
            row_count,
        }
    }

    /// Construct an empty selection vector for a tile of `row_count` rows.
    pub fn empty(row_count: usize) -> Self {
        Self {
            indices: Vec::new(),
            row_count,
        }
    }

    /// Construct directly from a pre-sorted list of row indices `< row_count`.
    pub fn from_indices(indices: Vec<u32>, row_count: usize) -> Self {
        Self { indices, row_count }
    }

    /// Compact a 64-row packed bitmask into a sorted `SelectionVector` using `trailing_zeros`.
    pub fn from_bitmask(mask: &[u64], row_count: usize) -> Self {
        let words = row_count.div_ceil(64).min(mask.len());
        let mut count = 0usize;
        for (wi, &w) in mask.iter().enumerate().take(words) {
            let valid = (row_count - wi * 64).min(64);
            let vm = if valid == 64 { u64::MAX } else { (1u64 << valid) - 1 };
            count += (w & vm).count_ones() as usize;
        }
        let mut indices = Vec::with_capacity(count);
        for (wi, &w) in mask.iter().enumerate().take(words) {
            let valid = (row_count - wi * 64).min(64);
            let vm = if valid == 64 { u64::MAX } else { (1u64 << valid) - 1 };
            let mut m = w & vm;
            let base = (wi * 64) as u32;
            while m != 0 {
                let bit = m.trailing_zeros();
                m &= m - 1;
                indices.push(base + bit);
            }
        }
        Self { indices, row_count }
    }

    /// Expand this selection vector into a 64-row packed bitmask (`row_count.div_ceil(64)` words).
    pub fn to_bitmask(&self) -> Vec<u64> {
        let mut mask = vec![0u64; self.row_count.div_ceil(64)];
        for &r in &self.indices {
            let idx = r as usize;
            if idx < self.row_count {
                mask[idx >> 6] |= 1u64 << (idx & 63);
            }
        }
        mask
    }

    /// Intersect this selection vector with an additional 64-row bitmask.
    pub fn intersect_bitmask(&self, mask: &[u64]) -> Self {
        let mut kept = Vec::with_capacity(self.indices.len());
        for &r in &self.indices {
            let idx = r as usize;
            let w = mask.get(idx >> 6).copied().unwrap_or(0);
            if ((w >> (idx & 63)) & 1) != 0 {
                kept.push(r);
            }
        }
        Self {
            indices: kept,
            row_count: self.row_count,
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u32] {
        &self.indices
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.indices.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.indices.is_empty()
    }

    #[inline]
    pub fn row_count(&self) -> usize {
        self.row_count
    }
}

/// Borrowed reference to a compressed column tile for direct filter pushdown without full decoding.
#[derive(Debug, Clone, Copy)]
pub enum CompressedColumnRef<'a> {
    Bp128U64(&'a Bp128Col),
    Bp128I64(&'a Bp128Col),
    AlpF64(&'a AlpF64Col),
    F64(&'a DecodedF64Col),
    Str(&'a DecodedStringCol),
}

/// Compiled predicate evaluated directly on compressed tile encodings (`BP128`, `ALP`, `FSST`, `Dict`).
#[derive(Debug, Clone)]
pub enum CompressedFilterPred<'a> {
    U64Cmp {
        op: SimdCmpOp,
        target: u64,
    },
    U64Between {
        lo: u64,
        hi: u64,
    },
    I64Cmp {
        op: SimdCmpOp,
        target: i64,
    },
    I64Between {
        lo: i64,
        hi: i64,
    },
    F64Cmp {
        op: SimdCmpOp,
        target: f64,
    },
    StrEq {
        target: &'a str,
        eq: bool,
    },
    StrIn {
        targets: &'a HashSet<String>,
        negated: bool,
    },
    StrStartsWith {
        prefix: &'a str,
        negated: bool,
    },
    StrLike {
        pattern: &'a str,
        case_insensitive: bool,
        negated: bool,
    },
}

/// Evaluate a conjunction of compressed-domain predicates directly on `Bp128Col`, `AlpF64Col`,
/// and `DecodedStringCol` (`Dict`/`DictRle`/`Fsst`/`Direct`) tiles into a compact
/// [`SelectionVector`] with SIMD bitmask intersection and early short-circuiting!
pub fn eval_compressed_filters_sel(
    row_count: usize,
    filters: &[(&CompressedColumnRef<'_>, &CompressedFilterPred<'_>)],
) -> SelectionVector {
    if row_count == 0 {
        return SelectionVector::empty(0);
    }
    if filters.is_empty() {
        return SelectionVector::all(row_count);
    }
    let words = row_count.div_ceil(64);
    let mut active = vec![u64::MAX; words];
    let rem = row_count & 63;
    if rem != 0 {
        active[words - 1] = (1u64 << rem) - 1;
    }
    let mut scratch = vec![0u64; words];

    for &(col, pred) in filters {
        scratch.fill(0);
        match (col, pred) {
            (CompressedColumnRef::Bp128U64(bp), CompressedFilterPred::U64Cmp { op, target }) => {
                bp.eval_cmp_mask(*op, *target, &mut scratch);
            }
            (CompressedColumnRef::Bp128U64(bp), CompressedFilterPred::U64Between { lo, hi }) => {
                bp.eval_between_mask(*lo, *hi, &mut scratch);
            }
            (CompressedColumnRef::Bp128I64(bp), CompressedFilterPred::I64Cmp { op, target }) => {
                bp.eval_cmp_mask_i64(*op, *target, &mut scratch);
            }
            (CompressedColumnRef::Bp128I64(bp), CompressedFilterPred::I64Between { lo, hi }) => {
                bp.eval_between_mask_i64(*lo, *hi, &mut scratch);
            }
            (CompressedColumnRef::AlpF64(alp), CompressedFilterPred::F64Cmp { op, target }) => {
                alp.eval_cmp_mask(*op, *target, &mut scratch);
            }
            (CompressedColumnRef::F64(fcol), CompressedFilterPred::F64Cmp { op, target }) => {
                fcol.eval_cmp_mask(*op, *target, &mut scratch);
            }
            (CompressedColumnRef::Str(scol), CompressedFilterPred::StrEq { target, eq }) => {
                scol.eval_eq_mask(target, *eq, &mut scratch);
            }
            (CompressedColumnRef::Str(scol), CompressedFilterPred::StrIn { targets, negated }) => {
                scol.eval_in_mask(targets, *negated, &mut scratch);
            }
            (
                CompressedColumnRef::Str(scol),
                CompressedFilterPred::StrStartsWith { prefix, negated },
            ) => {
                scol.eval_starts_with_mask(prefix, *negated, &mut scratch);
            }
            (
                CompressedColumnRef::Str(scol),
                CompressedFilterPred::StrLike {
                    pattern,
                    case_insensitive,
                    negated,
                },
            ) => {
                scol.eval_like_pattern_mask(
                    pattern,
                    *case_insensitive,
                    *negated,
                    Some(&active),
                    &mut scratch,
                );
            }
            _ => {}
        }
        simd_bitmask_and_hw(&mut active, &scratch);
        if rem != 0 {
            active[words - 1] &= (1u64 << rem) - 1;
        }
        if active.iter().all(|&w| w == 0) {
            return SelectionVector::empty(row_count);
        }
    }

    SelectionVector::from_bitmask(&active, row_count)
}

/// Late-materialize ONLY surviving `u64` rows from a [`Bp128Col`] using `sel`.
#[inline]
pub fn materialize_selected_bp128_u64(col: &Bp128Col, sel: &SelectionVector) -> Vec<u64> {
    col.gather_u64(sel.as_slice())
}

/// Late-materialize ONLY surviving `i64` rows from a [`Bp128Col`] using `sel`.
#[inline]
pub fn materialize_selected_bp128_i64(col: &Bp128Col, sel: &SelectionVector) -> Vec<i64> {
    col.gather_u64(sel.as_slice())
        .into_iter()
        .map(|v| v as i64)
        .collect()
}

/// Late-materialize ONLY surviving `f64` rows from an [`AlpF64Col`] using `sel` (O(1) per hit).
#[inline]
pub fn materialize_selected_alp_f64(col: &AlpF64Col, sel: &SelectionVector) -> Vec<f64> {
    sel.as_slice()
        .iter()
        .filter_map(|&r| {
            let idx = r as usize;
            (idx < col.len()).then(|| col.get(idx))
        })
        .collect()
}

/// Late-materialize ONLY surviving `String` rows from a [`DecodedStringCol`] using `sel`.
#[inline]
pub fn materialize_selected_str(col: &DecodedStringCol, sel: &SelectionVector) -> Vec<String> {
    sel.as_slice()
        .iter()
        .filter_map(|&r| {
            let idx = r as usize;
            (idx < col.len()).then(|| col.get(idx).into_owned())
        })
        .collect()
}

// ── v1.11.0: `MorselTileGroupBy` — Parallel Tile Work-Stealing + Direct Dict-Code Grouping ───────

/// Per-group aggregate state supporting SQL `COUNT(*)`, `COUNT(val)`, `SUM`, `MIN`, `MAX`
/// with exact NULL handling (`val_count` may be `0` while `row_count > 0` if all values were NULL).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TileGroupAggState {
    pub row_count: u64,
    pub val_count: u64,
    pub sum: f64,
    pub min: f64,
    pub max: f64,
}

impl Default for TileGroupAggState {
    fn default() -> Self {
        Self::empty()
    }
}

impl TileGroupAggState {
    pub const fn empty() -> Self {
        Self {
            row_count: 0,
            val_count: 0,
            sum: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
        }
    }

    #[inline(always)]
    pub fn add_row(&mut self, val: Option<f64>) {
        self.row_count += 1;
        if let Some(v) = val {
            self.val_count += 1;
            self.sum += v;
            if v < self.min {
                self.min = v;
            }
            if v > self.max {
                self.max = v;
            }
        }
    }

    #[inline(always)]
    pub fn add_rows_const_val(&mut self, rows: u64, val: Option<f64>) {
        self.row_count += rows;
        if let Some(v) = val {
            self.val_count += rows;
            self.sum += v * (rows as f64);
            if v < self.min {
                self.min = v;
            }
            if v > self.max {
                self.max = v;
            }
        }
    }

    #[inline(always)]
    pub fn merge(&mut self, other: &Self) {
        if other.row_count == 0 {
            return;
        }
        self.row_count += other.row_count;
        if other.val_count > 0 {
            if self.val_count == 0 {
                self.val_count = other.val_count;
                self.sum = other.sum;
                self.min = other.min;
                self.max = other.max;
            } else {
                self.val_count += other.val_count;
                self.sum += other.sum;
                if other.min < self.min {
                    self.min = other.min;
                }
                if other.max > self.max {
                    self.max = other.max;
                }
            }
        }
    }
}

/// Borrowed numeric value column inside a morsel tile (dense or compressed `BP128`/`ALP`).
#[derive(Debug, Clone, Copy)]
pub enum TileValueCol<'a> {
    CountOnly,
    DenseF64(&'a [f64]),
    DenseI64(&'a [i64]),
    AlpF64(&'a AlpF64Col),
    Bp128I64(&'a Bp128Col),
}

impl<'a> TileValueCol<'a> {
    #[inline(always)]
    fn val_at(&self, row: usize) -> Option<f64> {
        match self {
            Self::CountOnly => None,
            Self::DenseF64(v) => v.get(row).copied(),
            Self::DenseI64(v) => v.get(row).map(|&x| x as f64),
            Self::AlpF64(a) => (row < a.len()).then(|| a.get(row)),
            Self::Bp128I64(b) => b.get_i64(row).map(|x| x as f64),
        }
    }
}

/// Borrowed integer group-by key column inside a morsel tile (dense `i64` or compressed `BP128`).
#[derive(Debug, Clone, Copy)]
pub enum TileIntKeyCol<'a> {
    DenseI64(&'a [i64]),
    Bp128I64(&'a Bp128Col),
}

impl<'a> TileIntKeyCol<'a> {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::DenseI64(v) => v.len(),
            Self::Bp128I64(b) => b.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Input tile for [`MorselTileGroupBy::group_by_dict_str_tiles`].
#[derive(Debug, Clone, Copy)]
pub struct DictStrAggTile<'a> {
    pub keys: &'a DecodedStringCol,
    pub values: TileValueCol<'a>,
    /// Optional 64-row packed NULL bitmap for group keys (`bit r == 1` => SQL `NULL`).
    pub key_nulls: Option<&'a [u64]>,
    /// Optional 64-row packed NULL bitmap for measure values (`bit r == 1` => SQL `NULL`).
    pub val_nulls: Option<&'a [u64]>,
    /// Optional late-materialization [`SelectionVector`] slice (`&[u32]`).
    pub selection: Option<&'a [u32]>,
}

/// Input tile for [`MorselTileGroupBy::group_by_i64_tiles`].
#[derive(Debug, Clone, Copy)]
pub struct IntAggTile<'a> {
    pub keys: TileIntKeyCol<'a>,
    pub values: TileValueCol<'a>,
    /// Optional 64-row packed NULL bitmap for group keys (`bit r == 1` => SQL `NULL`).
    pub key_nulls: Option<&'a [u64]>,
    /// Optional 64-row packed NULL bitmap for measure values (`bit r == 1` => SQL `NULL`).
    pub val_nulls: Option<&'a [u64]>,
    /// Optional late-materialization [`SelectionVector`] slice (`&[u32]`).
    pub selection: Option<&'a [u32]>,
}

#[inline(always)]
fn is_null_bit(null_bm: Option<&[u64]>, row: usize) -> bool {
    null_bm.is_some_and(|bm| ((bm.get(row >> 6).copied().unwrap_or(0) >> (row & 63)) & 1) != 0)
}

/// Fast open-addressed hash table for `u64` / `i64` / `u32` keys -> [`TileGroupAggState`].
struct OpenTileAggTable {
    slots: Vec<(u64, TileGroupAggState)>,
    mask: usize,
    len: usize,
}

impl OpenTileAggTable {
    fn with_capacity(cap: usize) -> Self {
        let cap = cap.next_power_of_two().max(16);
        Self {
            slots: vec![(0u64, TileGroupAggState::empty()); cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    fn maybe_grow(&mut self) {
        if self.len.saturating_mul(10) < self.slots.len().saturating_mul(7) {
            return;
        }
        let new_cap = self.slots.len().saturating_mul(2);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![(0u64, TileGroupAggState::empty()); new_cap];
        for &(k, st) in &self.slots {
            if st.row_count == 0 {
                continue;
            }
            let mut idx = (mix64(k) as usize) & new_mask;
            while new_slots[idx].1.row_count != 0 {
                idx = (idx + 1) & new_mask;
            }
            new_slots[idx] = (k, st);
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline(always)]
    fn add_row(&mut self, key: u64, val: Option<f64>) {
        self.maybe_grow();
        let mut idx = (mix64(key) as usize) & self.mask;
        loop {
            let slot = &mut self.slots[idx];
            if slot.1.row_count == 0 {
                slot.0 = key;
                slot.1.add_row(val);
                self.len += 1;
                return;
            }
            if slot.0 == key {
                slot.1.add_row(val);
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[inline(always)]
    fn merge_entry(&mut self, key: u64, st: TileGroupAggState) {
        if st.row_count == 0 {
            return;
        }
        self.maybe_grow();
        let mut idx = (mix64(key) as usize) & self.mask;
        loop {
            let slot = &mut self.slots[idx];
            if slot.1.row_count == 0 {
                *slot = (key, st);
                self.len += 1;
                return;
            }
            if slot.0 == key {
                slot.1.merge(&st);
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    fn iter(&self) -> impl Iterator<Item = (u64, TileGroupAggState)> + '_ {
        self.slots
            .iter()
            .filter(|(_, st)| st.row_count != 0)
            .copied()
    }

    fn into_partitions(self, num_parts: usize) -> Vec<Vec<(u64, TileGroupAggState)>> {
        let pmask = num_parts - 1;
        let mut parts: Vec<Vec<(u64, TileGroupAggState)>> = (0..num_parts).map(|_| Vec::new()).collect();
        for (k, st) in self.slots {
            if st.row_count != 0 {
                let p = ((mix64(k) >> 58) as usize) & pmask;
                parts[p].push((k, st));
            }
        }
        parts
    }
}

/// Parallel work-stealing tile-level `GROUP BY` engine (`std::thread::scope` across tiles when
/// `tiles.len() >= 2` and `total_rows >= 32_768`) with **Direct Dictionary-Code Grouping**
/// (groups on raw `u32` dict codes inside `DecodedStringCol::Dict`/`DictRle` tiles and
/// materializes strings ONLY once per distinct surviving group key!).
pub struct MorselTileGroupBy;

impl MorselTileGroupBy {
    /// Parallel tile work-stealing `GROUP BY` over [`DictStrAggTile`]s with direct `u32` dict-code
    /// grouping inside `DecodedStringCol::Dict` / `DictRle` tiles and compressed-slice grouping
    /// inside `DecodedStringCol::Fsst` tiles.
    pub fn group_by_dict_str_tiles(
        tiles: &[DictStrAggTile<'_>],
        num_threads: usize,
        sort_by_key: bool,
    ) -> Vec<(Option<String>, TileGroupAggState)> {
        if tiles.is_empty() {
            return Vec::new();
        }
        let total_rows: usize = tiles
            .iter()
            .map(|t| t.selection.map_or_else(|| t.keys.len(), |s| s.len()))
            .sum();
        if total_rows == 0 {
            return Vec::new();
        }

        let workers = if tiles.len() >= TILE_PARALLEL_MIN_TILES
            && total_rows >= TILE_PARALLEL_MIN_ROWS
        {
            resolve_workers(num_threads, tiles.len(), 1)
        } else {
            1
        };

        let fold_tile = |tile: &DictStrAggTile<'_>,
                         str_map: &mut HashMap<String, TileGroupAggState>,
                         null_state: &mut TileGroupAggState| {
            let n = tile.keys.len();
            if n == 0 {
                return;
            }
            match tile.keys {
                DecodedStringCol::Dict { dict, ids } => {
                    // Direct Dict-Code Grouping: aggregate purely on `u32` code IDs and resolve
                    // `dict[code]` ONLY ONCE per surviving distinct code!
                    let dlen = dict.len();
                    if dlen <= 65_536 {
                        let mut slots = vec![TileGroupAggState::empty(); dlen];
                        let mut touched: Vec<u32> = Vec::new();
                        let mut process_row = |r: usize| {
                            let val = if is_null_bit(tile.val_nulls, r) {
                                None
                            } else {
                                tile.values.val_at(r)
                            };
                            if is_null_bit(tile.key_nulls, r) {
                                null_state.add_row(val);
                            } else {
                                let code = ids[r];
                                let st = &mut slots[code as usize];
                                if st.row_count == 0 {
                                    touched.push(code);
                                }
                                st.add_row(val);
                            }
                        };
                        if let Some(sel) = tile.selection {
                            for &r_u32 in sel {
                                let r = r_u32 as usize;
                                if r < n {
                                    process_row(r);
                                }
                            }
                        } else {
                            for r in 0..n {
                                process_row(r);
                            }
                        }
                        for code in touched {
                            let st = slots[code as usize];
                            let s = &dict[code as usize];
                            if let Some(existing) = str_map.get_mut(s.as_str()) {
                                existing.merge(&st);
                            } else {
                                str_map.insert(s.clone(), st);
                            }
                        }
                    } else {
                        let mut local = OpenTileAggTable::with_capacity(256);
                        let mut process_row = |r: usize| {
                            let val = if is_null_bit(tile.val_nulls, r) {
                                None
                            } else {
                                tile.values.val_at(r)
                            };
                            if is_null_bit(tile.key_nulls, r) {
                                null_state.add_row(val);
                            } else {
                                local.add_row(ids[r] as u64, val);
                            }
                        };
                        if let Some(sel) = tile.selection {
                            for &r_u32 in sel {
                                let r = r_u32 as usize;
                                if r < n {
                                    process_row(r);
                                }
                            }
                        } else {
                            for r in 0..n {
                                process_row(r);
                            }
                        }
                        for (code_u64, st) in local.iter() {
                            let s = &dict[code_u64 as usize];
                            if let Some(existing) = str_map.get_mut(s.as_str()) {
                                existing.merge(&st);
                            } else {
                                str_map.insert(s.clone(), st);
                            }
                        }
                    }
                }
                DecodedStringCol::DictRle {
                    dict,
                    run_ids,
                    run_ends,
                    ..
                } => {
                    let mut local = OpenTileAggTable::with_capacity(dict.len().clamp(16, 4096));
                    if tile.selection.is_none()
                        && tile.key_nulls.is_none()
                        && matches!(tile.values, TileValueCol::CountOnly)
                    {
                        // O(runs) direct RLE COUNT(*) fast path!
                        let mut start = 0usize;
                        for (&rid, &end_u32) in run_ids.iter().zip(run_ends.iter()) {
                            let end = end_u32 as usize;
                            let rlen = (end - start) as u64;
                            let mut st = TileGroupAggState::empty();
                            st.row_count = rlen;
                            local.merge_entry(rid as u64, st);
                            start = end;
                        }
                    } else if let Some(sel) = tile.selection {
                        for &r_u32 in sel {
                            let r = r_u32 as usize;
                            if r >= n {
                                continue;
                            }
                            let val = if is_null_bit(tile.val_nulls, r) {
                                None
                            } else {
                                tile.values.val_at(r)
                            };
                            if is_null_bit(tile.key_nulls, r) {
                                null_state.add_row(val);
                            } else {
                                let ridx = run_ends.partition_point(|&e| (e as usize) <= r);
                                local.add_row(run_ids[ridx] as u64, val);
                            }
                        }
                    } else {
                        let mut start = 0usize;
                        for (&rid, &end_u32) in run_ids.iter().zip(run_ends.iter()) {
                            let end = end_u32 as usize;
                            for r in start..end {
                                let val = if is_null_bit(tile.val_nulls, r) {
                                    None
                                } else {
                                    tile.values.val_at(r)
                                };
                                if is_null_bit(tile.key_nulls, r) {
                                    null_state.add_row(val);
                                } else {
                                    local.add_row(rid as u64, val);
                                }
                            }
                            start = end;
                        }
                    }
                    for (code_u64, st) in local.iter() {
                        let s = &dict[code_u64 as usize];
                        if let Some(existing) = str_map.get_mut(s.as_str()) {
                            existing.merge(&st);
                        } else {
                            str_map.insert(s.clone(), st);
                        }
                    }
                }
                DecodedStringCol::Fsst(f) => {
                    // Group directly on compressed FSST byte slices (ZERO per-row decompression!)
                    let mut local: HashMap<&[u8], TileGroupAggState> = HashMap::new();
                    let mut process_row = |r: usize| {
                        let val = if is_null_bit(tile.val_nulls, r) {
                            None
                        } else {
                            tile.values.val_at(r)
                        };
                        if is_null_bit(tile.key_nulls, r) {
                            null_state.add_row(val);
                        } else {
                            let sl = f.compressed_slice(r);
                            local
                                .entry(sl)
                                .or_insert_with(TileGroupAggState::empty)
                                .add_row(val);
                        }
                    };
                    if let Some(sel) = tile.selection {
                        for &r_u32 in sel {
                            let r = r_u32 as usize;
                            if r < n {
                                process_row(r);
                            }
                        }
                    } else {
                        for r in 0..n {
                            process_row(r);
                        }
                    }
                    for (comp_slice, st) in local {
                        let s = f.decompress_slice_to_string(comp_slice);
                        if let Some(existing) = str_map.get_mut(s.as_str()) {
                            existing.merge(&st);
                        } else {
                            str_map.insert(s, st);
                        }
                    }
                }
                DecodedStringCol::Direct(vals) => {
                    let mut local: HashMap<&str, TileGroupAggState> = HashMap::new();
                    let mut process_row = |r: usize| {
                        let val = if is_null_bit(tile.val_nulls, r) {
                            None
                        } else {
                            tile.values.val_at(r)
                        };
                        if is_null_bit(tile.key_nulls, r) {
                            null_state.add_row(val);
                        } else {
                            local
                                .entry(vals[r].as_str())
                                .or_insert_with(TileGroupAggState::empty)
                                .add_row(val);
                        }
                    };
                    if let Some(sel) = tile.selection {
                        for &r_u32 in sel {
                            let r = r_u32 as usize;
                            if r < n {
                                process_row(r);
                            }
                        }
                    } else {
                        for r in 0..n {
                            process_row(r);
                        }
                    }
                    for (s, st) in local {
                        if let Some(existing) = str_map.get_mut(s) {
                            existing.merge(&st);
                        } else {
                            str_map.insert(s.to_string(), st);
                        }
                    }
                }
            }
        };

        let (mut merged_map, merged_null) = if workers <= 1 {
            let mut map = HashMap::new();
            let mut nst = TileGroupAggState::empty();
            for tile in tiles {
                fold_tile(tile, &mut map, &mut nst);
            }
            (map, nst)
        } else {
            let next_tile = AtomicUsize::new(0);
            let mut partials: Vec<(HashMap<String, TileGroupAggState>, TileGroupAggState)> =
                Vec::with_capacity(workers);
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers - 1);
                for _ in 0..(workers - 1) {
                    let next_ref = &next_tile;
                    let fold_ref = &fold_tile;
                    handles.push(scope.spawn(move || {
                        let mut map = HashMap::new();
                        let mut nst = TileGroupAggState::empty();
                        loop {
                            let t = next_ref.fetch_add(1, Ordering::Relaxed);
                            if t >= tiles.len() {
                                break;
                            }
                            fold_ref(&tiles[t], &mut map, &mut nst);
                        }
                        (map, nst)
                    }));
                }
                let mut main_map = HashMap::new();
                let mut main_nst = TileGroupAggState::empty();
                loop {
                    let t = next_tile.fetch_add(1, Ordering::Relaxed);
                    if t >= tiles.len() {
                        break;
                    }
                    fold_tile(&tiles[t], &mut main_map, &mut main_nst);
                }
                partials.push((main_map, main_nst));
                for h in handles {
                    partials.push(h.join().expect("MorselTileGroupBy dict worker panicked"));
                }
            });
            let mut it = partials.into_iter();
            let (mut base, mut nst) = it.next().unwrap();
            for (m, other_n) in it {
                nst.merge(&other_n);
                for (k, st) in m {
                    if let Some(dst) = base.get_mut(&k) {
                        dst.merge(&st);
                    } else {
                        base.insert(k, st);
                    }
                }
            }
            (base, nst)
        };

        let mut out = Vec::with_capacity(merged_map.len() + usize::from(merged_null.row_count > 0));
        for (k, st) in merged_map.drain() {
            out.push((Some(k), st));
        }
        if merged_null.row_count > 0 {
            out.push((None, merged_null));
        }
        if sort_by_key {
            out.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        }
        out
    }

    /// Parallel tile work-stealing `GROUP BY` over [`IntAggTile`]s (supporting both dense `i64`
    /// slices and compressed `Bp128Col` tiles unpacked block-by-block on a 1 KiB L1 stack buffer!).
    pub fn group_by_i64_tiles(
        tiles: &[IntAggTile<'_>],
        num_threads: usize,
        sort_by_key: bool,
    ) -> Vec<(Option<i64>, TileGroupAggState)> {
        if tiles.is_empty() {
            return Vec::new();
        }
        let total_rows: usize = tiles
            .iter()
            .map(|t| t.selection.map_or_else(|| t.keys.len(), |s| s.len()))
            .sum();
        if total_rows == 0 {
            return Vec::new();
        }

        let workers = if tiles.len() >= TILE_PARALLEL_MIN_TILES
            && total_rows >= TILE_PARALLEL_MIN_ROWS
        {
            resolve_workers(num_threads, tiles.len(), 1)
        } else {
            1
        };

        let fold_tile = |tile: &IntAggTile<'_>,
                         table: &mut OpenTileAggTable,
                         null_state: &mut TileGroupAggState| {
            let n = tile.keys.len();
            if n == 0 {
                return;
            }
            match tile.keys {
                TileIntKeyCol::DenseI64(ks) => {
                    if let Some(sel) = tile.selection {
                        for &r_u32 in sel {
                            let r = r_u32 as usize;
                            if r >= n {
                                continue;
                            }
                            let val = if is_null_bit(tile.val_nulls, r) {
                                None
                            } else {
                                tile.values.val_at(r)
                            };
                            if is_null_bit(tile.key_nulls, r) {
                                null_state.add_row(val);
                            } else {
                                table.add_row(ks[r] as u64, val);
                            }
                        }
                    } else {
                        for (r, &k) in ks.iter().enumerate() {
                            let val = if is_null_bit(tile.val_nulls, r) {
                                None
                            } else {
                                tile.values.val_at(r)
                            };
                            if is_null_bit(tile.key_nulls, r) {
                                null_state.add_row(val);
                            } else {
                                table.add_row(k as u64, val);
                            }
                        }
                    }
                }
                TileIntKeyCol::Bp128I64(bp) => {
                    let mut buf = [0u64; BP128_BLOCK];
                    if let Some(sel) = tile.selection {
                        let mut cached_b = usize::MAX;
                        for &r_u32 in sel {
                            let r = r_u32 as usize;
                            if r >= n {
                                continue;
                            }
                            let val = if is_null_bit(tile.val_nulls, r) {
                                None
                            } else {
                                tile.values.val_at(r)
                            };
                            if is_null_bit(tile.key_nulls, r) {
                                null_state.add_row(val);
                            } else {
                                let b = r / BP128_BLOCK;
                                if b != cached_b {
                                    bp.unpack_block(b, &mut buf);
                                    cached_b = b;
                                }
                                table.add_row(buf[r % BP128_BLOCK], val);
                            }
                        }
                    } else {
                        for b in 0..bp.num_blocks() {
                            let blen = bp.unpack_block(b, &mut buf);
                            let base = b * BP128_BLOCK;
                            for (j, &raw_k) in buf.iter().enumerate().take(blen) {
                                let r = base + j;
                                let val = if is_null_bit(tile.val_nulls, r) {
                                    None
                                } else {
                                    tile.values.val_at(r)
                                };
                                if is_null_bit(tile.key_nulls, r) {
                                    null_state.add_row(val);
                                } else {
                                    table.add_row(raw_k, val);
                                }
                            }
                        }
                    }
                }
            }
        };

        if workers <= 1 {
            let mut table = OpenTileAggTable::with_capacity(256);
            let mut nst = TileGroupAggState::empty();
            for tile in tiles {
                fold_tile(tile, &mut table, &mut nst);
            }
            let mut out: Vec<(Option<i64>, TileGroupAggState)> =
                Vec::with_capacity(table.len + usize::from(nst.row_count > 0));
            for (k, st) in table.iter() {
                out.push((Some(k as i64), st));
            }
            if nst.row_count > 0 {
                out.push((None, nst));
            }
            if sort_by_key {
                out.sort_unstable_by_key(|a| a.0);
            }
            return out;
        }

        type WorkerIntPartitions = (Vec<Vec<(u64, TileGroupAggState)>>, TileGroupAggState);
        let num_parts = (workers * 2).next_power_of_two().clamp(4, 64);
        let next_tile = AtomicUsize::new(0);
        let mut partitioned: Vec<WorkerIntPartitions> = Vec::with_capacity(workers);
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers - 1);
            for _ in 0..(workers - 1) {
                let next_ref = &next_tile;
                let fold_ref = &fold_tile;
                handles.push(scope.spawn(move || {
                    let mut local = OpenTileAggTable::with_capacity(256);
                    let mut nst = TileGroupAggState::empty();
                    loop {
                        let t = next_ref.fetch_add(1, Ordering::Relaxed);
                        if t >= tiles.len() {
                            break;
                        }
                        fold_ref(&tiles[t], &mut local, &mut nst);
                    }
                    (local.into_partitions(num_parts), nst)
                }));
            }
            let mut main_local = OpenTileAggTable::with_capacity(256);
            let mut main_nst = TileGroupAggState::empty();
            loop {
                let t = next_tile.fetch_add(1, Ordering::Relaxed);
                if t >= tiles.len() {
                    break;
                }
                fold_tile(&tiles[t], &mut main_local, &mut main_nst);
            }
            partitioned.push((main_local.into_partitions(num_parts), main_nst));
            for h in handles {
                partitioned.push(h.join().expect("MorselTileGroupBy i64 worker panicked"));
            }
        });

        let mut merged_null = TileGroupAggState::empty();
        for (_, nst) in &partitioned {
            merged_null.merge(nst);
        }

        let next_part = AtomicUsize::new(0);
        let part_ref = &partitioned;
        let mut merged_chunks: Vec<Vec<(Option<i64>, TileGroupAggState)>> =
            Vec::with_capacity(workers);
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers - 1);
            for _ in 0..(workers - 1) {
                let np_ref = &next_part;
                handles.push(scope.spawn(move || {
                    let mut local_out = Vec::new();
                    loop {
                        let p = np_ref.fetch_add(1, Ordering::Relaxed);
                        if p >= num_parts {
                            break;
                        }
                        let est: usize = part_ref.iter().map(|(wl, _)| wl[p].len()).sum();
                        if est == 0 {
                            continue;
                        }
                        let mut tbl = OpenTileAggTable::with_capacity((est * 2).max(16));
                        for (wl, _) in part_ref {
                            for &(k, st) in &wl[p] {
                                tbl.merge_entry(k, st);
                            }
                        }
                        for (k, st) in tbl.iter() {
                            local_out.push((Some(k as i64), st));
                        }
                    }
                    local_out
                }));
            }
            let mut main_out = Vec::new();
            loop {
                let p = next_part.fetch_add(1, Ordering::Relaxed);
                if p >= num_parts {
                    break;
                }
                let est: usize = part_ref.iter().map(|(wl, _)| wl[p].len()).sum();
                if est == 0 {
                    continue;
                }
                let mut tbl = OpenTileAggTable::with_capacity((est * 2).max(16));
                for (wl, _) in part_ref {
                    for &(k, st) in &wl[p] {
                        tbl.merge_entry(k, st);
                    }
                }
                for (k, st) in tbl.iter() {
                    main_out.push((Some(k as i64), st));
                }
            }
            merged_chunks.push(main_out);
            for h in handles {
                merged_chunks.push(h.join().expect("MorselTileGroupBy merge worker panicked"));
            }
        });

        let total_groups: usize = merged_chunks.iter().map(Vec::len).sum::<usize>()
            + usize::from(merged_null.row_count > 0);
        let mut out = Vec::with_capacity(total_groups);
        for chunk in merged_chunks {
            out.extend(chunk);
        }
        if merged_null.row_count > 0 {
            out.push((None, merged_null));
        }
        if sort_by_key {
            out.sort_unstable_by_key(|a| a.0);
        }
        out
    }
}

// ── Unit Tests ───────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn morsel_dispatcher_covers_every_row_exactly_once() {
        let total = 50_003usize;
        let seen: Vec<AtomicUsize> = (0..total).map(|_| AtomicUsize::new(0)).collect();
        MorselDispatcher::parallel_for_each(total, 6, |start, end| {
            assert!(start < end && end <= total);
            for slot in &seen[start..end] {
                slot.fetch_add(1, Ordering::Relaxed);
            }
        });
        for (i, slot) in seen.iter().enumerate() {
            assert_eq!(slot.load(Ordering::Relaxed), 1, "row {i} visited != 1 time");
        }
    }

    #[test]
    fn hash_join_skewed_50k_exact_parity_vs_hashmap() {
        // Skewed build & probe keys: 40% hot key `7`, 20% duplicate keys, 40% spread keys + misses.
        let build_n = 25_000usize;
        let probe_n = 50_000usize;

        let mut build_keys = Vec::with_capacity(build_n);
        for i in 0..build_n as u64 {
            let k = if i % 10 < 2 {
                7 // hot key with 5,000 duplicates!
            } else if i % 5 == 0 {
                (i % 100) + 1000
            } else {
                i * 3 + 10_000
            };
            build_keys.push(k);
        }

        let mut probe_keys = Vec::with_capacity(probe_n);
        for i in 0..probe_n as u64 {
            let k = if i % 500 == 0 {
                7 // probes hot key -> 5,000 matches each!
            } else if i % 3 == 0 {
                (i % 100) + 1000
            } else if i % 2 == 0 {
                (i % build_n as u64) * 3 + 10_000
            } else {
                999_999_000 + i // guaranteed miss
            };
            probe_keys.push(k);
        }

        // Single-threaded HashMap oracle.
        let mut oracle: HashMap<u64, Vec<u32>> = HashMap::new();
        for (idx, &k) in build_keys.iter().enumerate() {
            oracle.entry(k).or_default().push(idx as u32);
        }
        let mut expected_inner = Vec::new();
        let mut expected_left = Vec::new();
        let mut expected_semi = vec![0u64; probe_n.div_ceil(64)];
        for (p_idx, &pk) in probe_keys.iter().enumerate() {
            if let Some(matches) = oracle.get(&pk) {
                expected_semi[p_idx >> 6] |= 1u64 << (p_idx & 63);
                for &b_idx in matches {
                    expected_inner.push((p_idx as u32, b_idx));
                    expected_left.push((p_idx as u32, b_idx));
                }
            } else {
                expected_left.push((p_idx as u32, UNMATCHED_ROW_SENTINEL));
            }
        }
        expected_inner.sort_unstable();
        expected_left.sort_unstable();

        // Multi-threaded ParallelMorselHashJoin (4 threads).
        let join = ParallelMorselHashJoin::build(&build_keys, 4);
        assert_eq!(join.build_row_count(), build_n);
        // Bloom filter must have 0% false negatives on all build keys.
        for &bk in &build_keys {
            assert!(join.bloom_filter().may_contain_u64(bk));
        }

        let actual_inner = join.probe_inner_with_options(&probe_keys, 4, true);
        assert_eq!(actual_inner, expected_inner);

        let actual_left = join.probe_left_outer_with_options(&probe_keys, 4, true);
        assert_eq!(actual_left, expected_left);

        let actual_semi = join.probe_semi(&probe_keys, 4);
        assert_eq!(actual_semi, expected_semi);

        let actual_anti = join.probe_anti(&probe_keys, 4);
        for (p_idx, _) in probe_keys.iter().enumerate() {
            let semi_bit = (expected_semi[p_idx >> 6] >> (p_idx & 63)) & 1;
            let anti_bit = (actual_anti[p_idx >> 6] >> (p_idx & 63)) & 1;
            assert_eq!(anti_bit, 1 - semi_bit, "anti bit mismatch at probe row {p_idx}");
        }

        let mut expected_build_matched = vec![false; build_n];
        for &(_, b_idx) in &expected_inner {
            expected_build_matched[b_idx as usize] = true;
        }
        let expected_unmatched_build: Vec<u32> = expected_build_matched
            .iter()
            .enumerate()
            .filter_map(|(i, &m)| (!m).then_some(i as u32))
            .collect();

        let (actual_right_pairs, actual_right_unmatched) =
            join.probe_right_outer_with_options(&probe_keys, 4, true);
        assert_eq!(actual_right_pairs, expected_inner);
        assert_eq!(actual_right_unmatched, expected_unmatched_build);

        let (actual_full_pairs, actual_full_unmatched) =
            join.probe_full_outer_with_options(&probe_keys, 4, true);
        assert_eq!(actual_full_pairs, expected_left);
        assert_eq!(actual_full_unmatched, expected_unmatched_build);

        assert!(join.estimated_memory_bytes() > 0);
        assert!(ParallelMorselHashJoin::estimate_build_bytes(build_n) > 0);
    }

    #[test]
    fn hash_join_edge_cases_empty_single_duplicates() {
        // Empty build & non-empty probe
        let empty_join = ParallelMorselHashJoin::build(&[], 4);
        assert!(empty_join.probe_inner(&[1, 2, 3], 4).is_empty());
        assert_eq!(
            empty_join.probe_left_outer(&[10, 20], 4),
            vec![(0, UNMATCHED_ROW_SENTINEL), (1, UNMATCHED_ROW_SENTINEL)]
        );
        assert_eq!(empty_join.probe_semi(&[10, 20], 4), vec![0u64]);
        assert_eq!(empty_join.probe_anti(&[10, 20], 4), vec![0b11u64]);
        assert_eq!(empty_join.probe_right_outer(&[10, 20], 4), (vec![], vec![]));
        assert_eq!(
            empty_join.probe_full_outer(&[10, 20], 4),
            (
                vec![(0, UNMATCHED_ROW_SENTINEL), (1, UNMATCHED_ROW_SENTINEL)],
                vec![]
            )
        );

        // Non-empty build & empty probe
        let j1 = ParallelMorselHashJoin::build(&[42], 4);
        assert!(j1.probe_inner(&[], 4).is_empty());
        assert!(j1.probe_left_outer(&[], 4).is_empty());
        assert!(j1.probe_semi(&[], 4).is_empty());
        assert!(j1.probe_anti(&[], 4).is_empty());
        assert_eq!(j1.probe_right_outer(&[], 4), (vec![], vec![0]));
        assert_eq!(j1.probe_full_outer(&[], 4), (vec![], vec![0]));

        // Single row exact match & miss
        assert_eq!(j1.probe_inner(&[42, 99], 4), vec![(0, 0)]);
        assert_eq!(
            j1.probe_left_outer_with_options(&[42, 99], 4, true),
            vec![(0, 0), (1, UNMATCHED_ROW_SENTINEL)]
        );
        assert_eq!(j1.probe_semi(&[42, 99], 4), vec![0b01u64]);
        assert_eq!(j1.probe_anti(&[42, 99], 4), vec![0b10u64]);
        assert_eq!(j1.probe_right_outer(&[99], 4), (vec![], vec![0]));
        assert_eq!(
            j1.probe_full_outer(&[99], 4),
            (vec![(0, UNMATCHED_ROW_SENTINEL)], vec![0])
        );

        // All-duplicate build keys (key = 0 tests zero-key safety)
        let dup_join = ParallelMorselHashJoin::build(&[0, 0, 0, 0], 2);
        let res = dup_join.probe_inner_with_options(&[0, 1], 2, true);
        assert_eq!(res, vec![(0, 0), (0, 1), (0, 2), (0, 3)]);
    }

    #[test]
    fn group_by_skewed_50k_exact_parity_vs_hashmap() {
        let n = 50_000usize;
        let mut keys = Vec::with_capacity(n);
        let mut values = Vec::with_capacity(n);
        for i in 0..n {
            // Heavy skew: 50% hit key 0, 30% hit keys 1..=10, 20% hit 2,000 distinct keys.
            let k = if i % 2 == 0 {
                0u64
            } else if i % 10 < 6 {
                (i % 10) as u64 + 1
            } else {
                (i % 2_000) as u64 + 100
            };
            let v = ((i as f64) * 0.25) - 500.0;
            keys.push(k);
            values.push(v);
        }

        // Single-threaded HashMap oracle.
        let mut expected: HashMap<u64, GroupAggState> = HashMap::new();
        for (&k, &v) in keys.iter().zip(values.iter()) {
            expected
                .entry(k)
                .and_modify(|st| st.update(v))
                .or_insert_with(|| GroupAggState::from_single(v));
        }

        let actual = ParallelMorselGroupBy::aggregate_with_options(&keys, &values, None, 4, true);
        assert_eq!(actual.len(), expected.len());
        for (k, st) in actual {
            let exp = expected[&k];
            assert_eq!(st.count, exp.count, "count mismatch for key {k}");
            assert_eq!(st.min, exp.min, "min mismatch for key {k}");
            assert_eq!(st.max, exp.max, "max mismatch for key {k}");
            let tol = exp.sum.abs().max(1.0) * 1e-9;
            assert!(
                (st.sum - exp.sum).abs() <= tol,
                "sum mismatch for key {k}: got {}, expected {}",
                st.sum,
                exp.sum
            );
        }
    }

    #[test]
    fn group_by_edge_cases_empty_single_and_nullable() {
        assert!(ParallelMorselGroupBy::aggregate(&[], &[], 4).is_empty());

        let one = ParallelMorselGroupBy::aggregate(&[77], &[-3.5], 4);
        assert_eq!(one.len(), 1);
        assert_eq!(one[0], (77, GroupAggState::from_single(-3.5)));

        // Nullable bitmap skips NULL rows cleanly.
        let keys = vec![1, 1, 2, 2];
        let vals = vec![10.0, 999.0, 5.0, 15.0];
        let validity = vec![0b1101u64]; // row 1 is NULL
        let agg =
            ParallelMorselGroupBy::aggregate_with_options(&keys, &vals, Some(&validity), 2, true);
        assert_eq!(agg.len(), 2);
        assert_eq!(agg[0], (1, GroupAggState { count: 1, sum: 10.0, min: 10.0, max: 10.0 }));
        assert_eq!(agg[1], (2, GroupAggState { count: 2, sum: 20.0, min: 5.0, max: 15.0 }));
    }
}
