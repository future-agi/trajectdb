//! Disk-Backed 64-Partition Sorted Index (`DiskHashIndex<VSIZE>`) with Bounded CLOCK-LRU Cache
//! and `LazySegmentCatalog` for Petabyte/Zettabyte Metadata RAM Safety.
//!
//! Eliminates unbounded in-RAM metadata growth at petabyte scale:
//! 1. **`DiskHashIndex<const VSIZE: usize>`**:
//!    - Keyed by fixed 32-byte BLAKE3 hashes (`[u8; 32]`) -> fixed-size values (`[u8; VSIZE]`,
//!      e.g. `20B` `ChunkLocation` or `77B` `DagNode`).
//!    - 64 hash-prefix partitions (`key[0] >> 2`), each backed by immutable sorted SSTable runs
//!      (`part_<p>_<gen>.didx`) with 4 KiB CRC32C-verified data blocks, compact in-RAM sparse fence
//!      pointers (1 entry per 4 KiB block), per-run Split-Block Bloom filter, CRC32C footer, and
//!      automatic streaming K-way compaction whenever a partition exceeds 4 runs.
//!    - Shared **Bounded CLOCK-LRU Block Cache** (`max_cache_bytes`) strictly caps memory usage
//!      regardless of whether the index holds 100K or 10B keys.
//! 2. **`LazySegmentCatalog`**:
//!    - Persists full `SegmentZoneMap`s (with all Bloom & trigram skip indexes) on disk in
//!      `catalog.zidx` (LZ4-compressed + CRC32C-verified), retaining ONLY a 48-byte hot header
//!      `(seg_id, min_ts, max_ts, row_count, disk_offset, disk_len, payload_crc, flags)` per
//!      segment in RAM (~48 MiB for 1,000,000 segments / ~100 PB) plus a strictly bounded LRU
//!      cache (`max_cached_zonemaps`) for hot zonemaps!

use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, RwLock};

use crate::codec::lz4;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::storage::bloom::BloomFilter;
use crate::storage::columnar_seg::SegmentZoneMap;

const NUM_PARTITIONS: usize = 64;
const MAX_RUNS_PER_PARTITION: usize = 4;
const DATA_BLOCK_TARGET_BYTES: usize = 4_096;

const DIDX_MAGIC: &[u8; 4] = b"DIDX";
const DIDX_VERSION: u32 = 1;
const DIDX_HEADER_LEN: usize = 8;
const DIDX_FOOTER_LEN: usize = 64;
const FENCE_RECORD_LEN: usize = 44; // first_key(32) + offset(8) + count(4)
const MAX_BLOCKS_PER_RUN: u32 = 16_777_216;
const MAX_BLOOM_BYTES: usize = 128 * 1024 * 1024;
const MAX_FENCE_BYTES: usize = 256 * 1024 * 1024;

const ZIDX_MAGIC: &[u8; 4] = b"ZIDX";
const ZIDX_VERSION: u32 = 1;
const ZIDX_HEADER_LEN: usize = 8;
const ZIDX_REC_HEADER_LEN: usize = 33; // tag(1) + seg_id(8) + min_ts(8) + max_ts(8) + row_count(4) + payload_len(4)
const ZIDX_TAG_PUT: u8 = 1;
const ZIDX_TAG_REMOVE: u8 = 2;
const MAX_ZONEMAP_RECORD_BYTES: usize = 64 * 1024 * 1024;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[inline]
fn partition_for_key(key: &[u8; 32]) -> usize {
    (key[0] >> 2) as usize
}

#[inline]
fn run_path(dir: &Path, partition: usize, run_gen: u64) -> PathBuf {
    dir.join(format!("part_{partition:02}_{run_gen:08}.didx"))
}

fn parse_run_filename(name: &str) -> Option<(usize, u64)> {
    let rest = name.strip_prefix("part_")?.strip_suffix(".didx")?;
    let (p_str, g_str) = rest.split_once('_')?;
    let p: usize = p_str.parse().ok()?;
    let g: u64 = g_str.parse().ok()?;
    if p < NUM_PARTITIONS {
        Some((p, g))
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy)]
struct FenceEntry {
    first_key: [u8; 32],
    offset: u64,
    count: u32,
}

#[derive(Debug, Clone)]
struct SstRun {
    partition: u8,
    run_gen: u64,
    supersedes_below_gen: u64,
    path: PathBuf,
    entry_count: u64,
    min_key: [u8; 32],
    max_key: [u8; 32],
    fences: Vec<FenceEntry>,
    bloom: BloomFilter,
    bloom_approx_bytes: usize,
}

impl SstRun {
    fn ram_bytes(&self) -> usize {
        self.fences.len() * std::mem::size_of::<FenceEntry>()
            + self.bloom_approx_bytes
            + std::mem::size_of::<Self>()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct BlockCacheKey {
    partition: u8,
    run_gen: u64,
    block_idx: u32,
}

struct ClockCacheEntry {
    data: Arc<Vec<u8>>,
    bytes: usize,
    ref_bit: bool,
}

struct ClockBlockCache {
    entries: HashMap<BlockCacheKey, ClockCacheEntry>,
    ring: VecDeque<BlockCacheKey>,
    used_bytes: usize,
    max_bytes: usize,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl ClockBlockCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            ring: VecDeque::new(),
            used_bytes: 0,
            max_bytes,
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    fn get(&mut self, key: &BlockCacheKey) -> Option<Arc<Vec<u8>>> {
        if self.max_bytes == 0 {
            self.misses += 1;
            return None;
        }
        if let Some(entry) = self.entries.get_mut(key) {
            entry.ref_bit = true;
            self.hits += 1;
            Some(entry.data.clone())
        } else {
            self.misses += 1;
            None
        }
    }

    fn insert(&mut self, key: BlockCacheKey, data: Arc<Vec<u8>>) {
        let bytes = data.len();
        if self.max_bytes == 0 || bytes == 0 || bytes > self.max_bytes {
            return;
        }
        if let Some(old) = self.entries.remove(&key) {
            self.used_bytes = self.used_bytes.saturating_sub(old.bytes);
        }
        // Second-chance CLOCK-LRU eviction strictly bounding `used_bytes <= max_bytes`
        let mut spins = self.ring.len().saturating_mul(2).saturating_add(2);
        while self.used_bytes.saturating_add(bytes) > self.max_bytes && spins > 0 {
            spins -= 1;
            let Some(cand) = self.ring.pop_front() else {
                self.entries.clear();
                self.used_bytes = 0;
                break;
            };
            let keep = if let Some(e) = self.entries.get_mut(&cand) {
                if e.ref_bit {
                    e.ref_bit = false;
                    true
                } else {
                    false
                }
            } else {
                continue;
            };
            if keep {
                self.ring.push_back(cand);
            } else if let Some(evicted) = self.entries.remove(&cand) {
                self.used_bytes = self.used_bytes.saturating_sub(evicted.bytes);
                self.evictions += 1;
            }
        }
        // Safety fallback if ring had stale entries
        while self.used_bytes.saturating_add(bytes) > self.max_bytes {
            let Some((&k, _)) = self.entries.iter().next() else {
                self.used_bytes = 0;
                break;
            };
            if let Some(evicted) = self.entries.remove(&k) {
                self.used_bytes = self.used_bytes.saturating_sub(evicted.bytes);
                self.evictions += 1;
            }
        }
        self.used_bytes = self.used_bytes.saturating_add(bytes);
        self.entries.insert(
            key,
            ClockCacheEntry {
                data,
                bytes,
                ref_bit: true,
            },
        );
        self.ring.push_back(key);
        // Compact stale keys in ring if it grows excessively
        if self.ring.len() > self.entries.len().saturating_mul(4).max(256) {
            let live: VecDeque<BlockCacheKey> = self.entries.keys().copied().collect();
            self.ring = live;
        }
    }

    fn invalidate_run(&mut self, partition: u8, run_gen: u64) {
        let doomed: Vec<BlockCacheKey> = self
            .entries
            .keys()
            .copied()
            .filter(|k| k.partition == partition && k.run_gen == run_gen)
            .collect();
        for k in doomed {
            if let Some(removed) = self.entries.remove(&k) {
                self.used_bytes = self.used_bytes.saturating_sub(removed.bytes);
            }
        }
    }
}

struct PartitionState {
    /// Active runs ordered newest-first (`run_gen` descending).
    runs: Vec<SstRun>,
    next_gen: u64,
}

/// 64-partition disk-backed sorted hash index mapping `[u8; 32]` BLAKE3 keys to fixed `[u8; VSIZE]`
/// values with per-run Split-Block Bloom filters, compact sparse fence pointers, streaming level
/// compaction, and a strictly bounded CLOCK-LRU 4 KiB block cache.
pub struct DiskHashIndex<const VSIZE: usize> {
    dir: PathBuf,
    partitions: Vec<RwLock<PartitionState>>,
    cache: Mutex<ClockBlockCache>,
}

impl<const VSIZE: usize> DiskHashIndex<VSIZE> {
    const ENTRY_SIZE: usize = 32 + VSIZE;

    #[inline]
    fn entries_per_block() -> usize {
        (DATA_BLOCK_TARGET_BYTES / Self::ENTRY_SIZE).max(1)
    }

    /// Open (or create) a 64-partition `DiskHashIndex` in `dir` with block cache capped at `max_cache_bytes`.
    pub fn open(dir: impl AsRef<Path>, max_cache_bytes: usize) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let mut part_runs: Vec<Vec<SstRun>> = (0..NUM_PARTITIONS).map(|_| Vec::new()).collect();
        let mut stale_tmps: Vec<PathBuf> = Vec::new();

        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if fname.ends_with(".tmp") || fname.contains(".didx.tmp") {
                stale_tmps.push(path);
                continue;
            }
            if let Some((p, run_gen)) = parse_run_filename(fname) {
                let run = Self::load_run_metadata(&path, p as u8, run_gen)?;
                part_runs[p].push(run);
            }
        }
        for tmp in stale_tmps {
            let _ = fs::remove_file(tmp);
        }

        let mut partitions = Vec::with_capacity(NUM_PARTITIONS);
        for mut runs in part_runs {
            // Sort newest-first (`run_gen` descending)
            runs.sort_by_key(|r| std::cmp::Reverse(r.run_gen));
            let next_gen = runs.first().map(|r| r.run_gen.saturating_add(1)).unwrap_or(1);
            // Crash-safe compaction recovery: drop & unlink any run superseded by a newer compacted run!
            let max_supersede = runs
                .iter()
                .map(|r| r.supersedes_below_gen)
                .max()
                .unwrap_or(0);
            if max_supersede > 0 {
                let mut kept = Vec::with_capacity(runs.len());
                for r in runs {
                    if r.run_gen < max_supersede {
                        let _ = fs::remove_file(&r.path);
                    } else {
                        kept.push(r);
                    }
                }
                runs = kept;
            }
            partitions.push(RwLock::new(PartitionState { runs, next_gen }));
        }

        Ok(Self {
            dir,
            partitions,
            cache: Mutex::new(ClockBlockCache::new(max_cache_bytes)),
        })
    }

    /// Insert a batch of `(key, value)` entries across the 64 partitions.
    /// Automatically compacts any partition whose run count exceeds `MAX_RUNS_PER_PARTITION` (4).
    pub fn insert_batch(&self, entries: &[([u8; 32], [u8; VSIZE])]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut buckets: Vec<Vec<([u8; 32], [u8; VSIZE])>> =
            (0..NUM_PARTITIONS).map(|_| Vec::new()).collect();
        for &(k, v) in entries {
            buckets[partition_for_key(&k)].push((k, v));
        }

        let mut wrote_any = false;
        for (p, mut items) in buckets.into_iter().enumerate() {
            if items.is_empty() {
                continue;
            }
            // Stable sort by key, then deduplicate keeping the LAST occurrence in the batch!
            items.sort_by_key(|a| a.0);
            let mut deduped: Vec<([u8; 32], [u8; VSIZE])> = Vec::with_capacity(items.len());
            for item in items {
                if let Some(last) = deduped.last_mut()
                    && last.0 == item.0
                {
                    last.1 = item.1;
                } else {
                    deduped.push(item);
                }
            }

            let mut part = self.partitions[p]
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let run_gen = part.next_gen;
            part.next_gen = run_gen.saturating_add(1);
            let run = Self::write_run_from_iter(
                &self.dir,
                p as u8,
                run_gen,
                0,
                deduped.len(),
                deduped.into_iter().map(Ok),
            )?;
            // Insert newest-first
            part.runs.insert(0, run);
            wrote_any = true;

            if part.runs.len() > MAX_RUNS_PER_PARTITION {
                self.compact_partition_locked(p, &mut part)?;
            }
        }
        if wrote_any {
            let _ = crate::storage::kernel_io::sync_dir(&self.dir);
        }
        Ok(())
    }

    /// Look up `key` across the partition's sorted SSTable runs (newest-first) using
    /// min/max bounds -> Split-Block Bloom filter -> sparse fence binary search -> CLOCK-cached
    /// CRC32C-verified 4 KiB data block binary search!
    pub fn get(&self, key: &[u8; 32]) -> Result<Option<[u8; VSIZE]>> {
        let p = partition_for_key(key);
        let part = self.partitions[p]
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        for run in &part.runs {
            if *key < run.min_key || *key > run.max_key {
                continue;
            }
            if !run.bloom.may_contain(key) {
                continue;
            }
            // Binary search sparse fence pointers for the unique candidate 4 KiB block
            let blk_idx = match run.fences.binary_search_by(|f| f.first_key.cmp(key)) {
                Ok(i) => i,
                Err(0) => continue,
                Err(i) => i - 1,
            };
            let fence = run.fences[blk_idx];
            let block = self.read_block_cached(run, blk_idx as u32, fence)?;
            if let Some(val) = Self::binary_search_block(&block, fence.count as usize, key)? {
                return Ok(Some(val));
            }
        }
        Ok(None)
    }

    /// Fast membership check for `key`.
    pub fn contains(&self, key: &[u8; 32]) -> Result<bool> {
        Ok(self.get(key)?.is_some())
    }

    /// Total number of entries stored on disk across all 64 partitions.
    pub fn disk_entry_count(&self) -> u64 {
        let mut total = 0u64;
        for p in &self.partitions {
            if let Ok(guard) = p.read() {
                for r in &guard.runs {
                    total = total.saturating_add(r.entry_count);
                }
            }
        }
        total
    }

    /// Total number of active SSTable runs across all 64 partitions.
    pub fn run_count(&self) -> usize {
        let mut total = 0usize;
        for p in &self.partitions {
            if let Ok(guard) = p.read() {
                total += guard.runs.len();
            }
        }
        total
    }

    /// Total in-RAM bytes occupied by the CLOCK block cache + sparse fence pointers + Bloom filters.
    pub fn ram_bytes_used(&self) -> usize {
        let cache_bytes = self
            .cache
            .lock()
            .map(|c| c.used_bytes)
            .unwrap_or(0);
        let mut meta_bytes = 0usize;
        for p in &self.partitions {
            if let Ok(guard) = p.read() {
                for r in &guard.runs {
                    meta_bytes = meta_bytes.saturating_add(r.ram_bytes());
                }
            }
        }
        cache_bytes.saturating_add(meta_bytes)
    }

    /// Current bytes held in the bounded CLOCK-LRU 4 KiB block cache.
    pub fn cache_bytes_used(&self) -> usize {
        self.cache.lock().map(|c| c.used_bytes).unwrap_or(0)
    }

    /// Configured maximum byte budget for the CLOCK-LRU block cache.
    pub fn max_cache_bytes(&self) -> usize {
        self.cache.lock().map(|c| c.max_bytes).unwrap_or(0)
    }

    /// Explicitly compact a single partition (`0..64`) if it has `>= 2` runs.
    pub fn compact_partition(&self, partition: usize) -> Result<bool> {
        if partition >= NUM_PARTITIONS {
            return Err(DbError::InvalidArgument(format!(
                "partition {partition} out of bounds (0..{NUM_PARTITIONS})"
            )));
        }
        let mut part = self.partitions[partition]
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if part.runs.len() < 2 {
            return Ok(false);
        }
        self.compact_partition_locked(partition, &mut part)?;
        let _ = crate::storage::kernel_io::sync_dir(&self.dir);
        Ok(true)
    }

    /// Streaming K-way merge compaction of all runs in `part` into a single deduplicated SSTable run
    /// using strictly O(runs * 4 KiB) RAM!
    fn compact_partition_locked(&self, partition: usize, part: &mut PartitionState) -> Result<()> {
        if part.runs.len() < 2 {
            return Ok(());
        }
        let new_gen = part.next_gen;
        part.next_gen = new_gen.saturating_add(1);

        let est_entries: usize = part
            .runs
            .iter()
            .map(|r| r.entry_count.min(usize::MAX as u64) as usize)
            .fold(0usize, |a, b| a.saturating_add(b));

        let mut cursors: Vec<RunStreamCursor<VSIZE>> = Vec::with_capacity(part.runs.len());
        for run in &part.runs {
            cursors.push(RunStreamCursor::open(run)?);
        }

        // Min-heap by `(key, Reverse(run_gen))` so smallest key pops first, and on equal keys
        // the HIGHEST `run_gen` (newest value!) pops first!
        #[derive(Eq, PartialEq)]
        struct HeapItem<const V: usize> {
            key: [u8; 32],
            run_gen: u64,
            cursor_idx: usize,
            val: [u8; V],
        }
        impl<const V: usize> Ord for HeapItem<V> {
            fn cmp(&self, other: &Self) -> Ordering {
                // BinaryHeap is max-heap: invert key order, preserve run_gen order so higher gen pops first!
                other
                    .key
                    .cmp(&self.key)
                    .then_with(|| self.run_gen.cmp(&other.run_gen))
            }
        }
        impl<const V: usize> PartialOrd for HeapItem<V> {
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }

        let mut heap: BinaryHeap<HeapItem<VSIZE>> = BinaryHeap::with_capacity(cursors.len());
        for (idx, cur) in cursors.iter_mut().enumerate() {
            if let Some((k, v)) = cur.next_entry()? {
                heap.push(HeapItem {
                    key: k,
                    run_gen: cur.run_gen,
                    cursor_idx: idx,
                    val: v,
                });
            }
        }

        // Streaming writer directly to new `.didx` file (never buffers all entries in RAM!).
        // Yields `Result` so any mid-compaction read/CRC error aborts and unlinks `tmp_path`
        // BEFORE `fs::rename` (Audit #14 [P1]: zero superseding run published on partial merge!).
        struct MergeIter<'a, const V: usize> {
            cursors: &'a mut [RunStreamCursor<V>],
            heap: BinaryHeap<HeapItem<V>>,
            last_key: Option<[u8; 32]>,
            failed: bool,
        }
        impl<'a, const V: usize> Iterator for MergeIter<'a, V> {
            type Item = Result<([u8; 32], [u8; V])>;
            fn next(&mut self) -> Option<Self::Item> {
                if self.failed {
                    return None;
                }
                while let Some(top) = self.heap.pop() {
                    let cidx = top.cursor_idx;
                    match self.cursors[cidx].next_entry() {
                        Ok(Some((nk, nv))) => {
                            self.heap.push(HeapItem {
                                key: nk,
                                run_gen: self.cursors[cidx].run_gen,
                                cursor_idx: cidx,
                                val: nv,
                            });
                        }
                        Ok(None) => {}
                        Err(e) => {
                            self.failed = true;
                            return Some(Err(e));
                        }
                    }
                    if self.last_key.is_some_and(|lk| lk == top.key) {
                        // Older duplicate of an already-emitted newer key -> skip!
                        continue;
                    }
                    self.last_key = Some(top.key);
                    return Some(Ok((top.key, top.val)));
                }
                None
            }
        }

        let mut iter = MergeIter {
            cursors: &mut cursors,
            heap,
            last_key: None,
            failed: false,
        };
        let new_run = Self::write_run_from_iter(
            &self.dir,
            partition as u8,
            new_gen,
            new_gen, // supersedes all older runs (`run_gen < new_gen`) on crash recovery!
            est_entries.max(1),
            &mut iter,
        )?;

        let old_runs = std::mem::replace(&mut part.runs, vec![new_run]);
        if let Ok(mut cache) = self.cache.lock() {
            for r in &old_runs {
                cache.invalidate_run(r.partition, r.run_gen);
            }
        }
        for r in old_runs {
            let _ = fs::remove_file(&r.path);
        }
        Ok(())
    }

    fn read_block_cached(
        &self,
        run: &SstRun,
        block_idx: u32,
        fence: FenceEntry,
    ) -> Result<Arc<Vec<u8>>> {
        let key = BlockCacheKey {
            partition: run.partition,
            run_gen: run.run_gen,
            block_idx,
        };
        if let Ok(mut cache) = self.cache.lock()
            && let Some(hit) = cache.get(&key)
        {
            return Ok(hit);
        }

        let payload_bytes = (fence.count as usize)
            .checked_mul(Self::ENTRY_SIZE)
            .ok_or_else(|| DbError::Corruption("DIDX block byte length overflow".into()))?;
        let total_block_bytes = payload_bytes
            .checked_add(4)
            .ok_or_else(|| DbError::Corruption("DIDX block CRC length overflow".into()))?;

        let mut raw = vec![0u8; total_block_bytes];
        let mut f = File::open(&run.path)?;
        f.seek(SeekFrom::Start(fence.offset))?;
        f.read_exact(&mut raw)?;

        let data_slice = &raw[..payload_bytes];
        let stored_crc = u32::from_le_bytes(raw[payload_bytes..total_block_bytes].try_into().unwrap());
        let computed_crc = crc32c(data_slice);
        if stored_crc != computed_crc {
            return Err(DbError::Corruption(format!(
                "DIDX block CRC32C mismatch in {:?} block {block_idx}",
                run.path
            )));
        }
        raw.truncate(payload_bytes);
        let arc = Arc::new(raw);
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(key, arc.clone());
        }
        Ok(arc)
    }

    fn binary_search_block(
        block: &[u8],
        count: usize,
        needle: &[u8; 32],
    ) -> Result<Option<[u8; VSIZE]>> {
        let needed = count
            .checked_mul(Self::ENTRY_SIZE)
            .ok_or_else(|| DbError::Corruption("DIDX block search length overflow".into()))?;
        if block.len() < needed {
            return Err(DbError::Corruption("DIDX truncated data block".into()));
        }
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = mid * Self::ENTRY_SIZE;
            let k = &block[off..off + 32];
            match k.cmp(needle.as_slice()) {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => {
                    let mut val = [0u8; VSIZE];
                    val.copy_from_slice(&block[off + 32..off + Self::ENTRY_SIZE]);
                    return Ok(Some(val));
                }
            }
        }
        Ok(None)
    }

    fn write_run_from_iter<I>(
        dir: &Path,
        partition: u8,
        run_gen: u64,
        supersedes_below_gen: u64,
        estimated_entries: usize,
        entries: I,
    ) -> Result<SstRun>
    where
        I: Iterator<Item = Result<([u8; 32], [u8; VSIZE])>>,
    {
        let final_path = run_path(dir, partition as usize, run_gen);
        let seq = TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let tmp_path = dir.join(format!(
            "part_{partition:02}_{run_gen:08}.didx.tmp.{}.{seq}",
            std::process::id()
        ));

        let per_blk = Self::entries_per_block();
        let mut bloom = BloomFilter::with_capacity(estimated_entries.max(16), 10);
        let mut fences: Vec<FenceEntry> = Vec::new();
        let mut block_buf: Vec<u8> = Vec::with_capacity(per_blk * Self::ENTRY_SIZE + 4);
        let mut block_first_key = [0u8; 32];
        let mut block_count_in_cur = 0u32;
        let mut min_key = [0u8; 32];
        let mut max_key = [0u8; 32];
        let mut entry_count = 0u64;

        let build_res: Result<SstRun> = (|| {
            let mut f = File::create(&tmp_path)?;
            let mut hdr = [0u8; DIDX_HEADER_LEN];
            hdr[0..4].copy_from_slice(DIDX_MAGIC);
            hdr[4..8].copy_from_slice(&DIDX_VERSION.to_le_bytes());
            f.write_all(&hdr)?;
            let mut cursor_off = DIDX_HEADER_LEN as u64;

            let flush_block = |f: &mut File,
                               cursor_off: &mut u64,
                               block_buf: &mut Vec<u8>,
                               block_first_key: [u8; 32],
                               block_count_in_cur: &mut u32,
                               fences: &mut Vec<FenceEntry>|
             -> Result<()> {
                if *block_count_in_cur == 0 {
                    return Ok(());
                }
                let bcrc = crc32c(block_buf);
                block_buf.extend_from_slice(&bcrc.to_le_bytes());
                f.write_all(block_buf)?;
                fences.push(FenceEntry {
                    first_key: block_first_key,
                    offset: *cursor_off,
                    count: *block_count_in_cur,
                });
                *cursor_off = cursor_off
                    .checked_add(block_buf.len() as u64)
                    .ok_or_else(|| DbError::Storage("DIDX file offset overflow".into()))?;
                block_buf.clear();
                *block_count_in_cur = 0;
                Ok(())
            };

            for item in entries {
                let (k, v) = item?;
                if entry_count == 0 {
                    min_key = k;
                }
                max_key = k;
                if block_count_in_cur == 0 {
                    block_first_key = k;
                }
                bloom.insert(&k);
                block_buf.extend_from_slice(&k);
                block_buf.extend_from_slice(&v);
                block_count_in_cur += 1;
                entry_count += 1;
                if (block_count_in_cur as usize) >= per_blk {
                    flush_block(
                        &mut f,
                        &mut cursor_off,
                        &mut block_buf,
                        block_first_key,
                        &mut block_count_in_cur,
                        &mut fences,
                    )?;
                }
            }
            flush_block(
                &mut f,
                &mut cursor_off,
                &mut block_buf,
                block_first_key,
                &mut block_count_in_cur,
                &mut fences,
            )?;

            if entry_count == 0 {
                return Err(DbError::InvalidArgument(
                    "cannot write empty DiskHashIndex run".into(),
                ));
            }
            let block_count = u32::try_from(fences.len())
                .map_err(|_| DbError::Storage("DIDX block_count exceeds u32::MAX".into()))?;

            // Encode sparse fence table + min_key + max_key
            let fence_offset = cursor_off;
            let mut meta_buf = Vec::with_capacity(64 + fences.len() * FENCE_RECORD_LEN);
            meta_buf.extend_from_slice(&min_key);
            meta_buf.extend_from_slice(&max_key);
            for fe in &fences {
                meta_buf.extend_from_slice(&fe.first_key);
                meta_buf.extend_from_slice(&fe.offset.to_le_bytes());
                meta_buf.extend_from_slice(&fe.count.to_le_bytes());
            }
            let fence_len = u32::try_from(meta_buf.len())
                .map_err(|_| DbError::Storage("DIDX fence table exceeds u32::MAX".into()))?;
            f.write_all(&meta_buf)?;
            cursor_off = cursor_off
                .checked_add(meta_buf.len() as u64)
                .ok_or_else(|| DbError::Storage("DIDX offset overflow".into()))?;

            // Encode Split-Block Bloom filter
            let bloom_offset = cursor_off;
            let bloom_bytes = bloom.encode();
            let bloom_len = u32::try_from(bloom_bytes.len())
                .map_err(|_| DbError::Storage("DIDX bloom exceeds u32::MAX".into()))?;
            f.write_all(&bloom_bytes)?;

            // Compute combined CRC32C across fence bytes + bloom bytes
            let mut combined_meta = Vec::with_capacity(meta_buf.len() + bloom_bytes.len());
            combined_meta.extend_from_slice(&meta_buf);
            combined_meta.extend_from_slice(&bloom_bytes);
            let meta_crc = crc32c(&combined_meta);

            // Fixed 64-byte footer
            let mut footer = [0u8; DIDX_FOOTER_LEN];
            footer[0..8].copy_from_slice(&fence_offset.to_le_bytes());
            footer[8..12].copy_from_slice(&fence_len.to_le_bytes());
            footer[12..16].copy_from_slice(&block_count.to_le_bytes());
            footer[16..24].copy_from_slice(&bloom_offset.to_le_bytes());
            footer[24..28].copy_from_slice(&bloom_len.to_le_bytes());
            footer[28..36].copy_from_slice(&entry_count.to_le_bytes());
            footer[36..40].copy_from_slice(&(VSIZE as u32).to_le_bytes());
            footer[40..44].copy_from_slice(&DIDX_VERSION.to_le_bytes());
            footer[44..52].copy_from_slice(&supersedes_below_gen.to_le_bytes());
            footer[52..56].copy_from_slice(&meta_crc.to_le_bytes());
            let footer_crc = crc32c(&footer[0..56]);
            footer[56..60].copy_from_slice(&footer_crc.to_le_bytes());
            footer[60..64].copy_from_slice(DIDX_MAGIC);
            f.write_all(&footer)?;
            f.sync_data()?;

            Ok(SstRun {
                partition,
                run_gen,
                supersedes_below_gen,
                path: final_path.clone(),
                entry_count,
                min_key,
                max_key,
                fences,
                bloom,
                bloom_approx_bytes: bloom_bytes.len(),
            })
        })();

        let run = match build_res {
            Ok(r) => r,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        };
        if let Err(e) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        Ok(run)
    }

    fn load_run_metadata(path: &Path, partition: u8, run_gen: u64) -> Result<SstRun> {
        let mut f = File::open(path)?;
        let file_len = f.metadata()?.len();
        let min_file_len = (DIDX_HEADER_LEN + DIDX_FOOTER_LEN) as u64;
        if file_len < min_file_len {
            return Err(DbError::Corruption(format!(
                "truncated DIDX file {:?} ({file_len} bytes)",
                path
            )));
        }

        let mut hdr = [0u8; DIDX_HEADER_LEN];
        f.read_exact(&mut hdr)?;
        if &hdr[0..4] != DIDX_MAGIC {
            return Err(DbError::Corruption(format!("invalid DIDX magic in {:?}", path)));
        }
        let hdr_ver = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        if hdr_ver != DIDX_VERSION {
            return Err(DbError::Corruption(format!(
                "unsupported DIDX header version {hdr_ver}"
            )));
        }

        let mut footer = [0u8; DIDX_FOOTER_LEN];
        f.seek(SeekFrom::End(-(DIDX_FOOTER_LEN as i64)))?;
        f.read_exact(&mut footer)?;
        if &footer[60..64] != DIDX_MAGIC {
            return Err(DbError::Corruption(format!(
                "invalid DIDX trailing magic in {:?}",
                path
            )));
        }
        let stored_footer_crc = u32::from_le_bytes(footer[56..60].try_into().unwrap());
        if crc32c(&footer[0..56]) != stored_footer_crc {
            return Err(DbError::Corruption(format!(
                "DIDX footer CRC32C mismatch in {:?}",
                path
            )));
        }

        let fence_offset = u64::from_le_bytes(footer[0..8].try_into().unwrap());
        let fence_len = u32::from_le_bytes(footer[8..12].try_into().unwrap()) as usize;
        let block_count = u32::from_le_bytes(footer[12..16].try_into().unwrap());
        let bloom_offset = u64::from_le_bytes(footer[16..24].try_into().unwrap());
        let bloom_len = u32::from_le_bytes(footer[24..28].try_into().unwrap()) as usize;
        let entry_count = u64::from_le_bytes(footer[28..36].try_into().unwrap());
        let value_size = u32::from_le_bytes(footer[36..40].try_into().unwrap()) as usize;
        let version = u32::from_le_bytes(footer[40..44].try_into().unwrap());
        let supersedes_below_gen = u64::from_le_bytes(footer[44..52].try_into().unwrap());
        let stored_meta_crc = u32::from_le_bytes(footer[52..56].try_into().unwrap());

        if version != DIDX_VERSION {
            return Err(DbError::Corruption(format!(
                "unsupported DIDX footer version {version}"
            )));
        }
        if value_size != VSIZE {
            return Err(DbError::Corruption(format!(
                "DIDX value_size mismatch in {:?}: file has {value_size}, expected {VSIZE}",
                path
            )));
        }
        if block_count == 0 || block_count > MAX_BLOCKS_PER_RUN {
            return Err(DbError::Corruption(format!(
                "DIDX invalid block_count {block_count} in {:?}",
                path
            )));
        }
        if fence_len > MAX_FENCE_BYTES || bloom_len > MAX_BLOOM_BYTES {
            return Err(DbError::Corruption(format!(
                "DIDX metadata exceeds safety limits in {:?}",
                path
            )));
        }

        let expected_fence_len = (block_count as usize)
            .checked_mul(FENCE_RECORD_LEN)
            .and_then(|v| v.checked_add(64))
            .ok_or_else(|| DbError::Corruption("DIDX fence length overflow".into()))?;
        if fence_len != expected_fence_len {
            return Err(DbError::Corruption(format!(
                "DIDX fence_len {fence_len} != expected {expected_fence_len}"
            )));
        }

        let body_end = file_len - DIDX_FOOTER_LEN as u64;
        let fence_end = fence_offset
            .checked_add(fence_len as u64)
            .ok_or_else(|| DbError::Corruption("DIDX fence offset overflow".into()))?;
        let bloom_end = bloom_offset
            .checked_add(bloom_len as u64)
            .ok_or_else(|| DbError::Corruption("DIDX bloom offset overflow".into()))?;
        if fence_offset < DIDX_HEADER_LEN as u64
            || fence_end > bloom_offset
            || bloom_end > body_end
        {
            return Err(DbError::Corruption(format!(
                "DIDX section bounds invalid in {:?}",
                path
            )));
        }

        let mut fence_buf = vec![0u8; fence_len];
        f.seek(SeekFrom::Start(fence_offset))?;
        f.read_exact(&mut fence_buf)?;

        let mut bloom_buf = vec![0u8; bloom_len];
        f.seek(SeekFrom::Start(bloom_offset))?;
        f.read_exact(&mut bloom_buf)?;

        let mut combined = Vec::with_capacity(fence_len + bloom_len);
        combined.extend_from_slice(&fence_buf);
        combined.extend_from_slice(&bloom_buf);
        if crc32c(&combined) != stored_meta_crc {
            return Err(DbError::Corruption(format!(
                "DIDX fence/bloom CRC32C mismatch in {:?}",
                path
            )));
        }

        let mut min_key = [0u8; 32];
        min_key.copy_from_slice(&fence_buf[0..32]);
        let mut max_key = [0u8; 32];
        max_key.copy_from_slice(&fence_buf[32..64]);

        let mut fences = Vec::with_capacity(block_count as usize);
        let mut total_entries = 0u64;
        let mut prev_first_key: Option<[u8; 32]> = None;
        for i in 0..(block_count as usize) {
            let base = 64 + i * FENCE_RECORD_LEN;
            let mut fk = [0u8; 32];
            fk.copy_from_slice(&fence_buf[base..base + 32]);
            if let Some(prev) = prev_first_key
                && fk <= prev
            {
                return Err(DbError::Corruption(
                    "DIDX fence first_keys not strictly ascending".into(),
                ));
            }
            prev_first_key = Some(fk);
            let off = u64::from_le_bytes(fence_buf[base + 32..base + 40].try_into().unwrap());
            let cnt = u32::from_le_bytes(fence_buf[base + 40..base + 44].try_into().unwrap());
            if cnt == 0 {
                return Err(DbError::Corruption("DIDX empty block fence".into()));
            }
            let blk_bytes = (cnt as u64)
                .checked_mul(Self::ENTRY_SIZE as u64)
                .and_then(|v| v.checked_add(4))
                .ok_or_else(|| DbError::Corruption("DIDX block size overflow".into()))?;
            let blk_end = off
                .checked_add(blk_bytes)
                .ok_or_else(|| DbError::Corruption("DIDX block offset overflow".into()))?;
            if off < DIDX_HEADER_LEN as u64 || blk_end > fence_offset {
                return Err(DbError::Corruption("DIDX block out of file bounds".into()));
            }
            total_entries = total_entries
                .checked_add(cnt as u64)
                .ok_or_else(|| DbError::Corruption("DIDX entry_count overflow".into()))?;
            fences.push(FenceEntry {
                first_key: fk,
                offset: off,
                count: cnt,
            });
        }
        if fences[0].first_key != min_key || max_key < fences.last().unwrap().first_key {
            return Err(DbError::Corruption("DIDX min/max key inconsistent with fences".into()));
        }
        if total_entries != entry_count {
            return Err(DbError::Corruption(format!(
                "DIDX entry_count mismatch ({total_entries} != {entry_count})"
            )));
        }

        let bloom = BloomFilter::decode(&bloom_buf)?;
        Ok(SstRun {
            partition,
            run_gen,
            supersedes_below_gen,
            path: path.to_path_buf(),
            entry_count,
            min_key,
            max_key,
            fences,
            bloom,
            bloom_approx_bytes: bloom_len,
        })
    }
}

/// Streaming single-block-at-a-time cursor over an `SstRun` for bounded-RAM K-way compaction.
struct RunStreamCursor<const VSIZE: usize> {
    file: File,
    run_gen: u64,
    fences: Vec<FenceEntry>,
    next_block: usize,
    cur_buf: Vec<u8>,
    cur_idx: usize,
    cur_count: usize,
}

impl<const VSIZE: usize> RunStreamCursor<VSIZE> {
    const ENTRY_SIZE: usize = 32 + VSIZE;

    fn open(run: &SstRun) -> Result<Self> {
        let file = File::open(&run.path)?;
        Ok(Self {
            file,
            run_gen: run.run_gen,
            fences: run.fences.clone(),
            next_block: 0,
            cur_buf: Vec::new(),
            cur_idx: 0,
            cur_count: 0,
        })
    }

    fn next_entry(&mut self) -> Result<Option<([u8; 32], [u8; VSIZE])>> {
        if self.cur_idx >= self.cur_count {
            if self.next_block >= self.fences.len() {
                return Ok(None);
            }
            let fence = self.fences[self.next_block];
            self.next_block += 1;
            let payload_len = (fence.count as usize)
                .checked_mul(Self::ENTRY_SIZE)
                .ok_or_else(|| DbError::Corruption("DIDX compaction block overflow".into()))?;
            let total_len = payload_len
                .checked_add(4)
                .ok_or_else(|| DbError::Corruption("DIDX compaction CRC overflow".into()))?;
            self.cur_buf.resize(total_len, 0);
            self.file.seek(SeekFrom::Start(fence.offset))?;
            self.file.read_exact(&mut self.cur_buf)?;
            let stored_crc =
                u32::from_le_bytes(self.cur_buf[payload_len..total_len].try_into().unwrap());
            if crc32c(&self.cur_buf[..payload_len]) != stored_crc {
                return Err(DbError::Corruption(
                    "DIDX block CRC32C mismatch during compaction".into(),
                ));
            }
            self.cur_idx = 0;
            self.cur_count = fence.count as usize;
        }
        let off = self.cur_idx * Self::ENTRY_SIZE;
        let mut k = [0u8; 32];
        k.copy_from_slice(&self.cur_buf[off..off + 32]);
        let mut v = [0u8; VSIZE];
        v.copy_from_slice(&self.cur_buf[off + 32..off + Self::ENTRY_SIZE]);
        self.cur_idx += 1;
        Ok(Some((k, v)))
    }
}

// =================================================================================================
// LazySegmentCatalog — 48-byte Hot Headers in RAM + Disk-Backed `catalog.zidx` + Bounded LRU Cache
// =================================================================================================

/// Exact 48-byte hot segment header retained in RAM per segment (~48 MiB for 1,000,000 segments!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct SegmentHotHeader {
    pub seg_id: u64,
    pub min_ts: u64,
    pub max_ts: u64,
    pub disk_offset: u64,
    pub row_count: u32,
    pub disk_len: u32,
    pub payload_crc: u32,
    pub flags: u32,
}

const _: () = assert!(std::mem::size_of::<SegmentHotHeader>() == 48);

impl SegmentHotHeader {
    #[inline]
    pub fn overlaps_time_range(&self, min_ts: Option<u64>, max_ts: Option<u64>) -> bool {
        if let Some(lo) = min_ts
            && self.max_ts < lo
        {
            return false;
        }
        if let Some(hi) = max_ts
            && self.min_ts > hi
        {
            return false;
        }
        true
    }
}

struct ZonemapLru {
    max_entries: usize,
    map: HashMap<u64, (Arc<SegmentZoneMap>, u64)>,
    order: VecDeque<(u64, u64)>,
    tick: u64,
}

impl ZonemapLru {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            map: HashMap::new(),
            order: VecDeque::new(),
            tick: 1,
        }
    }

    fn get(&mut self, seg_id: u64) -> Option<Arc<SegmentZoneMap>> {
        if self.max_entries == 0 {
            return None;
        }
        let seq = self.tick;
        let hit = if let Some((zm, t)) = self.map.get_mut(&seg_id) {
            *t = seq;
            zm.clone()
        } else {
            return None;
        };
        self.tick = seq.wrapping_add(1);
        self.order.push_back((seg_id, seq));
        if self.order.len() > self.map.len().saturating_mul(4).max(128) {
            self.compact_order();
        }
        Some(hit)
    }

    fn put(&mut self, seg_id: u64, zm: Arc<SegmentZoneMap>) {
        if self.max_entries == 0 {
            return;
        }
        let seq = self.tick;
        self.tick = seq.wrapping_add(1);
        self.map.insert(seg_id, (zm, seq));
        self.order.push_back((seg_id, seq));
        while self.map.len() > self.max_entries {
            let Some((cand_id, cand_seq)) = self.order.pop_front() else {
                break;
            };
            let is_live = self
                .map
                .get(&cand_id)
                .is_some_and(|(_, cur_seq)| *cur_seq == cand_seq);
            if is_live {
                self.map.remove(&cand_id);
            }
        }
        if self.order.len() > self.map.len().saturating_mul(4).max(128) {
            self.compact_order();
        }
    }

    fn remove(&mut self, seg_id: u64) {
        self.map.remove(&seg_id);
    }

    fn compact_order(&mut self) {
        let mut live: Vec<(u64, u64)> = self.map.iter().map(|(&id, (_, t))| (id, *t)).collect();
        live.sort_by_key(|&(_, t)| t);
        self.order = live.into_iter().collect();
    }
}

struct LazyCatalogInner {
    file: File,
    file_len: u64,
    headers: BTreeMap<u64, SegmentHotHeader>,
    dead_records: u64,
}

/// Disk-backed segment catalog (`catalog.zidx`) that keeps ONLY 48-byte hot headers in RAM
/// plus a strictly bounded LRU cache (`max_cached_zonemaps`) for full Bloom/trigram `SegmentZoneMap`s.
pub struct LazySegmentCatalog {
    dir: PathBuf,
    path: PathBuf,
    inner: RwLock<LazyCatalogInner>,
    cache: Mutex<ZonemapLru>,
    hits: AtomicU64,
    misses: AtomicU64,
}

type CatalogFaultMap = Mutex<HashMap<PathBuf, Arc<AtomicU64>>>;
static CATALOG_COMPACT_FAULT_PATHS: std::sync::OnceLock<CatalogFaultMap> =
    std::sync::OnceLock::new();

/// Test hook: arm or disarm an injected compaction failure for a specific `catalog.zidx` path.
/// Scoped by path so parallel tests never interfere with each other. Returns the fault-hit
/// counter for that path when armed.
#[doc(hidden)]
pub fn set_catalog_compact_fail_for_test_path(
    zidx_path: &Path,
    fail: bool,
) -> Option<Arc<AtomicU64>> {
    let map = CATALOG_COMPACT_FAULT_PATHS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut g = map.lock().ok()?;
    let key = zidx_path.to_path_buf();
    if fail {
        let counter = g
            .entry(key)
            .or_insert_with(|| Arc::new(AtomicU64::new(0)))
            .clone();
        Some(counter)
    } else {
        g.remove(&key);
        None
    }
}

fn check_catalog_compact_fault_for_test(zidx_path: &Path) -> bool {
    let Some(map) = CATALOG_COMPACT_FAULT_PATHS.get() else {
        return false;
    };
    if let Ok(g) = map.lock()
        && let Some(counter) = g.get(zidx_path)
    {
        counter.fetch_add(1, AtomicOrdering::Relaxed);
        return true;
    }
    false
}

impl LazySegmentCatalog {
    /// Open or create `<dir>/catalog.zidx` with LRU cache strictly capped at `max_cached_zonemaps`.
    pub fn open(dir: impl AsRef<Path>, max_cached_zonemaps: usize) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        let path = dir.join("catalog.zidx");

        let mut headers = BTreeMap::new();
        let mut dead_records = 0u64;
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)?;

        let existing_len = file.metadata()?.len();
        let file_len = if existing_len == 0 {
            let mut hdr = [0u8; ZIDX_HEADER_LEN];
            hdr[0..4].copy_from_slice(ZIDX_MAGIC);
            hdr[4..8].copy_from_slice(&ZIDX_VERSION.to_le_bytes());
            file.write_all(&hdr)?;
            file.sync_data()?;
            ZIDX_HEADER_LEN as u64
        } else {
            if existing_len < ZIDX_HEADER_LEN as u64 {
                return Err(DbError::Corruption(format!(
                    "truncated catalog.zidx header ({existing_len} bytes)"
                )));
            }
            let mut hdr = [0u8; ZIDX_HEADER_LEN];
            file.read_exact(&mut hdr)?;
            if &hdr[0..4] != ZIDX_MAGIC {
                return Err(DbError::Corruption("invalid catalog.zidx magic".into()));
            }
            let ver = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
            if ver != ZIDX_VERSION {
                return Err(DbError::Corruption(format!(
                    "unsupported catalog.zidx version {ver}"
                )));
            }

            // Stream-scan records using ONE reusable scratch buffer (zero full-zonemap retention in RAM!)
            let mut pos = ZIDX_HEADER_LEN as u64;
            let mut valid_end = pos;
            let mut scratch = Vec::new();
            let mut rec_hdr = [0u8; ZIDX_REC_HEADER_LEN];

            while pos + (ZIDX_REC_HEADER_LEN as u64) + 4 <= existing_len {
                file.seek(SeekFrom::Start(pos))?;
                file.read_exact(&mut rec_hdr)?;
                let tag = rec_hdr[0];
                let seg_id = u64::from_le_bytes(rec_hdr[1..9].try_into().unwrap());
                let min_ts = u64::from_le_bytes(rec_hdr[9..17].try_into().unwrap());
                let max_ts = u64::from_le_bytes(rec_hdr[17..25].try_into().unwrap());
                let row_count = u32::from_le_bytes(rec_hdr[25..29].try_into().unwrap());
                let payload_len = u32::from_le_bytes(rec_hdr[29..33].try_into().unwrap()) as usize;

                if (tag != ZIDX_TAG_PUT && tag != ZIDX_TAG_REMOVE)
                    || payload_len > MAX_ZONEMAP_RECORD_BYTES
                {
                    break;
                }
                let rec_total = (ZIDX_REC_HEADER_LEN as u64)
                    .checked_add(payload_len as u64)
                    .and_then(|v| v.checked_add(4));
                let Some(rec_total) = rec_total else {
                    break;
                };
                let Some(rec_end) = pos.checked_add(rec_total) else {
                    break;
                };
                if rec_end > existing_len {
                    // Torn tail record after crash -> stop and truncate cleanly
                    break;
                }

                scratch.resize(ZIDX_REC_HEADER_LEN + payload_len + 4, 0);
                scratch[..ZIDX_REC_HEADER_LEN].copy_from_slice(&rec_hdr);
                file.read_exact(&mut scratch[ZIDX_REC_HEADER_LEN..])?;

                let body_end = ZIDX_REC_HEADER_LEN + payload_len;
                let stored_crc =
                    u32::from_le_bytes(scratch[body_end..body_end + 4].try_into().unwrap());
                if crc32c(&scratch[..body_end]) != stored_crc {
                    break;
                }

                if tag == ZIDX_TAG_PUT {
                    let payload_crc = crc32c(&scratch[ZIDX_REC_HEADER_LEN..body_end]);
                    if headers
                        .insert(
                            seg_id,
                            SegmentHotHeader {
                                seg_id,
                                min_ts,
                                max_ts,
                                disk_offset: pos + ZIDX_REC_HEADER_LEN as u64,
                                row_count,
                                disk_len: payload_len as u32,
                                payload_crc,
                                flags: 1,
                            },
                        )
                        .is_some()
                    {
                        dead_records = dead_records.saturating_add(1);
                    }
                } else {
                    headers.remove(&seg_id);
                    dead_records = dead_records.saturating_add(1);
                }

                pos = rec_end;
                valid_end = rec_end;
            }

            if valid_end < existing_len {
                file.set_len(valid_end)?;
                file.sync_data()?;
            }
            file.seek(SeekFrom::End(0))?;
            valid_end
        };

        Ok(Self {
            dir,
            path,
            inner: RwLock::new(LazyCatalogInner {
                file,
                file_len,
                headers,
                dead_records,
            }),
            cache: Mutex::new(ZonemapLru::new(max_cached_zonemaps)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        })
    }

    /// Persist a full `SegmentZoneMap` into `catalog.zidx`, update its 48-byte hot header in RAM,
    /// and cache it in the bounded LRU cache (`<= max_cached_zonemaps`).
    pub fn insert(&self, zonemap: &SegmentZoneMap) -> Result<()> {
        let compressed = lz4::compress(&zonemap.encode());
        if compressed.len() > MAX_ZONEMAP_RECORD_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "compressed SegmentZoneMap {} exceeds limit ({} > {})",
                zonemap.segment_id,
                compressed.len(),
                MAX_ZONEMAP_RECORD_BYTES
            )));
        }
        let payload_len = compressed.len() as u32;
        let payload_crc = crc32c(&compressed);

        let mut rec = Vec::with_capacity(ZIDX_REC_HEADER_LEN + compressed.len() + 4);
        rec.push(ZIDX_TAG_PUT);
        rec.extend_from_slice(&zonemap.segment_id.to_le_bytes());
        rec.extend_from_slice(&zonemap.min_start_ns.to_le_bytes());
        rec.extend_from_slice(&zonemap.max_start_ns.to_le_bytes());
        rec.extend_from_slice(&zonemap.row_count.to_le_bytes());
        rec.extend_from_slice(&payload_len.to_le_bytes());
        rec.extend_from_slice(&compressed);
        let rec_crc = crc32c(&rec);
        rec.extend_from_slice(&rec_crc.to_le_bytes());

        {
            let mut g = self
                .inner
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let orig_len = g.file_len;
            g.file.seek(SeekFrom::Start(orig_len))?;
            if let Err(e) = g.file.write_all(&rec) {
                let _ = g.file.set_len(orig_len);
                let _ = g.file.seek(SeekFrom::Start(orig_len));
                return Err(e.into());
            }
            let payload_offset = orig_len + ZIDX_REC_HEADER_LEN as u64;
            g.file_len = orig_len + rec.len() as u64;
            if g.headers
                .insert(
                    zonemap.segment_id,
                    SegmentHotHeader {
                        seg_id: zonemap.segment_id,
                        min_ts: zonemap.min_start_ns,
                        max_ts: zonemap.max_start_ns,
                        disk_offset: payload_offset,
                        row_count: zonemap.row_count,
                        disk_len: payload_len,
                        payload_crc,
                        flags: 1,
                    },
                )
                .is_some()
            {
                g.dead_records = g.dead_records.saturating_add(1);
            }
        }

        if let Ok(mut cache) = self.cache.lock() {
            cache.put(zonemap.segment_id, Arc::new(zonemap.clone()));
        }
        Ok(())
    }

    /// Remove a retired segment from the catalog (appends a CRC32C-protected tombstone).
    pub fn remove(&self, seg_id: u64) -> Result<bool> {
        let mut rec = [0u8; ZIDX_REC_HEADER_LEN + 4];
        rec[0] = ZIDX_TAG_REMOVE;
        rec[1..9].copy_from_slice(&seg_id.to_le_bytes());
        let rec_crc = crc32c(&rec[..ZIDX_REC_HEADER_LEN]);
        rec[ZIDX_REC_HEADER_LEN..].copy_from_slice(&rec_crc.to_le_bytes());

        let existed = {
            let mut g = self
                .inner
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let had = g.headers.contains_key(&seg_id);
            if !had {
                return Ok(false);
            }
            let orig_len = g.file_len;
            g.file.seek(SeekFrom::Start(orig_len))?;
            if let Err(e) = g.file.write_all(&rec) {
                let _ = g.file.set_len(orig_len);
                let _ = g.file.seek(SeekFrom::Start(orig_len));
                return Err(e.into());
            }
            g.file_len = orig_len + rec.len() as u64;
            g.headers.remove(&seg_id);
            g.dead_records = g.dead_records.saturating_add(1);
            had
        };
        if let Ok(mut cache) = self.cache.lock() {
            cache.remove(seg_id);
        }
        Ok(existed)
    }

    /// Durably fsync `catalog.zidx`.
    pub fn sync(&self) -> Result<()> {
        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.file.sync_data()?;
        Ok(())
    }

    /// Retrieve a full `SegmentZoneMap` by `seg_id`, checking the bounded LRU cache first and
    /// paging directly from `catalog.zidx` at `disk_offset` on a cache miss!
    pub fn get_zonemap(&self, seg_id: u64) -> Result<Option<Arc<SegmentZoneMap>>> {
        if let Ok(mut cache) = self.cache.lock()
            && let Some(hit) = cache.get(seg_id)
        {
            self.hits.fetch_add(1, AtomicOrdering::Relaxed);
            return Ok(Some(hit));
        }

        // Pin the inode via `File::open` BEFORE releasing `self.inner.read()`, so a concurrent
        // `compact()` rename can never cause us to read `hdr.disk_offset` from a newer file!
        let (hdr, mut reader) = {
            let g = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            match g.headers.get(&seg_id).copied() {
                Some(h) => (h, File::open(&self.path)?),
                None => return Ok(None),
            }
        };

        self.misses.fetch_add(1, AtomicOrdering::Relaxed);
        let len = hdr.disk_len as usize;
        if len > MAX_ZONEMAP_RECORD_BYTES {
            return Err(DbError::Corruption(format!(
                "catalog.zidx zonemap {seg_id} length {len} exceeds cap"
            )));
        }
        let mut comp = vec![0u8; len];
        reader.seek(SeekFrom::Start(hdr.disk_offset))?;
        reader.read_exact(&mut comp)?;
        let actual_crc = crc32c(&comp);
        if actual_crc != hdr.payload_crc {
            return Err(DbError::Corruption(format!(
                "catalog.zidx zonemap {seg_id} CRC32C mismatch (expected {:#010x}, got {actual_crc:#010x})",
                hdr.payload_crc
            )));
        }
        let raw = lz4::decompress(&comp)?;
        let zm = Arc::new(SegmentZoneMap::decode(&raw)?);
        if let Ok(mut cache) = self.cache.lock() {
            cache.put(seg_id, zm.clone());
        }
        Ok(Some(zm))
    }

    /// Zero-I/O lookup of a segment's 48-byte hot header in RAM.
    pub fn get_header(&self, seg_id: u64) -> Option<SegmentHotHeader> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.headers.get(&seg_id).copied())
    }

    /// Zero-I/O time-range pruning directly across the 48-byte hot headers in RAM!
    pub fn segments_overlapping_time(&self, min_ts: Option<u64>, max_ts: Option<u64>) -> Vec<u64> {
        let Ok(g) = self.inner.read() else {
            return Vec::new();
        };
        g.headers
            .values()
            .filter(|h| h.overlaps_time_range(min_ts, max_ts))
            .map(|h| h.seg_id)
            .collect()
    }

    /// Total active segments registered in the catalog.
    pub fn segment_count(&self) -> usize {
        self.inner.read().map(|g| g.headers.len()).unwrap_or(0)
    }

    /// Current number of full `SegmentZoneMap`s resident in the bounded LRU cache.
    pub fn cached_zonemap_count(&self) -> usize {
        self.cache.lock().map(|c| c.map.len()).unwrap_or(0)
    }

    /// Configured upper bound on cached full `SegmentZoneMap`s.
    pub fn max_cached_zonemaps(&self) -> usize {
        self.cache.lock().map(|c| c.max_entries).unwrap_or(0)
    }

    /// Total RAM bytes used by the 48-byte hot header table (`segment_count * 48`).
    pub fn header_ram_bytes(&self) -> usize {
        self.segment_count() * std::mem::size_of::<SegmentHotHeader>()
    }

    pub fn cache_hits(&self) -> u64 {
        self.hits.load(AtomicOrdering::Relaxed)
    }

    pub fn cache_misses(&self) -> u64 {
        self.misses.load(AtomicOrdering::Relaxed)
    }

    /// Atomically compact `catalog.zidx` (reclaiming deleted/overwritten zonemap records).
    pub fn compact(&self) -> Result<()> {
        if check_catalog_compact_fault_for_test(&self.path) {
            return Err(DbError::Io(std::io::Error::other(
                "injected catalog.zidx compaction failure",
            )));
        }
        let seq = TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let tmp_path = self.dir.join(format!(
            "catalog.zidx.tmp.{}.{seq}",
            std::process::id()
        ));

        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let mut new_headers = BTreeMap::new();
        let build_res: Result<u64> = (|| {
            let mut out = File::create(&tmp_path)?;
            let mut hdr = [0u8; ZIDX_HEADER_LEN];
            hdr[0..4].copy_from_slice(ZIDX_MAGIC);
            hdr[4..8].copy_from_slice(&ZIDX_VERSION.to_le_bytes());
            out.write_all(&hdr)?;
            let mut out_off = ZIDX_HEADER_LEN as u64;

            let mut reader = File::open(&self.path)?;
            let mut buf = Vec::new();
            for (&seg_id, &h) in &g.headers {
                let len = h.disk_len as usize;
                buf.resize(len, 0);
                reader.seek(SeekFrom::Start(h.disk_offset))?;
                reader.read_exact(&mut buf)?;
                if crc32c(&buf) != h.payload_crc {
                    return Err(DbError::Corruption(format!(
                        "catalog.zidx CRC32C mismatch compacting seg {seg_id}"
                    )));
                }
                let mut rec = Vec::with_capacity(ZIDX_REC_HEADER_LEN + len + 4);
                rec.push(ZIDX_TAG_PUT);
                rec.extend_from_slice(&h.seg_id.to_le_bytes());
                rec.extend_from_slice(&h.min_ts.to_le_bytes());
                rec.extend_from_slice(&h.max_ts.to_le_bytes());
                rec.extend_from_slice(&h.row_count.to_le_bytes());
                rec.extend_from_slice(&h.disk_len.to_le_bytes());
                rec.extend_from_slice(&buf);
                let rcrc = crc32c(&rec);
                rec.extend_from_slice(&rcrc.to_le_bytes());
                out.write_all(&rec)?;

                let mut nh = h;
                nh.disk_offset = out_off + ZIDX_REC_HEADER_LEN as u64;
                new_headers.insert(seg_id, nh);
                out_off += rec.len() as u64;
            }
            out.sync_data()?;
            Ok(out_off)
        })();

        let new_len = match build_res {
            Ok(l) => l,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        };
        if let Err(e) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        let _ = crate::storage::kernel_io::sync_dir(&self.dir);

        let mut reopened = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)?;
        reopened.seek(SeekFrom::End(0))?;
        g.file = reopened;
        g.file_len = new_len;
        g.headers = new_headers;
        g.dead_records = 0;
        Ok(())
    }

    /// Compact `catalog.zidx` if any removed or overwritten historical zonemap records exist,
    /// ensuring retired segment metadata cannot linger on disk after erasure or compaction.
    pub fn compact_if_dead(&self) -> Result<bool> {
        let has_dead = {
            let g = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            g.dead_records > 0
        };
        if has_dead {
            self.compact()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Reconcile `catalog.zidx` against `live_ids`: drop any stale segment headers not in
    /// `live_ids` and atomically rewrite `catalog.zidx` whenever stale or dead records exist.
    pub fn retain_segments(&self, live_ids: &std::collections::HashSet<u64>) -> Result<bool> {
        let mut stale: Vec<u64> = Vec::new();
        let needs_compact = {
            let mut g = self
                .inner
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            for &seg_id in g.headers.keys() {
                if !live_ids.contains(&seg_id) {
                    stale.push(seg_id);
                }
            }
            for &seg_id in &stale {
                g.headers.remove(&seg_id);
                g.dead_records = g.dead_records.saturating_add(1);
            }
            g.dead_records > 0
        };
        if !stale.is_empty()
            && let Ok(mut cache) = self.cache.lock()
        {
            for seg_id in stale {
                cache.remove(seg_id);
            }
        }
        if needs_compact {
            self.compact()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::blake3;
    use crate::model::ids::SpanId;

    #[test]
    fn test_disk_hash_index_insert_compaction_and_restart() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_didx_unit_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);

        let idx: DiskHashIndex<20> = DiskHashIndex::open(&dir, 64 * 1024).unwrap();
        // Insert 6 batches so partitions trigger automatic >4-run compaction!
        let mut expected = Vec::new();
        for batch in 0..6u32 {
            let mut rows = Vec::new();
            for i in 0..400u32 {
                let id = batch * 1000 + i;
                let k = blake3::hash(&id.to_le_bytes());
                let mut v = [0u8; 20];
                v[0..4].copy_from_slice(&id.to_le_bytes());
                v[4..12].copy_from_slice(&((id as u64) * 97).to_le_bytes());
                rows.push((k, v));
                expected.push((k, v));
            }
            idx.insert_batch(&rows).unwrap();
        }

        assert_eq!(idx.disk_entry_count(), expected.len() as u64);
        assert!(idx.cache_bytes_used() <= 64 * 1024);

        // Verify 100% live recovery
        for &(k, v) in &expected {
            assert_eq!(idx.get(&k).unwrap(), Some(v));
        }
        assert!(idx.cache_bytes_used() <= 64 * 1024);

        // Missing key returns None
        let missing = blake3::hash(b"definitely-not-inserted");
        assert_eq!(idx.get(&missing).unwrap(), None);
        assert!(!idx.contains(&missing).unwrap());

        drop(idx);

        // Cold restart recovery!
        let idx2: DiskHashIndex<20> = DiskHashIndex::open(&dir, 32 * 1024).unwrap();
        assert_eq!(idx2.disk_entry_count(), expected.len() as u64);
        for &(k, v) in &expected {
            assert_eq!(idx2.get(&k).unwrap(), Some(v));
        }
        assert!(idx2.cache_bytes_used() <= 32 * 1024);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_disk_hash_index_overwrite_and_crc_tamper_detection() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_didx_tamper_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);

        let idx: DiskHashIndex<20> = DiskHashIndex::open(&dir, 0).unwrap();
        let k = blake3::hash(b"overwrite-me");
        let v1 = [1u8; 20];
        let v2 = [2u8; 20];
        idx.insert_batch(&[(k, v1)]).unwrap();
        assert_eq!(idx.get(&k).unwrap(), Some(v1));
        idx.insert_batch(&[(k, v2)]).unwrap();
        assert_eq!(idx.get(&k).unwrap(), Some(v2));

        let p = partition_for_key(&k);
        assert!(idx.compact_partition(p).unwrap());
        assert_eq!(idx.get(&k).unwrap(), Some(v2));
        assert_eq!(idx.disk_entry_count(), 1);
        drop(idx);

        // Corrupt a data block byte inside the .didx file -> must be caught by CRC32C!
        let mut didx_files: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("didx"))
            .collect();
        assert_eq!(didx_files.len(), 1);
        let fpath = didx_files.pop().unwrap();
        let mut raw = fs::read(&fpath).unwrap();
        raw[DIDX_HEADER_LEN + 5] ^= 0xFF;
        fs::write(&fpath, &raw).unwrap();

        let idx2: DiskHashIndex<20> = DiskHashIndex::open(&dir, 0).unwrap();
        assert!(idx2.get(&k).is_err(), "tampered data block must fail CRC32C");

        let _ = fs::remove_dir_all(&dir);
    }
}
