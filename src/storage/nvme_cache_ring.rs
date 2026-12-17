//! Bounded Coherent NVMe Disk Cache Ring (`NvmeDiskCache`, `CachingObjectStore`, `CacheRingRouter`).
//!
//! Provides a crash-safe, optionally KMS-AEAD-encrypted local NVMe byte-range cache for cold
//! object-store reads paired with deterministic BLAKE3 Rendezvous Hashing (HRW) so stateless
//! compute pods across a cluster converge on coherent cache ownership with `~1/N` key movement
//! during autoscaling events.
//!
//! Safety & Integrity Guarantees:
//! - Raw object keys NEVER enter filesystem paths: `(object_key, offset, len)` is hashed with
//!   BLAKE3 into `<dir>/<h0..2>/<h0..32>.tcache` (100% immune to path traversal).
//! - On-disk envelope: `b"TNC2"` (4B) + `flags` (1B: bit0 = KMS-encrypted) + `key_hash` (32B)
//!   + `object_key_hash` (32B) + `payload_len` (4B LE) + `crc32c` (4B LE over header+payload) + `payload`.
//! - Atomic crash-safe writes via `<dir>/.tmp.<blake3>.<pid>.<seq>` + `rename`.
//! - Any CRC32C mismatch, magic/hash mismatch, or AEAD decryption failure deletes the corrupt
//!   entry and transparently returns a cache miss (`Ok(None)`) — NEVER returning corrupted bytes.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use crate::codec::base64::hex_encode;
use crate::crypto::aead::KeyRing;
use crate::crypto::blake3::Blake3Hasher;
use crate::crypto::crc32c::{crc32c, crc32c_append};
use crate::error::{DbError, Result};
use crate::storage::object_store::{ByteRange, CoalescedGetStats, ObjectStore};

/// Default maximum on-disk NVMe cache size (`4 GiB`).
pub const DEFAULT_NVME_CACHE_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Minimum allowed on-disk NVMe cache budget (`1 MiB`).
pub const MIN_NVME_CACHE_BYTES: u64 = 1024 * 1024;

const CACHE_MAGIC: &[u8; 4] = b"TNC2";
const CACHE_FLAG_KMS_ENCRYPTED: u8 = 1 << 0;
/// 4B magic + 1B flags + 32B key_hash + 32B object_key_hash + 4B payload_len + 4B crc32c = 77 bytes.
const CACHE_HEADER_LEN: usize = 4 + 1 + 32 + 32 + 4 + 4;
const CACHE_FILE_EXT: &str = ".tcache";
const MAX_S3FIFO_FREQ: u8 = 3;

/// Configuration for [`NvmeDiskCache`].
#[derive(Debug, Clone)]
pub struct NvmeCacheConfig {
    /// Root directory on local NVMe storage for cached `.tcache` blocks.
    pub dir: PathBuf,
    /// Maximum total bytes cached on disk (default `4 GiB`, clamped to `>= 1 MiB`).
    pub max_bytes: u64,
    /// Optional KMS AEAD [`KeyRing`] encrypting every cached payload at rest on NVMe.
    pub key_ring: Option<Arc<KeyRing>>,
}

impl NvmeCacheConfig {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            max_bytes: DEFAULT_NVME_CACHE_MAX_BYTES,
            key_ring: None,
        }
    }

    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes.max(MIN_NVME_CACHE_BYTES);
        self
    }

    pub fn with_key_ring(mut self, key_ring: Arc<KeyRing>) -> Self {
        self.key_ring = Some(key_ring);
        self
    }
}

/// Telemetry snapshot for [`NvmeDiskCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NvmeCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub corrupt_rejections: u64,
    pub bytes_cached: u64,
}

#[derive(Debug, Clone)]
struct DiskEntryMeta {
    stem: String,
    key_hash: [u8; 32],
    object_key_hash: [u8; 32],
    disk_bytes: u64,
    /// S3-FIFO / Second-Chance access counter (`0` = cold probation, `1..=3` = hot).
    freq: u8,
    seq: u64,
    /// Monotonic write generation for this stem (never changed by S3-FIFO requeue).
    write_gen: u64,
}

struct NvmeIndexInner {
    entries: HashMap<String, DiskEntryMeta>,
    by_object: HashMap<[u8; 32], Vec<String>>,
    object_gen: HashMap<[u8; 32], u64>,
    queue: VecDeque<(String, u64)>,
    current_bytes: u64,
    next_seq: u64,
    next_write_gen: u64,
}

impl NvmeIndexInner {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            by_object: HashMap::new(),
            object_gen: HashMap::new(),
            queue: VecDeque::new(),
            current_bytes: 0,
            next_seq: 1,
            next_write_gen: 1,
        }
    }

    fn detach_from_object_index(&mut self, obj_hash: &[u8; 32], stem: &str) {
        if let Some(stems) = self.by_object.get_mut(obj_hash) {
            stems.retain(|s| s != stem);
            if stems.is_empty() {
                self.by_object.remove(obj_hash);
            }
        }
    }

    fn attach_to_object_index(&mut self, obj_hash: [u8; 32], stem: &str) {
        let stems = self.by_object.entry(obj_hash).or_default();
        if !stems.iter().any(|s| s == stem) {
            stems.push(stem.to_string());
        }
    }

    fn remove_entry(&mut self, stem: &str) -> Option<DiskEntryMeta> {
        let removed = self.entries.remove(stem)?;
        self.current_bytes = self.current_bytes.saturating_sub(removed.disk_bytes);
        self.detach_from_object_index(&removed.object_key_hash, stem);
        Some(removed)
    }

    fn compact_queue_if_needed(&mut self) {
        if self.queue.len() > self.entries.len().saturating_mul(4).max(256) {
            let mut live: Vec<(String, u64)> = self
                .entries
                .values()
                .map(|e| (e.stem.clone(), e.seq))
                .collect();
            live.sort_unstable_by_key(|(_, seq)| *seq);
            self.queue = live.into_iter().collect();
        }
    }
}

/// Bounded crash-safe NVMe disk-backed range cache with CRC32C verification, optional KMS AEAD
/// encryption at rest, S3-FIFO/second-chance eviction, and restart persistence.
pub struct NvmeDiskCache {
    dir: PathBuf,
    max_bytes: u64,
    key_ring: Option<Arc<KeyRing>>,
    index: Mutex<NvmeIndexInner>,
    tmp_seq: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
    corrupt_rejections: AtomicU64,
    bytes_cached: AtomicU64,
}

impl NvmeDiskCache {
    pub(crate) fn writer_key_ring(&self) -> Option<&KeyRing> {
        self.key_ring.as_deref()
    }

    /// Open or initialize an [`NvmeDiskCache`] in `config.dir`, scanning existing `.tcache` blocks
    /// so restarts retain cached entries while enforcing `max_bytes` and purging leftover `.tmp.*`.
    pub fn open(config: NvmeCacheConfig) -> Result<Self> {
        let max_bytes = config.max_bytes.max(MIN_NVME_CACHE_BYTES);
        let dir = config.dir;
        fs::create_dir_all(&dir)?;

        type DiscoveredCacheEntry = (u128, String, [u8; 32], [u8; 32], u64);
        let mut discovered: Vec<DiscoveredCacheEntry> = Vec::new();
        for entry_res in fs::read_dir(&dir)? {
            let entry = entry_res?;
            let path = entry.path();
            let fname = entry.file_name();
            let fname_str = fname.to_string_lossy();
            if fname_str.starts_with(".tmp.") {
                let _ = fs::remove_file(&path);
                continue;
            }
            if !path.is_dir() || !is_two_hex_dir(&fname_str) {
                continue;
            }
            for sub_res in fs::read_dir(&path)? {
                let sub = sub_res?;
                let sp = sub.path();
                if !sp.is_file() {
                    continue;
                }
                let sname = sub.file_name();
                let sname_str = sname.to_string_lossy();
                let Some(stem) = sname_str.strip_suffix(CACHE_FILE_EXT) else {
                    continue;
                };
                if stem.len() != 32 || !stem.bytes().all(|b| b.is_ascii_hexdigit()) {
                    let _ = fs::remove_file(&sp);
                    continue;
                }
                let Ok(meta) = sub.metadata() else {
                    let _ = fs::remove_file(&sp);
                    continue;
                };
                let disk_bytes = meta.len();
                match inspect_header_on_disk(&sp, disk_bytes) {
                    Some((key_hash, obj_hash)) => {
                        let mtime_ns = meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map_or(0, |d| d.as_nanos());
                        discovered.push((mtime_ns, stem.to_string(), key_hash, obj_hash, disk_bytes));
                    }
                    None => {
                        // Drop corrupt or legacy TNC1 cache files cleanly on startup.
                        let _ = fs::remove_file(&sp);
                    }
                }
            }
        }

        // Oldest mtime first so restart eviction drops coldest entries first.
        discovered.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut idx = NvmeIndexInner::new();
        for (_, stem, key_hash, object_key_hash, disk_bytes) in discovered {
            let seq = idx.next_seq;
            idx.next_seq = seq.wrapping_add(1);
            let write_gen = idx.next_write_gen;
            idx.next_write_gen = write_gen.wrapping_add(1);
            idx.current_bytes = idx.current_bytes.saturating_add(disk_bytes);
            idx.entries.insert(
                stem.clone(),
                DiskEntryMeta {
                    stem: stem.clone(),
                    key_hash,
                    object_key_hash,
                    disk_bytes,
                    freq: 0,
                    seq,
                    write_gen,
                },
            );
            idx.attach_to_object_index(object_key_hash, &stem);
            idx.queue.push_back((stem, seq));
        }

        let mut startup_evicted: Vec<PathBuf> = Vec::new();
        let mut startup_eviction_count = 0u64;
        while idx.current_bytes > max_bytes {
            let Some((cand_stem, cand_seq)) = idx.queue.pop_front() else {
                break;
            };
            let is_live = idx
                .entries
                .get(&cand_stem)
                .is_some_and(|e| e.seq == cand_seq);
            if !is_live {
                continue;
            }
            if idx.remove_entry(&cand_stem).is_some() {
                startup_evicted.push(path_for_stem(&dir, &cand_stem));
                startup_eviction_count += 1;
            }
        }
        let initial_bytes = idx.current_bytes;
        for p in startup_evicted {
            let _ = fs::remove_file(p);
        }

        Ok(Self {
            dir,
            max_bytes,
            key_ring: config.key_ring,
            index: Mutex::new(idx),
            tmp_seq: AtomicU64::new(1),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(startup_eviction_count),
            corrupt_rejections: AtomicU64::new(0),
            bytes_cached: AtomicU64::new(initial_bytes),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Deterministic BLAKE3 two-level cache file path (`<dir>/<h0..2>/<h0..32>.tcache`).
    /// Raw `object_key` bytes NEVER enter the filesystem path.
    pub fn cache_path_for_key(&self, object_key: &str, offset: u64, len: u64) -> PathBuf {
        let key_hash = cache_key_hash(object_key, offset, len);
        let hex = hex_encode(&key_hash);
        path_for_stem(&self.dir, &hex[0..32])
    }

    /// Snapshot current invalidation generation for `object_key` before an uncached remote fetch.
    pub fn object_generation(&self, object_key: &str) -> u64 {
        let obj_hash = object_key_hash(object_key);
        self.index
            .lock()
            .ok()
            .and_then(|g| g.object_gen.get(&obj_hash).copied())
            .unwrap_or(0)
    }

    /// Read and authenticate cached bytes for `(object_key, offset, len)`.
    ///
    /// Returns `Ok(Some(bytes))` on a verified hit, or `Ok(None)` on miss OR corruption
    /// (automatically deleting any corrupt/tampered `.tcache` file).
    pub fn get(&self, object_key: &str, offset: u64, len: u64) -> Result<Option<Vec<u8>>> {
        let clean = object_key.trim_start_matches('/');
        let key_hash = cache_key_hash(clean, offset, len);
        let obj_hash = object_key_hash(clean);
        let hex = hex_encode(&key_hash);
        let stem = &hex[0..32];
        let path = path_for_stem(&self.dir, stem);

        let Some(snap_gen) = self
            .index
            .lock()
            .ok()
            .and_then(|g| {
                g.entries
                    .get(stem)
                    .filter(|e| e.key_hash == key_hash && e.object_key_hash == obj_hash)
                    .map(|e| e.write_gen)
            })
        else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        };

        let raw = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
            Err(_) => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
        };

        match self.decode_and_verify_envelope(&raw, &key_hash, &obj_hash) {
            Ok(plaintext) => {
                let is_indexed = if let Ok(mut g) = self.index.lock() {
                    if let Some(entry) = g.entries.get_mut(stem)
                        && entry.write_gen == snap_gen
                    {
                        entry.freq = entry.freq.saturating_add(1).min(MAX_S3FIFO_FREQ);
                        true
                    } else {
                        // Entry was evicted, invalidated, or overwritten concurrently; never resurrect stale data!
                        false
                    }
                } else {
                    false
                };
                if !is_indexed {
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    return Ok(None);
                }
                self.hits.fetch_add(1, Ordering::Relaxed);
                Ok(Some(plaintext))
            }
            Err(()) => {
                self.corrupt_rejections.fetch_add(1, Ordering::Relaxed);
                self.misses.fetch_add(1, Ordering::Relaxed);
                // Unlink strictly under `self.index.lock()` and ONLY if the same generation is
                // still current so a concurrent fresh `put` for `stem` can NEVER be unlinked!
                if let Ok(mut g) = self.index.lock()
                    && g.entries.get(stem).is_some_and(|e| e.write_gen == snap_gen)
                {
                    let _ = fs::remove_file(&path);
                    g.remove_entry(stem);
                    self.bytes_cached.store(g.current_bytes, Ordering::Relaxed);
                }
                Ok(None)
            }
        }
    }

    /// Insert `data` for `(object_key, offset, len)` using atomic temp-file write + rename.
    /// Returns `Ok(true)` if cached, `Ok(false)` if the entry exceeds `max_bytes`.
    pub fn put(&self, object_key: &str, offset: u64, len: u64, data: &[u8]) -> Result<bool> {
        self.put_if_generation(object_key, offset, len, data, None)
    }

    /// Insert `data` ONLY if `object_generation(object_key)` still equals `expected_gen`,
    /// preventing stale read fills from racing with concurrent `put` / `delete` invalidations.
    pub fn put_if_generation(
        &self,
        object_key: &str,
        offset: u64,
        len: u64,
        data: &[u8],
        expected_gen: Option<u64>,
    ) -> Result<bool> {
        let clean = object_key.trim_start_matches('/');
        let obj_hash = object_key_hash(clean);
        if let Some(exp) = expected_gen
            && self.object_generation(clean) != exp
        {
            return Ok(false);
        }

        let key_hash = cache_key_hash(clean, offset, len);
        let envelope = self.encode_envelope(&key_hash, &obj_hash, data)?;
        let entry_bytes = envelope.len() as u64;
        if entry_bytes > self.max_bytes {
            return Ok(false);
        }

        let hex = hex_encode(&key_hash);
        let stem = &hex[0..32];
        let final_path = path_for_stem(&self.dir, stem);
        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let seq_id = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .dir
            .join(format!(".tmp.{stem}.{}.{seq_id}", std::process::id()));
        if let Err(e) = write_temp_file(&tmp_path, &envelope) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }

        let mut evicted_count = 0u64;
        {
            let mut g = self
                .index
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

            if let Some(exp) = expected_gen {
                let cur = g.object_gen.get(&obj_hash).copied().unwrap_or(0);
                if cur != exp {
                    drop(g);
                    let _ = fs::remove_file(&tmp_path);
                    return Ok(false);
                }
            }

            // Remove previous version of this exact stem before accounting for budget.
            g.remove_entry(stem);

            // S3-FIFO / Second-Chance bounded eviction until `current_bytes + entry_bytes <= max_bytes`.
            // Unlink evicted files STRICTLY under `self.index.lock()` so an older evictor can
            // NEVER race with and delete a freshly inserted file for the same cache stem!
            while g.current_bytes.saturating_add(entry_bytes) > self.max_bytes {
                let Some((cand_stem, cand_seq)) = g.queue.pop_front() else {
                    break;
                };
                let next_seq = g.next_seq;
                let action = match g.entries.get_mut(&cand_stem) {
                    Some(e) if e.seq == cand_seq => {
                        if e.freq > 0 {
                            e.freq -= 1;
                            e.seq = next_seq;
                            Some(next_seq)
                        } else {
                            None
                        }
                    }
                    _ => continue,
                };
                if let Some(requeue_seq) = action {
                    g.next_seq = requeue_seq.wrapping_add(1);
                    g.queue.push_back((cand_stem, requeue_seq));
                } else if g.remove_entry(&cand_stem).is_some() {
                    let _ = fs::remove_file(path_for_stem(&self.dir, &cand_stem));
                    evicted_count += 1;
                }
            }

            if let Err(e) = fs::rename(&tmp_path, &final_path) {
                let _ = fs::remove_file(&tmp_path);
                self.bytes_cached.store(g.current_bytes, Ordering::Relaxed);
                drop(g);
                if evicted_count > 0 {
                    self.evictions.fetch_add(evicted_count, Ordering::Relaxed);
                }
                return Err(e.into());
            }

            let seq = g.next_seq;
            g.next_seq = seq.wrapping_add(1);
            let write_gen = g.next_write_gen;
            g.next_write_gen = write_gen.wrapping_add(1);
            g.current_bytes = g.current_bytes.saturating_add(entry_bytes);
            g.entries.insert(
                stem.to_string(),
                DiskEntryMeta {
                    stem: stem.to_string(),
                    key_hash,
                    object_key_hash: obj_hash,
                    disk_bytes: entry_bytes,
                    freq: 0,
                    seq,
                    write_gen,
                },
            );
            g.attach_to_object_index(obj_hash, stem);
            g.queue.push_back((stem.to_string(), seq));
            g.compact_queue_if_needed();
            self.bytes_cached.store(g.current_bytes, Ordering::Relaxed);
        }

        if evicted_count > 0 {
            self.evictions.fetch_add(evicted_count, Ordering::Relaxed);
        }
        Ok(true)
    }

    /// Remove a single cached range `(object_key, offset, len)` if present.
    pub fn remove(&self, object_key: &str, offset: u64, len: u64) -> Result<bool> {
        let key_hash = cache_key_hash(object_key, offset, len);
        let hex = hex_encode(&key_hash);
        let stem = &hex[0..32];
        let path = path_for_stem(&self.dir, stem);
        let mut g = self
            .index
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let matches_hash = g.entries.get(stem).is_none_or(|e| e.key_hash == key_hash);
        if !matches_hash {
            return Ok(false);
        }
        let removed_in_mem = g.remove_entry(stem).is_some();
        self.bytes_cached.store(g.current_bytes, Ordering::Relaxed);
        let removed_on_disk = match fs::remove_file(&path) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        Ok(removed_in_mem || removed_on_disk)
    }

    /// Invalidate all tracked cached byte ranges for `object_key` and advance its generation fence.
    pub fn invalidate_object(&self, object_key: &str) -> Result<usize> {
        let obj_hash = object_key_hash(object_key);
        let mut g = self
            .index
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let gen_slot = g.object_gen.entry(obj_hash).or_insert(0);
        *gen_slot = gen_slot.wrapping_add(1);
        let stems = g.by_object.remove(&obj_hash).unwrap_or_default();
        let mut count = 0usize;
        for stem in stems {
            if let Some(removed) = g.entries.remove(&stem) {
                g.current_bytes = g.current_bytes.saturating_sub(removed.disk_bytes);
                let _ = fs::remove_file(path_for_stem(&self.dir, &stem));
                count += 1;
            }
        }
        self.bytes_cached.store(g.current_bytes, Ordering::Relaxed);
        Ok(count)
    }

    /// Invalidate every tracked cached byte range whose object key is not in `live`, advancing
    /// the generation fence of each dropped object like [`Self::invalidate_object`]. Entries
    /// reloaded from disk by [`Self::open`] are covered, so a restarted stateless reader can drop
    /// segments retired while it was down (`TRA-203`). Returns the number of entries removed.
    pub fn retain_objects(&self, live: &HashSet<String>) -> Result<usize> {
        let keep: HashSet<[u8; 32]> = live.iter().map(|k| object_key_hash(k.as_str())).collect();
        let mut g = self
            .index
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let doomed: Vec<[u8; 32]> = g
            .by_object
            .keys()
            .filter(|h| !keep.contains(*h))
            .copied()
            .collect();
        let mut count = 0usize;
        for obj_hash in doomed {
            let gen_slot = g.object_gen.entry(obj_hash).or_insert(0);
            *gen_slot = gen_slot.wrapping_add(1);
            let stems = g.by_object.remove(&obj_hash).unwrap_or_default();
            for stem in stems {
                if let Some(removed) = g.entries.remove(&stem) {
                    g.current_bytes = g.current_bytes.saturating_sub(removed.disk_bytes);
                    let _ = fs::remove_file(path_for_stem(&self.dir, &stem));
                    count += 1;
                }
            }
        }
        self.bytes_cached.store(g.current_bytes, Ordering::Relaxed);
        Ok(count)
    }

    /// Purge every cached entry from disk and memory.
    pub fn clear(&self) -> Result<usize> {
        let mut g = self
            .index
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let stems: Vec<String> = g.entries.keys().cloned().collect();
        g.entries.clear();
        g.by_object.clear();
        g.queue.clear();
        g.current_bytes = 0;
        for v in g.object_gen.values_mut() {
            *v = v.wrapping_add(1);
        }
        self.bytes_cached.store(0, Ordering::Relaxed);
        let count = stems.len();
        for s in stems {
            let _ = fs::remove_file(path_for_stem(&self.dir, &s));
        }
        Ok(count)
    }

    /// Number of currently tracked cached entries.
    pub fn entry_count(&self) -> usize {
        self.index.lock().map(|g| g.entries.len()).unwrap_or(0)
    }

    /// Snapshot cache hits, misses, evictions, corruption rejections, and cached disk bytes.
    pub fn stats(&self) -> NvmeCacheStats {
        NvmeCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            corrupt_rejections: self.corrupt_rejections.load(Ordering::Relaxed),
            bytes_cached: self.bytes_cached.load(Ordering::Relaxed),
        }
    }

    fn encode_envelope(
        &self,
        key_hash: &[u8; 32],
        obj_hash: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let (flags, stored_payload): (u8, std::borrow::Cow<'_, [u8]>) = match &self.key_ring {
            Some(kr) => {
                let sealed = kr.encrypt(key_hash, plaintext)?;
                (CACHE_FLAG_KMS_ENCRYPTED, std::borrow::Cow::Owned(sealed))
            }
            None => (0u8, std::borrow::Cow::Borrowed(plaintext)),
        };
        let payload_len = u32::try_from(stored_payload.len()).map_err(|_| {
            DbError::InvalidArgument("NVMe cache entry exceeds u32::MAX payload length".into())
        })?;

        let mut buf = Vec::with_capacity(CACHE_HEADER_LEN + stored_payload.len());
        buf.extend_from_slice(CACHE_MAGIC);
        buf.push(flags);
        buf.extend_from_slice(key_hash);
        buf.extend_from_slice(obj_hash);
        buf.extend_from_slice(&payload_len.to_le_bytes());
        let checksum = crc32c_append(crc32c(&buf), &stored_payload);
        buf.extend_from_slice(&checksum.to_le_bytes());
        buf.extend_from_slice(&stored_payload);
        Ok(buf)
    }

    fn decode_and_verify_envelope(
        &self,
        raw: &[u8],
        expected_key_hash: &[u8; 32],
        expected_obj_hash: &[u8; 32],
    ) -> std::result::Result<Vec<u8>, ()> {
        if raw.len() < CACHE_HEADER_LEN {
            return Err(());
        }
        if &raw[0..4] != CACHE_MAGIC {
            return Err(());
        }
        let flags = raw[4];
        if (flags & !CACHE_FLAG_KMS_ENCRYPTED) != 0 {
            return Err(());
        }
        let stored_hash = &raw[5..37];
        if stored_hash != expected_key_hash {
            return Err(());
        }
        let stored_obj_hash = &raw[37..69];
        if stored_obj_hash != expected_obj_hash {
            return Err(());
        }
        let payload_len = u32::from_le_bytes(raw[69..73].try_into().unwrap()) as usize;
        if raw.len() != CACHE_HEADER_LEN + payload_len {
            return Err(());
        }
        let stored_crc = u32::from_le_bytes(raw[73..77].try_into().unwrap());
        let payload = &raw[CACHE_HEADER_LEN..];
        let actual_crc = crc32c_append(crc32c(&raw[0..73]), payload);
        if actual_crc != stored_crc {
            return Err(());
        }
        let is_encrypted = (flags & CACHE_FLAG_KMS_ENCRYPTED) != 0;
        match (&self.key_ring, is_encrypted) {
            (Some(kr), true) => kr.decrypt(expected_key_hash, payload).map_err(|_| ()),
            (None, false) => Ok(payload.to_vec()),
            // Fail closed on plaintext downgrade (key_ring active) OR encrypted block without key_ring!
            (Some(_), false) | (None, true) => Err(()),
        }
    }
}

/// Transparent NVMe-cached [`ObjectStore`] decorator over any cold object store (GCS / S3 / LocalFS).
///
/// Caches `get_range` and per-range misses in `get_ranges_coalesced_with_stats`, fetching ONLY
/// uncached ranges from `inner`, while delegating `put`/`put_if_none_match`/`delete`/`list`/`exists`
/// to `inner` and invalidating cached entries on writes/deletes.
pub struct CachingObjectStore {
    inner: Arc<dyn ObjectStore>,
    cache: Arc<NvmeDiskCache>,
}

impl CachingObjectStore {
    pub fn new(inner: Arc<dyn ObjectStore>, cache: Arc<NvmeDiskCache>) -> Self {
        Self { inner, cache }
    }

    pub fn cache(&self) -> &Arc<NvmeDiskCache> {
        &self.cache
    }

    pub fn inner_store(&self) -> &Arc<dyn ObjectStore> {
        &self.inner
    }
}

impl ObjectStore for CachingObjectStore {
    fn uri_root(&self) -> Result<Option<String>> {
        self.inner.uri_root()
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)?;
        let _ = self.cache.invalidate_object(key);
        Ok(())
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        let created = self.inner.put_if_none_match(key, data)?;
        if created {
            let _ = self.cache.invalidate_object(key);
        }
        Ok(created)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
    }

    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        self.inner.last_modified_secs(key)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        if end_inclusive < start {
            return self.inner.get_range(key, start, end_inclusive);
        }
        let Some(len) = end_inclusive.checked_sub(start).and_then(|d| d.checked_add(1)) else {
            return self.inner.get_range(key, start, end_inclusive);
        };
        if let Ok(Some(hit)) = self.cache.get(key, start, len) {
            return Ok(hit);
        }
        let gen_before = self.cache.object_generation(key);
        let data = self.inner.get_range(key, start, end_inclusive)?;
        let _ = self
            .cache
            .put_if_generation(key, start, len, &data, Some(gen_before));
        Ok(data)
    }

    fn get_ranges_coalesced_with_stats(
        &self,
        key: &str,
        ranges: &[ByteRange],
        max_gap_bytes: u64,
        max_merged_bytes: u64,
    ) -> Result<(Vec<Vec<u8>>, CoalescedGetStats)> {
        if ranges.is_empty() {
            return Ok((Vec::new(), CoalescedGetStats::default()));
        }
        let mut results = vec![Vec::new(); ranges.len()];
        let mut requested_bytes = 0u64;
        let mut missing: Vec<(usize, ByteRange)> = Vec::new();

        for (idx, r) in ranges.iter().enumerate() {
            requested_bytes = requested_bytes.saturating_add(r.len);
            if r.len == 0 {
                continue;
            }
            if let Ok(Some(hit)) = self.cache.get(key, r.offset, r.len) {
                results[idx] = hit;
            } else {
                missing.push((idx, *r));
            }
        }

        if missing.is_empty() {
            return Ok((
                results,
                CoalescedGetStats {
                    original_range_requests: ranges.len(),
                    coalesced_get_calls: 0,
                    requested_bytes,
                    fetched_bytes: 0,
                },
            ));
        }

        let gen_before = self.cache.object_generation(key);
        let missing_ranges: Vec<ByteRange> = missing.iter().map(|(_, r)| *r).collect();
        let (fetched, inner_stats) = self.inner.get_ranges_coalesced_with_stats(
            key,
            &missing_ranges,
            max_gap_bytes,
            max_merged_bytes,
        )?;

        for ((orig_idx, r), chunk) in missing.into_iter().zip(fetched) {
            let _ = self
                .cache
                .put_if_generation(key, r.offset, r.len, &chunk, Some(gen_before));
            results[orig_idx] = chunk;
        }

        Ok((
            results,
            CoalescedGetStats {
                original_range_requests: ranges.len(),
                coalesced_get_calls: inner_stats.coalesced_get_calls,
                requested_bytes,
                fetched_bytes: inner_stats.fetched_bytes,
            },
        ))
    }

    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)?;
        let _ = self.cache.invalidate_object(key);
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }

    fn invalidate_cached(&self, key: &str) {
        let _ = self.cache.invalidate_object(key);
        self.inner.invalidate_cached(key);
    }

    fn retain_cached_objects(&self, live: &HashSet<String>) {
        let _ = self.cache.retain_objects(live);
        self.inner.retain_cached_objects(live);
    }
}

/// Deterministic **BLAKE3 Rendezvous Hashing (HRW — Highest Random Weight)** router across a
/// dynamic set of stateless compute peer node IDs.
///
/// Guarantees minimal key redistribution (`~1/N`) when compute pods scale up or down so distributed
/// local NVMe caches stay coherent across a Kubernetes cluster without a centralized directory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CacheRingRouter {
    peers: Vec<String>,
}

impl CacheRingRouter {
    pub fn new(peers: Vec<String>) -> Self {
        let mut clean: Vec<String> = peers
            .into_iter()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        clean.sort();
        clean.dedup();
        Self { peers: clean }
    }

    pub fn peers(&self) -> &[String] {
        &self.peers
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    pub fn add_peer(&mut self, peer: impl Into<String>) {
        let p = peer.into().trim().to_string();
        if p.is_empty() {
            return;
        }
        if let Err(pos) = self.peers.binary_search(&p) {
            self.peers.insert(pos, p);
        }
    }

    pub fn remove_peer(&mut self, peer: &str) -> bool {
        let p = peer.trim();
        if let Ok(pos) = self.peers.binary_search_by(|cand| cand.as_str().cmp(p)) {
            self.peers.remove(pos);
            true
        } else {
            false
        }
    }

    /// Return the deterministic primary cache-owning peer for `object_key` via BLAKE3 HRW.
    pub fn owner_for_key(&self, object_key: &str) -> Option<&str> {
        self.peers
            .iter()
            .max_by(|a, b| {
                hrw_score(a, object_key)
                    .cmp(&hrw_score(b, object_key))
                    .then_with(|| a.cmp(b))
            })
            .map(String::as_str)
    }

    /// Return up to `replication_factor` deterministic cache-owning peers ranked highest-weight first.
    pub fn owners_for_key(&self, object_key: &str, replication_factor: usize) -> Vec<&str> {
        if replication_factor == 0 || self.peers.is_empty() {
            return Vec::new();
        }
        let mut scored: Vec<([u8; 32], &str)> = self
            .peers
            .iter()
            .map(|p| (hrw_score(p, object_key), p.as_str()))
            .collect();
        scored.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(a.1)));
        scored
            .into_iter()
            .take(replication_factor.min(self.peers.len()))
            .map(|(_, peer)| peer)
            .collect()
    }
}

fn object_key_hash(object_key: &str) -> [u8; 32] {
    let clean = object_key.trim_start_matches('/');
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-nvme-cache-obj-v2:");
    h.update(&(clean.len() as u64).to_le_bytes());
    h.update(clean.as_bytes());
    h.finalize()
}

fn cache_key_hash(object_key: &str, offset: u64, len: u64) -> [u8; 32] {
    let clean = object_key.trim_start_matches('/');
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-nvme-cache-v1:");
    h.update(&(clean.len() as u64).to_le_bytes());
    h.update(clean.as_bytes());
    h.update(&offset.to_le_bytes());
    h.update(&len.to_le_bytes());
    h.finalize()
}

fn hrw_score(peer: &str, object_key: &str) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-cache-ring-hrw-v1:");
    h.update(&(peer.len() as u64).to_le_bytes());
    h.update(peer.as_bytes());
    h.update(&(object_key.len() as u64).to_le_bytes());
    h.update(object_key.as_bytes());
    h.finalize()
}

fn path_for_stem(root: &Path, stem: &str) -> PathBuf {
    root.join(&stem[0..2]).join(format!("{stem}{CACHE_FILE_EXT}"))
}

fn is_two_hex_dir(name: &str) -> bool {
    name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

fn inspect_header_on_disk(path: &Path, file_len: u64) -> Option<([u8; 32], [u8; 32])> {
    if file_len < CACHE_HEADER_LEN as u64 {
        return None;
    }
    let mut f = File::open(path).ok()?;
    let mut hdr = [0u8; CACHE_HEADER_LEN];
    f.read_exact(&mut hdr).ok()?;
    if &hdr[0..4] != CACHE_MAGIC {
        return None;
    }
    let flags = hdr[4];
    if (flags & !CACHE_FLAG_KMS_ENCRYPTED) != 0 {
        return None;
    }
    let payload_len = u32::from_le_bytes(hdr[69..73].try_into().unwrap()) as u64;
    if file_len != (CACHE_HEADER_LEN as u64) + payload_len {
        return None;
    }
    let mut key_hash = [0u8; 32];
    key_hash.copy_from_slice(&hdr[5..37]);
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&hdr[37..69]);
    Some((key_hash, obj_hash))
}

fn write_temp_file(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = File::create(path)?;
    f.write_all(data)?;
    f.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aead::generate_random_key;
    use crate::model::ids::SpanId;
    use crate::storage::object_store::{
        InMemoryObjectStore, DEFAULT_COALESCE_MAX_GAP_BYTES, DEFAULT_COALESCE_MAX_MERGED_BYTES,
    };
    use std::sync::atomic::AtomicUsize;

    fn temp_cache_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tdb_nvme_cache_{tag}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_nvme_cache_roundtrip_path_traversal_immune_and_restart_persistence() {
        let dir = temp_cache_dir("roundtrip");
        let cfg = NvmeCacheConfig::new(&dir).with_max_bytes(4 * 1024 * 1024);
        let cache = NvmeDiskCache::open(cfg.clone()).unwrap();

        // Adversarial object key with path traversal must NEVER escape `dir`.
        let key = "../../etc/passwd\0/../shard_0/seg_0001.tseg";
        let payload = b"columnar-block-payload-alpha-0123456789".to_vec();
        let disk_path = cache.cache_path_for_key(key, 4096, payload.len() as u64);
        assert!(disk_path.starts_with(&dir));
        assert!(!disk_path.to_string_lossy().contains("etc"));
        assert!(!disk_path.to_string_lossy().contains(".."));

        assert_eq!(cache.get(key, 4096, payload.len() as u64).unwrap(), None);
        assert_eq!(cache.stats().misses, 1);

        assert!(cache.put(key, 4096, payload.len() as u64, &payload).unwrap());
        assert!(disk_path.exists());
        assert_eq!(
            cache.get(key, 4096, payload.len() as u64).unwrap(),
            Some(payload.clone())
        );
        assert_eq!(cache.stats().hits, 1);
        assert!(cache.stats().bytes_cached > payload.len() as u64);
        drop(cache);

        // Reopen cache from the same NVMe directory: entry persists across restart!
        let reopened = NvmeDiskCache::open(cfg).unwrap();
        assert_eq!(reopened.entry_count(), 1);
        assert!(reopened.stats().bytes_cached > payload.len() as u64);
        assert_eq!(
            reopened.get(key, 4096, payload.len() as u64).unwrap(),
            Some(payload)
        );
        assert_eq!(reopened.stats().hits, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_nvme_cache_kms_aead_roundtrip_and_bitflip_corruption_eviction() {
        let dir = temp_cache_dir("kms_corrupt");
        let k1 = generate_random_key().unwrap();
        let kr = Arc::new(KeyRing::new(1, k1));
        let cfg = NvmeCacheConfig::new(&dir)
            .with_max_bytes(4 * 1024 * 1024)
            .with_key_ring(Arc::clone(&kr));
        let cache = NvmeDiskCache::open(cfg.clone()).unwrap();

        let key = "tenant_a/segments/seg_00000042.tseg";
        let secret = b"TOP-SECRET-AGENT-PROMPT-AND-TOOL-OUTPUTS-9999".to_vec();
        assert!(cache.put(key, 128, secret.len() as u64, &secret).unwrap());

        // Verify ciphertext on disk does NOT leak plaintext!
        let file_path = cache.cache_path_for_key(key, 128, secret.len() as u64);
        let raw_on_disk = fs::read(&file_path).unwrap();
        assert_eq!(&raw_on_disk[0..4], b"TNC2");
        assert_eq!(raw_on_disk[4] & CACHE_FLAG_KMS_ENCRYPTED, CACHE_FLAG_KMS_ENCRYPTED);
        assert!(
            !raw_on_disk
                .windows(secret.len())
                .any(|w| w == secret.as_slice()),
            "KMS-encrypted NVMe cache file must NEVER contain plaintext bytes"
        );

        // Authenticated decrypt succeeds cleanly.
        assert_eq!(
            cache.get(key, 128, secret.len() as u64).unwrap(),
            Some(secret.clone())
        );

        // Flip 1 bit in payload -> CRC32C/AEAD corruption must auto-evict file & return Ok(None)!
        let mut tampered = raw_on_disk.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        fs::write(&file_path, &tampered).unwrap();

        assert_eq!(cache.get(key, 128, secret.len() as u64).unwrap(), None);
        assert!(!file_path.exists(), "corrupt .tcache file must be deleted");
        assert_eq!(cache.stats().corrupt_rejections, 1);

        // Also test valid CRC32C over tampered AEAD ciphertext (wrong key / AEAD tag mismatch):
        assert!(cache.put(key, 256, secret.len() as u64, &secret).unwrap());
        let file_path2 = cache.cache_path_for_key(key, 256, secret.len() as u64);
        let mut raw2 = fs::read(&file_path2).unwrap();
        let last2 = raw2.len() - 1;
        raw2[last2] ^= 0x80;
        let recomputed_crc = crc32c_append(
            crc32c(&raw2[0..CACHE_HEADER_LEN - 4]),
            &raw2[CACHE_HEADER_LEN..],
        );
        raw2[CACHE_HEADER_LEN - 4..CACHE_HEADER_LEN].copy_from_slice(&recomputed_crc.to_le_bytes());
        fs::write(&file_path2, &raw2).unwrap();

        assert_eq!(cache.get(key, 256, secret.len() as u64).unwrap(), None);
        assert!(
            !file_path2.exists(),
            "AEAD-tampered .tcache file with forged CRC must still fail closed and delete!"
        );
        assert_eq!(cache.stats().corrupt_rejections, 2);

        // Plaintext downgrade rejection when KMS KeyRing is configured:
        assert!(cache.put(key, 512, secret.len() as u64, &secret).unwrap());
        drop(cache);
        let wrong_kr = Arc::new(KeyRing::new(1, generate_random_key().unwrap()));
        let wrong_cache = NvmeDiskCache::open(
            NvmeCacheConfig::new(&dir)
                .with_max_bytes(4 * 1024 * 1024)
                .with_key_ring(wrong_kr),
        )
        .unwrap();
        assert_eq!(wrong_cache.get(key, 512, secret.len() as u64).unwrap(), None);
        assert_eq!(wrong_cache.stats().corrupt_rejections, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_nvme_cache_max_bytes_eviction_and_restart_budget_enforcement() {
        let dir = temp_cache_dir("eviction");
        // Minimum budget is 1 MiB. Insert 4 blocks of 350 KiB each (~1.4 MiB total).
        let max_bytes = MIN_NVME_CACHE_BYTES; // 1 MiB
        let cache =
            NvmeDiskCache::open(NvmeCacheConfig::new(&dir).with_max_bytes(max_bytes)).unwrap();

        let block_len = 350 * 1024usize;
        for i in 0..4u64 {
            let data = vec![(i as u8).wrapping_add(11); block_len];
            assert!(cache.put("seg/evict.tseg", i * 400_000, block_len as u64, &data).unwrap());
            assert!(
                cache.stats().bytes_cached <= max_bytes,
                "bytes_cached={} exceeded max_bytes={max_bytes} after insert {i}",
                cache.stats().bytes_cached
            );
        }
        assert!(
            cache.stats().evictions >= 2,
            "expected >= 2 evictions for 4x350KiB in 1MiB budget, got {}",
            cache.stats().evictions
        );
        // Oldest entry (0) must have been evicted; newest (3) must still be cached!
        assert_eq!(cache.get("seg/evict.tseg", 0, block_len as u64).unwrap(), None);
        assert!(
            cache
                .get("seg/evict.tseg", 3 * 400_000, block_len as u64)
                .unwrap()
                .is_some()
        );
        drop(cache);

        // Restart with larger budget (2 MiB), write 4x350KiB (~1.4 MiB), then reopen with 1 MiB
        // budget -> startup scan MUST enforce <= 1 MiB immediately!
        let dir2 = temp_cache_dir("eviction_restart");
        let cache2 = NvmeDiskCache::open(
            NvmeCacheConfig::new(&dir2).with_max_bytes(2 * MIN_NVME_CACHE_BYTES),
        )
        .unwrap();
        for i in 0..4u64 {
            let data = vec![(i as u8).wrapping_add(1); block_len];
            assert!(cache2.put("seg/shrink.tseg", i * 400_000, block_len as u64, &data).unwrap());
        }
        assert!(cache2.stats().bytes_cached > MIN_NVME_CACHE_BYTES);
        drop(cache2);

        let shrunk =
            NvmeDiskCache::open(NvmeCacheConfig::new(&dir2).with_max_bytes(MIN_NVME_CACHE_BYTES))
                .unwrap();
        assert!(
            shrunk.stats().bytes_cached <= MIN_NVME_CACHE_BYTES,
            "reopened cache must trim pre-existing files to <= max_bytes"
        );
        assert!(shrunk.stats().evictions >= 2);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn test_caching_object_store_coalesced_partial_hit_and_invalidation() {
        struct CountingStore {
            inner: InMemoryObjectStore,
            range_gets: AtomicUsize,
        }
        impl ObjectStore for CountingStore {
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
                self.range_gets.fetch_add(1, Ordering::SeqCst);
                self.inner.get_range(key, start, end_inclusive)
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

        let dir = temp_cache_dir("caching_store");
        let inner = Arc::new(CountingStore {
            inner: InMemoryObjectStore::new(),
            range_gets: AtomicUsize::new(0),
        });
        let payload: Vec<u8> = (0..512_000u32)
            .map(|i| (i.wrapping_mul(29) & 0xFF) as u8)
            .collect();
        inner.put("shard_0/seg_0001.tseg", &payload).unwrap();

        let cache = Arc::new(NvmeDiskCache::open(NvmeCacheConfig::new(&dir)).unwrap());
        let store = CachingObjectStore::new(inner.clone(), cache.clone());

        // Warm 2 ranges via single `get_range` calls.
        let r0 = store.get_range("shard_0/seg_0001.tseg", 0, 1023).unwrap();
        let r1 = store
            .get_range("shard_0/seg_0001.tseg", 256_000, 256_511)
            .unwrap();
        assert_eq!(r0.as_slice(), &payload[0..1024]);
        assert_eq!(r1.as_slice(), &payload[256_000..256_512]);
        assert_eq!(inner.range_gets.load(Ordering::SeqCst), 2);

        // Request 4 ranges: 2 ALREADY cached + 2 missing (adjacent so they coalesce into 1 GET!).
        let ranges = vec![
            ByteRange::new(0, 1024),       // hit
            ByteRange::new(400_000, 256),  // miss
            ByteRange::new(256_000, 512),  // hit
            ByteRange::new(401_000, 512),  // miss (within 128KiB of 400_000 -> coalesces!)
        ];
        let (chunks, stats) = store
            .get_ranges_coalesced_with_stats(
                "shard_0/seg_0001.tseg",
                &ranges,
                DEFAULT_COALESCE_MAX_GAP_BYTES,
                DEFAULT_COALESCE_MAX_MERGED_BYTES,
            )
            .unwrap();
        assert_eq!(stats.original_range_requests, 4);
        assert_eq!(
            stats.coalesced_get_calls, 1,
            "only the 2 missing ranges should be fetched (coalesced into 1 GET)"
        );
        assert_eq!(inner.range_gets.load(Ordering::SeqCst), 3);
        for (i, r) in ranges.iter().enumerate() {
            assert_eq!(
                chunks[i].as_slice(),
                &payload[r.offset as usize..(r.offset + r.len) as usize]
            );
        }

        // Second identical coalesced call -> 4/4 NVMe hits, ZERO remote GETs!
        let (chunks2, stats2) = store
            .get_ranges_coalesced_with_stats(
                "shard_0/seg_0001.tseg",
                &ranges,
                DEFAULT_COALESCE_MAX_GAP_BYTES,
                DEFAULT_COALESCE_MAX_MERGED_BYTES,
            )
            .unwrap();
        assert_eq!(chunks2, chunks);
        assert_eq!(stats2.coalesced_get_calls, 0);
        assert_eq!(stats2.fetched_bytes, 0);
        assert_eq!(inner.range_gets.load(Ordering::SeqCst), 3);

        // Overwrite via `put` MUST invalidate all cached ranges for that object!
        let updated = vec![0xABu8; 512_000];
        store.put("shard_0/seg_0001.tseg", &updated).unwrap();
        let fresh = store.get_range("shard_0/seg_0001.tseg", 0, 1023).unwrap();
        assert_eq!(fresh, vec![0xABu8; 1024]);
        assert_eq!(inner.range_gets.load(Ordering::SeqCst), 4);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cache_ring_router_rendezvous_distribution_and_minimal_disruption() {
        let peers_4 = vec![
            "pod-a".to_string(),
            "pod-b".to_string(),
            "pod-c".to_string(),
            "pod-d".to_string(),
        ];
        let router_4 = CacheRingRouter::new(peers_4.clone());
        let mut peers_5 = peers_4.clone();
        peers_5.push("pod-e".to_string());
        let router_5 = CacheRingRouter::new(peers_5);

        let total_keys = 2_000usize;
        let mut counts_4: HashMap<&str, usize> = HashMap::new();
        let mut moved = 0usize;

        for i in 0..total_keys {
            let key = format!("prod/shard_{}/segments/seg_{i:08}.tseg", i % 16);
            let owner4 = router_4.owner_for_key(&key).unwrap();
            let owner5 = router_5.owner_for_key(&key).unwrap();
            *counts_4.entry(owner4).or_insert(0) += 1;
            if owner4 != owner5 {
                moved += 1;
                // Under HRW, adding pod-e may ONLY move keys to pod-e, never between existing pods!
                assert_eq!(owner5, "pod-e");
            }

            // Replication factor returns distinct ranked owners starting with `owner_for_key`.
            let top2 = router_4.owners_for_key(&key, 2);
            assert_eq!(top2.len(), 2);
            assert_eq!(top2[0], owner4);
            assert_ne!(top2[0], top2[1]);
        }

        // Balanced distribution across 4 pods (each gets ~500 ± 150 out of 2,000 keys).
        assert_eq!(counts_4.len(), 4);
        for (&pod, &cnt) in &counts_4 {
            assert!(
                (350..=650).contains(&cnt),
                "uneven HRW distribution for {pod}: {cnt}/{total_keys}"
            );
        }

        // Minimal disruption when scaling 4 -> 5 pods: expected ~20% (`1/5`), strictly < 30%!
        let moved_pct = (moved as f64 * 100.0) / (total_keys as f64);
        assert!(
            moved_pct < 30.0 && moved_pct > 10.0,
            "expected ~20% key movement on 4->5 scale-out, observed {moved_pct:.2}% ({moved}/{total_keys})"
        );

        // Order-independence: shuffled peer list yields identical owner mapping.
        let router_shuffled = CacheRingRouter::new(vec![
            "pod-d".to_string(),
            "pod-b".to_string(),
            "pod-a".to_string(),
            "pod-c".to_string(),
        ]);
        for i in 0..100 {
            let k = format!("seg_{i}.tseg");
            assert_eq!(router_4.owner_for_key(&k), router_shuffled.owner_for_key(&k));
        }

        // Empty router edge cases.
        let empty = CacheRingRouter::new(Vec::new());
        assert_eq!(empty.owner_for_key("any"), None);
        assert!(empty.owners_for_key("any", 3).is_empty());
    }
}
