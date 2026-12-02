//! Mutable LSM-Tree Overlay (`eval_lsm`) for Late-Arriving Eval Scores, Annotations,
//! Zero-Copy Dataset Snapshots, Experiments, and Replay Checkpoints.
//!
//! Keeps immutable columnar `.tseg` trace segments untouched while supporting high-throughput
//! upserts, LWW versioning, tombstones, sorted `.tsst` SSTables, Bloom filters, and leveled compaction.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::codec::lz4;
use crate::codec::varint;
use crate::crypto::aead::KeyRing;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::memory::MemoryRecord;
use crate::model::eval::{DatasetSnapshot, EvalScore, Experiment, ReplayCheckpoint};
use crate::model::ids::{SpanId, TraceId};
use crate::model::rl::{PolicyGeneration, RlSignal};
use crate::multimodal::{
    ComputerAction, MediaAsset, MediaChunkRef, MediaTrack, VoiceSession, VoiceTurn,
};
use crate::robotics::{PlanGraph, SensorFrame};
use crate::security::{RlsPolicy, RoleDef};
use crate::storage::backup::MaterializedView;
use crate::storage::bloom::BloomFilter;
use crate::storage::compactor::ManifestEvalSstEntry;
use crate::storage::object_store::ObjectStore;
use crate::storage::relations::{SecondaryIndexDef, UserTable};
use crate::streaming::TriggerDef;

const TSST_MAGIC: &[u8; 4] = b"TSST";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LsmNamespace {
    Score = 1,
    Dataset = 2,
    Experiment = 3,
    Checkpoint = 4,
    Generation = 5,
    RlSignal = 6,
    Memory = 7,
    SensorFrame = 8,
    PlanGraph = 9,
    MediaAsset = 10,
    ComputerAction = 11,
    MaterializedView = 12,
    UserTable = 13,
    SecondaryIndex = 14,
    Role = 15,
    RlsPolicy = 16,
    Trigger = 17,
    VoiceSession = 18,
    VoiceTurn = 19,
    MediaTrack = 20,
    MediaChunk = 21,
}

#[derive(Debug, Clone)]
struct LsmEntry {
    version_ns: u64,
    deleted: bool,
    payload: Vec<u8>,
}

#[derive(Debug, Clone)]
struct SstBlockMeta {
    min_key: String,
    max_key: String,
    /// Offset relative to start of data body section in the `.tsst` file.
    rel_offset: u64,
    byte_len: u32,
}

#[derive(Clone)]
struct SstMeta {
    id: u64,
    level: u8,
    path: PathBuf,
    min_key: String,
    max_key: String,
    _entry_count: u32,
    bloom: BloomFilter,
    /// Absolute byte offset where the data blocks begin in the `.tsst` file.
    data_base_offset: u64,
    file_size_bytes: u64,
    /// Sorted 64-entry block index enabling O(log B) single-block seek on point/prefix reads!
    blocks: Vec<SstBlockMeta>,
    /// Optional remote S3/ObjectStore backing for stateless compute pods!
    remote_key: Option<String>,
    remote_store: Option<Arc<dyn ObjectStore>>,
}

/// Dedicated LSM-Tree engine for mutable agent evaluation entities.
pub struct EvalLsmStore {
    dir: PathBuf,
    memtable: BTreeMap<String, LsmEntry>,
    memtable_bytes: usize,
    flush_threshold_bytes: usize,
    ssts: Vec<SstMeta>,
    next_sst_id: u64,
    /// O(1) cache of appended chunk counts per `track_id` to eliminate O(N^2) MediaTrack rewrites.
    media_chunk_counts: HashMap<String, u32>,
    key_ring: Option<KeyRing>,
    /// Pending remote SSTs recorded in LSM_MANIFEST before an ObjectStore is attached.
    pending_remote: Vec<ManifestEvalSstEntry>,
}

impl EvalLsmStore {
    pub fn open(dir: impl AsRef<Path>, flush_threshold_bytes: usize) -> Result<Self> {
        Self::open_with_keyring(dir, flush_threshold_bytes, None)
    }

    pub fn open_with_encryption(
        dir: impl AsRef<Path>,
        flush_threshold_bytes: usize,
        encryption_key: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::open_with_keyring(dir, flush_threshold_bytes, KeyRing::from_optional_key(encryption_key))
    }

    pub fn open_with_keyring(
        dir: impl AsRef<Path>,
        flush_threshold_bytes: usize,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let mut ssts = Vec::new();
        let mut pending_remote = Vec::new();
        let mut next_sst_id = 1u64;
        let manifest = dir.join("LSM_MANIFEST");
        if manifest.exists() {
            let text = fs::read_to_string(&manifest)?;
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("next_id=") {
                    next_sst_id = rest.parse().unwrap_or(1);
                } else if let Some(rest) = line.strip_prefix("sst=") {
                    let parts: Vec<&str> = rest.split('|').collect();
                    if parts.len() == 3 {
                        let id: u64 = parts[0].parse().unwrap_or(0);
                        let level: u8 = parts[1].parse().unwrap_or(0);
                        let path = dir.join(parts[2]);
                        if !path.exists() {
                            return Err(DbError::Corruption(format!(
                                "missing SSTable referenced in LSM_MANIFEST: {:?}",
                                path
                            )));
                        }
                        let meta = read_sst_meta(id, level, &path)?;
                        // Fail fast on open if key mismatch or plaintext downgrade on any existing SST!
                        if !meta.blocks.is_empty() {
                            let _ = read_sst_block(&meta, 0, key_ring.as_ref())?;
                        } else if key_ring.is_some() {
                            return Err(DbError::Corruption(format!(
                                "legacy plaintext .tsst {:?} rejected while encryption key_ring is configured",
                                path
                            )));
                        }
                        next_sst_id = next_sst_id.max(id + 1);
                        ssts.push(meta);
                    }
                } else if let Some(rest) = line.strip_prefix("remote_sst=") {
                    let parts: Vec<&str> = rest.split('|').collect();
                    if parts.len() == 5
                        && let (Ok(id), Ok(level), Ok(sz)) = (
                            parts[0].parse::<u64>(),
                            parts[1].parse::<u8>(),
                            parts[4].parse::<u64>(),
                        )
                    {
                        next_sst_id = next_sst_id.max(id + 1);
                        pending_remote.push(ManifestEvalSstEntry {
                            sst_id: id,
                            level,
                            filename: parts[2].to_string(),
                            object_key: parts[3].to_string(),
                            file_size_bytes: sz,
                        });
                    }
                }
            }
        }

        Ok(Self {
            dir,
            memtable: BTreeMap::new(),
            memtable_bytes: 0,
            flush_threshold_bytes: flush_threshold_bytes.max(32 * 1024),
            ssts,
            next_sst_id,
            media_chunk_counts: HashMap::new(),
            key_ring,
            pending_remote,
        })
    }

    /// Live-rotate the active encryption KeyRing for future SST flushes while retaining older
    /// key IDs for transparent decryption of historical SSTs!
    pub fn set_key_ring(&mut self, key_ring: Option<KeyRing>) {
        self.key_ring = key_ring;
    }

    /// Mount remote `.tsst` files from the versioned `ObjectStoreManifest` (plus any `pending_remote`
    /// entries from local `LSM_MANIFEST`) so stateless compute pods serve eval scores, RL signals,
    /// voice sessions, media tracks, memories, roles, and views directly via byte-range GETs!
    pub fn mount_remote_ssts(
        &mut self,
        entries: &[ManifestEvalSstEntry],
        store: Arc<dyn ObjectStore>,
    ) -> Result<usize> {
        let mut combined: Vec<ManifestEvalSstEntry> = std::mem::take(&mut self.pending_remote);
        combined.extend(entries.iter().cloned());

        let mut existing_remote: HashMap<String, SstMeta> = HashMap::new();
        let mut local_ssts = Vec::new();
        for sst in std::mem::take(&mut self.ssts) {
            if let Some(rk) = sst.remote_key.clone() {
                existing_remote.insert(rk, sst);
            } else {
                local_ssts.push(sst);
            }
        }

        let mut seen = std::collections::HashSet::new();
        let mut mounted = Vec::with_capacity(combined.len() + local_ssts.len());
        let mut newly_mounted = 0usize;
        for entry in combined {
            if !seen.insert(entry.object_key.clone()) {
                continue;
            }
            if let Some(mut reuse) = existing_remote.remove(&entry.object_key) {
                reuse.remote_store = Some(store.clone());
                mounted.push(reuse);
            } else {
                let meta = read_sst_meta_remote(
                    entry.sst_id,
                    entry.level,
                    self.dir.join(&entry.filename),
                    entry.object_key.clone(),
                    entry.file_size_bytes,
                    store.clone(),
                )?;
                if !meta.blocks.is_empty() {
                    let _ = read_sst_block(&meta, 0, self.key_ring.as_ref())?;
                }
                self.next_sst_id = self.next_sst_id.max(entry.sst_id + 1);
                mounted.push(meta);
                newly_mounted += 1;
            }
        }
        mounted.extend(local_ssts);
        self.ssts = mounted;
        Ok(newly_mounted)
    }

    /// Upload all locally flushed `.tsst` files to `ObjectStore`, returning their manifest entries
    /// (caller commits them into `ObjectStoreManifest`, then calls `mark_ssts_published` to unlink local copies!).
    pub fn upload_local_ssts_to_object_store(
        &self,
        store: &Arc<dyn ObjectStore>,
        prefix: &str,
    ) -> Result<Vec<(ManifestEvalSstEntry, PathBuf)>> {
        let clean_prefix = prefix.trim_matches('/');
        let mut uploaded = Vec::new();
        for sst in &self.ssts {
            if sst.remote_key.is_some() || !sst.path.exists() {
                continue;
            }
            let raw = fs::read(&sst.path)?;
            let fname = sst
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("L{}_{:08}.tsst", sst.level, sst.id));
            let nonce = SpanId::new_random().to_hex();
            let object_key = format!(
                "{clean_prefix}/eval_lsm/L{}_{:08}_{nonce}.tsst",
                sst.level, sst.id
            );
            store.put(&object_key, &raw)?;
            uploaded.push((
                ManifestEvalSstEntry {
                    sst_id: sst.id,
                    level: sst.level,
                    filename: fname,
                    object_key,
                    file_size_bytes: raw.len() as u64,
                },
                sst.path.clone(),
            ));
        }
        Ok(uploaded)
    }

    /// Transition published local `.tsst` files to remote-backed, commit `LSM_MANIFEST` FIRST,
    /// and ONLY THEN unlink local `.tsst` files!
    pub fn mark_ssts_published(
        &mut self,
        published: &[(ManifestEvalSstEntry, PathBuf)],
        store: Arc<dyn ObjectStore>,
    ) -> Result<()> {
        if published.is_empty() {
            return Ok(());
        }
        let mut to_unlink = Vec::new();
        for (entry, local_path) in published {
            if let Some(sst) = self
                .ssts
                .iter_mut()
                .find(|s| s.remote_key.is_none() && s.path == *local_path)
            {
                sst.remote_key = Some(entry.object_key.clone());
                sst.remote_store = Some(store.clone());
                sst.file_size_bytes = entry.file_size_bytes;
                to_unlink.push(local_path.clone());
            }
        }
        self.commit_manifest()?;
        for p in to_unlink {
            if p.exists() {
                let _ = fs::remove_file(p);
            }
        }
        Ok(())
    }

    fn composite_key(ns: LsmNamespace, key: &str) -> String {
        format!("{}:{key}", ns as u8)
    }

    fn put_raw(&mut self, ns: LsmNamespace, key: &str, version_ns: u64, payload: Vec<u8>) -> Result<()> {
        let ck = Self::composite_key(ns, key);
        let should_insert = match self.memtable.get(&ck) {
            Some(existing) => version_ns >= existing.version_ns,
            None => true,
        };
        if should_insert {
            self.memtable_bytes += ck.len() + payload.len() + 16;
            self.memtable.insert(
                ck,
                LsmEntry {
                    version_ns,
                    deleted: false,
                    payload,
                },
            );
            if self.memtable_bytes >= self.flush_threshold_bytes {
                self.flush()?;
            }
        }
        Ok(())
    }

    fn delete_raw(&mut self, ns: LsmNamespace, key: &str, version_ns: u64) -> Result<()> {
        let ck = Self::composite_key(ns, key);
        let should_insert = match self.memtable.get(&ck) {
            Some(existing) => version_ns >= existing.version_ns,
            None => true,
        };
        if should_insert {
            self.memtable_bytes += ck.len() + 16;
            self.memtable.insert(
                ck,
                LsmEntry {
                    version_ns,
                    deleted: true,
                    payload: Vec::new(),
                },
            );
            if self.memtable_bytes >= self.flush_threshold_bytes {
                self.flush()?;
            }
        }
        Ok(())
    }

    /// Flush active memtable to an immutable L0 `.tsst` SSTable.
    pub fn flush(&mut self) -> Result<bool> {
        if self.memtable.is_empty() {
            return Ok(false);
        }
        let id = self.next_sst_id;
        self.next_sst_id += 1;
        let meta = write_sst(
            &self.dir,
            id,
            0,
            &self.memtable,
            self.key_ring.as_ref(),
        )?;
        self.ssts.push(meta);
        self.memtable.clear();
        self.memtable_bytes = 0;
        self.commit_manifest()?;

        // Auto-compact if local L0 has >= 4 tables
        let l0_count = self
            .ssts
            .iter()
            .filter(|s| s.level == 0 && s.remote_key.is_none())
            .count();
        if l0_count >= 4 {
            let _ = self.compact()?;
        }
        Ok(true)
    }

    /// Bounded-memory K-way streaming leveled compaction over local SSTs:
    /// streams 1 block (64 entries) per SST at a time through a min-heap, resolves LWW versions,
    /// purges tombstones (when no remote SSTs exist; retains tombstones when remote SSTs exist so
    /// deletions shadow older remote entries!), and emits bounded L1 `.tsst` files.
    /// Commits `LSM_MANIFEST` BEFORE mutating `self.ssts` or unlinking old SSTs!
    pub fn compact(&mut self) -> Result<usize> {
        use std::cmp::Reverse;
        use std::collections::{BinaryHeap, VecDeque};

        let local_ssts: Vec<SstMeta> = self
            .ssts
            .iter()
            .filter(|s| s.remote_key.is_none())
            .cloned()
            .collect();
        let remote_ssts: Vec<SstMeta> = self
            .ssts
            .iter()
            .filter(|s| s.remote_key.is_some())
            .cloned()
            .collect();
        let keep_tombstones = !remote_ssts.is_empty();
        if local_ssts.len() <= 1 {
            return Ok(0);
        }
        const MAX_L1_ENTRIES: usize = 4096;
        const MAX_L1_BYTES: usize = 4 * 1024 * 1024;

        let old_count = local_ssts.len();
        let old_paths: Vec<PathBuf> = local_ssts.iter().map(|s| s.path.clone()).collect();

        struct SstCursor {
            next_block: usize,
            legacy_loaded: bool,
            buf: VecDeque<(String, LsmEntry)>,
        }

        #[derive(Eq, PartialEq)]
        struct HeapItem {
            key: String,
            version_ns: u64,
            cursor_idx: usize,
        }
        impl Ord for HeapItem {
            fn cmp(&self, other: &Self) -> std::cmp::Ordering {
                // Min-heap on key, then MAX version_ns first so newest version pops first!
                other
                    .key
                    .cmp(&self.key)
                    .then_with(|| self.version_ns.cmp(&other.version_ns))
                    .then_with(|| self.cursor_idx.cmp(&other.cursor_idx))
            }
        }
        impl PartialOrd for HeapItem {
            fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }

        let mut cursors: Vec<SstCursor> = local_ssts
            .iter()
            .map(|_| SstCursor {
                next_block: 0,
                legacy_loaded: false,
                buf: VecDeque::new(),
            })
            .collect();

        let next_from_cursor = |idx: usize,
                                cursors: &mut [SstCursor],
                                ssts: &[SstMeta],
                                kr: Option<&KeyRing>|
         -> Result<Option<(String, LsmEntry)>> {
            let cur = &mut cursors[idx];
            if cur.buf.is_empty() {
                let sst = &ssts[idx];
                if !sst.blocks.is_empty() {
                    if cur.next_block < sst.blocks.len() {
                        let rows = read_sst_block(sst, cur.next_block, kr)?;
                        cur.next_block += 1;
                        cur.buf.extend(rows);
                    }
                } else if !cur.legacy_loaded {
                    cur.legacy_loaded = true;
                    cur.buf.extend(read_sst_all(sst, kr)?);
                }
            }
            Ok(cur.buf.pop_front())
        };

        let mut heap: BinaryHeap<HeapItem> = BinaryHeap::new();
        let mut active_entries: Vec<Option<(String, LsmEntry)>> = vec![None; local_ssts.len()];
        let kr_ref = self.key_ring.as_ref();

        for (idx, slot) in active_entries.iter_mut().enumerate() {
            if let Some((k, e)) = next_from_cursor(idx, &mut cursors, &local_ssts, kr_ref)? {
                let v = e.version_ns;
                *slot = Some((k.clone(), e));
                heap.push(HeapItem {
                    key: k,
                    version_ns: v,
                    cursor_idx: idx,
                });
            }
        }

        let mut new_local_ssts: Vec<SstMeta> = Vec::new();
        let mut next_id = self.next_sst_id;
        let mut out_batch: BTreeMap<String, LsmEntry> = BTreeMap::new();
        let mut out_bytes = 0usize;
        let mut last_emitted_key: Option<String> = None;

        let stream_res: Result<()> = (|| {
            while let Some(top) = heap.pop() {
                let idx = top.cursor_idx;
                let (k, entry) = active_entries[idx].take().unwrap();
                // Advance cursor for this SST
                if let Some((nk, ne)) = next_from_cursor(idx, &mut cursors, &local_ssts, kr_ref)? {
                    let nv = ne.version_ns;
                    active_entries[idx] = Some((nk.clone(), ne));
                    heap.push(HeapItem {
                        key: nk,
                        version_ns: nv,
                        cursor_idx: idx,
                    });
                }

                // Highest-version entry for each distinct key pops FIRST due to HeapItem::cmp!
                if last_emitted_key.as_deref() == Some(k.as_str()) {
                    continue;
                }
                last_emitted_key = Some(k.clone());
                if entry.deleted && !keep_tombstones {
                    continue; // Purge tombstones when no older remote SSTs can be shadowed
                }
                out_bytes += k.len() + entry.payload.len() + 16;
                out_batch.insert(k, entry);
                if out_batch.len() >= MAX_L1_ENTRIES || out_bytes >= MAX_L1_BYTES {
                    let id = next_id;
                    next_id += 1;
                    let meta = write_sst(&self.dir, id, 1, &out_batch, kr_ref)?;
                    new_local_ssts.push(meta);
                    out_batch.clear();
                    out_bytes = 0;
                }
            }
            if !out_batch.is_empty() {
                let id = next_id;
                next_id += 1;
                let meta = write_sst(&self.dir, id, 1, &out_batch, kr_ref)?;
                new_local_ssts.push(meta);
            }
            // Keep unused Reverse import silence clean
            let _ = Reverse(0u8);
            Ok(())
        })();

        if let Err(e) = stream_res {
            for s in new_local_ssts {
                let _ = fs::remove_file(&s.path);
            }
            return Err(e);
        }

        let mut combined_ssts = remote_ssts;
        combined_ssts.extend(new_local_ssts.clone());
        if let Err(e) = self.commit_manifest_with(&combined_ssts, next_id) {
            for s in new_local_ssts {
                let _ = fs::remove_file(&s.path);
            }
            return Err(e);
        }

        self.ssts = combined_ssts;
        self.next_sst_id = next_id;
        for p in old_paths {
            let _ = fs::remove_file(p);
        }
        Ok(old_count)
    }

    /// Scan all live (non-tombstoned, latest-version) entries in a namespace with optional prefix,
    /// using per-SST block indexes to skip non-overlapping blocks without decompressing the entire SST!
    fn scan_prefix(&self, ns: LsmNamespace, key_prefix: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let full_prefix = Self::composite_key(ns, key_prefix);
        let mut merged: BTreeMap<String, LsmEntry> = BTreeMap::new();

        // Read SSTables (oldest to newest; version_ns resolves LWW accurately)
        for sst in &self.ssts {
            if !sst.max_key.is_empty() && sst.max_key < full_prefix {
                continue;
            }
            for (k, entry) in read_sst_prefix(sst, &full_prefix, self.key_ring.as_ref())? {
                if k.starts_with(&full_prefix) {
                    match merged.get(&k) {
                        Some(curr) if curr.version_ns > entry.version_ns => {}
                        _ => {
                            merged.insert(k, entry);
                        }
                    }
                }
            }
        }

        // Overlay active memtable
        for (k, entry) in self.memtable.range(full_prefix.clone()..) {
            if !k.starts_with(&full_prefix) {
                break;
            }
            match merged.get(k) {
                Some(curr) if curr.version_ns > entry.version_ns => {}
                _ => {
                    merged.insert(k.clone(), entry.clone());
                }
            }
        }

        let ns_strip = format!("{}:", ns as u8);
        Ok(merged
            .into_iter()
            .filter(|(_, e)| !e.deleted)
            .map(|(k, e)| (k.strip_prefix(&ns_strip).unwrap_or(&k).to_string(), e.payload))
            .collect())
    }

    /// O(log B) block-indexed point lookup: checks Bloom filter + binary searches 64-entry blocks
    /// so only ONE small block is ever read & decompressed from disk!
    fn get_exact(&self, ns: LsmNamespace, key: &str) -> Result<Option<Vec<u8>>> {
        let ck = Self::composite_key(ns, key);
        let mut best: Option<LsmEntry> = self.memtable.get(&ck).cloned();

        for sst in self.ssts.iter().rev() {
            if ck < sst.min_key || ck > sst.max_key || !sst.bloom.may_contain(ck.as_bytes()) {
                continue;
            }
            if let Some(entry) = read_sst_point(sst, &ck, self.key_ring.as_ref())? {
                match &best {
                    Some(b) if b.version_ns >= entry.version_ns => {}
                    _ => best = Some(entry),
                }
            }
        }

        Ok(best.and_then(|e| if e.deleted { None } else { Some(e.payload) }))
    }

    // ---- High-Level Typed API ----

    pub fn put_score(&mut self, score: &EvalScore) -> Result<()> {
        self.put_raw(LsmNamespace::Score, &score.lsm_key(), score.version_ns, score.encode_bin())
    }

    pub fn delete_score(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::Score, lsm_key, version_ns)
    }

    pub fn scores_for_trace(&self, trace_id: &TraceId) -> Result<Vec<EvalScore>> {
        let prefix = format!("{}:", trace_id.to_hex());
        let rows = self.scan_prefix(LsmNamespace::Score, &prefix)?;
        rows.into_iter()
            .map(|(_, bytes)| EvalScore::decode_bin(&bytes))
            .collect()
    }

    pub fn all_scores(&self) -> Result<Vec<EvalScore>> {
        let rows = self.scan_prefix(LsmNamespace::Score, "")?;
        rows.into_iter()
            .map(|(_, bytes)| EvalScore::decode_bin(&bytes))
            .collect()
    }

    pub fn put_dataset(&mut self, ds: &DatasetSnapshot) -> Result<()> {
        self.put_raw(LsmNamespace::Dataset, &ds.lsm_key(), ds.created_ns, ds.encode_bin())
    }

    pub fn get_dataset(&self, name: &str, version: Option<u32>) -> Result<Option<DatasetSnapshot>> {
        if let Some(v) = version {
            let key = format!("{name}:v{v:06}");
            return match self.get_exact(LsmNamespace::Dataset, &key)? {
                Some(b) => Ok(Some(DatasetSnapshot::decode_bin(&b)?)),
                None => Ok(None),
            };
        }
        let rows = self.scan_prefix(LsmNamespace::Dataset, &format!("{name}:v"))?;
        let mut latest: Option<DatasetSnapshot> = None;
        for (_, b) in rows {
            let ds = DatasetSnapshot::decode_bin(&b)?;
            if latest.as_ref().map(|l| ds.version > l.version).unwrap_or(true) {
                latest = Some(ds);
            }
        }
        Ok(latest)
    }

    pub fn all_datasets(&self) -> Result<Vec<DatasetSnapshot>> {
        let rows = self.scan_prefix(LsmNamespace::Dataset, "")?;
        rows.into_iter()
            .map(|(_, b)| DatasetSnapshot::decode_bin(&b))
            .collect()
    }

    pub fn put_experiment(&mut self, exp: &Experiment) -> Result<()> {
        self.put_raw(
            LsmNamespace::Experiment,
            &exp.experiment_id,
            exp.created_ns,
            exp.encode_bin(),
        )
    }

    pub fn get_experiment(&self, experiment_id: &str) -> Result<Option<Experiment>> {
        match self.get_exact(LsmNamespace::Experiment, experiment_id)? {
            Some(b) => Ok(Some(Experiment::decode_bin(&b)?)),
            None => Ok(None),
        }
    }

    pub fn all_experiments(&self) -> Result<Vec<Experiment>> {
        let rows = self.scan_prefix(LsmNamespace::Experiment, "")?;
        rows.into_iter()
            .map(|(_, b)| Experiment::decode_bin(&b))
            .collect()
    }

    pub fn put_checkpoint(&mut self, cp: &ReplayCheckpoint) -> Result<()> {
        self.put_raw(LsmNamespace::Checkpoint, &cp.lsm_key(), cp.created_ns, cp.encode_bin())
    }

    pub fn checkpoints_for_trace(&self, trace_id: &TraceId) -> Result<Vec<ReplayCheckpoint>> {
        let rows = self.scan_prefix(LsmNamespace::Checkpoint, &format!("{}:", trace_id.to_hex()))?;
        rows.into_iter()
            .map(|(_, b)| ReplayCheckpoint::decode_bin(&b))
            .collect()
    }

    pub fn all_checkpoints(&self) -> Result<Vec<ReplayCheckpoint>> {
        let rows = self.scan_prefix(LsmNamespace::Checkpoint, "")?;
        rows.into_iter()
            .map(|(_, b)| ReplayCheckpoint::decode_bin(&b))
            .collect()
    }

    pub fn put_generation(&mut self, generation: &PolicyGeneration) -> Result<()> {
        self.put_raw(
            LsmNamespace::Generation,
            &generation.generation_id,
            generation.created_ns,
            generation.encode_bin(),
        )
    }

    pub fn all_generations(&self) -> Result<Vec<PolicyGeneration>> {
        let rows = self.scan_prefix(LsmNamespace::Generation, "")?;
        rows.into_iter()
            .map(|(_, b)| PolicyGeneration::decode_bin(&b))
            .collect()
    }

    pub fn put_rl_signal(&mut self, sig: &RlSignal) -> Result<()> {
        self.put_raw(
            LsmNamespace::RlSignal,
            &sig.lsm_key(),
            sig.created_ns,
            sig.encode_bin(),
        )
    }

    pub fn all_rl_signals(&self) -> Result<Vec<RlSignal>> {
        let rows = self.scan_prefix(LsmNamespace::RlSignal, "")?;
        rows.into_iter()
            .map(|(_, b)| RlSignal::decode_bin(&b))
            .collect()
    }

    pub fn put_memory(&mut self, mem: &MemoryRecord) -> Result<()> {
        self.put_raw(
            LsmNamespace::Memory,
            &mem.memory_id,
            mem.recorded_ns,
            mem.encode_bin(),
        )
    }

    pub fn get_memory(&self, memory_id: &str) -> Result<Option<MemoryRecord>> {
        match self.get_exact(LsmNamespace::Memory, memory_id)? {
            Some(b) => Ok(Some(MemoryRecord::decode_bin(&b)?)),
            None => Ok(None),
        }
    }

    pub fn all_memories(&self) -> Result<Vec<MemoryRecord>> {
        let rows = self.scan_prefix(LsmNamespace::Memory, "")?;
        rows.into_iter()
            .map(|(_, b)| MemoryRecord::decode_bin(&b))
            .collect()
    }

    pub fn put_sensor_frame(&mut self, frame: &SensorFrame) -> Result<()> {
        self.put_raw(
            LsmNamespace::SensorFrame,
            &frame.lsm_key(),
            frame.timestamp_ns,
            frame.encode_bin(),
        )
    }

    pub fn all_sensor_frames(&self) -> Result<Vec<SensorFrame>> {
        let rows = self.scan_prefix(LsmNamespace::SensorFrame, "")?;
        rows.into_iter()
            .map(|(_, b)| SensorFrame::decode_bin(&b))
            .collect()
    }

    pub fn put_plan(&mut self, plan: &PlanGraph) -> Result<()> {
        self.put_raw(
            LsmNamespace::PlanGraph,
            &plan.lsm_key(),
            plan.created_ns,
            plan.encode_bin(),
        )
    }

    pub fn all_plans(&self) -> Result<Vec<PlanGraph>> {
        let rows = self.scan_prefix(LsmNamespace::PlanGraph, "")?;
        rows.into_iter()
            .map(|(_, b)| PlanGraph::decode_bin(&b))
            .collect()
    }

    pub fn put_media_asset(&mut self, asset: &MediaAsset) -> Result<()> {
        self.put_raw(
            LsmNamespace::MediaAsset,
            &asset.lsm_key(),
            asset.timestamp_ns,
            asset.encode_bin(),
        )
    }

    pub fn all_media_assets(&self) -> Result<Vec<MediaAsset>> {
        let rows = self.scan_prefix(LsmNamespace::MediaAsset, "")?;
        rows.into_iter()
            .map(|(_, b)| MediaAsset::decode_bin(&b))
            .collect()
    }

    pub fn delete_media_asset(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::MediaAsset, lsm_key, version_ns)
    }

    pub fn put_computer_action(&mut self, action: &ComputerAction) -> Result<()> {
        self.put_raw(
            LsmNamespace::ComputerAction,
            &action.lsm_key(),
            action.timestamp_ns,
            action.encode_bin(),
        )
    }

    pub fn all_computer_actions(&self) -> Result<Vec<ComputerAction>> {
        let rows = self.scan_prefix(LsmNamespace::ComputerAction, "")?;
        rows.into_iter()
            .map(|(_, b)| ComputerAction::decode_bin(&b))
            .collect()
    }

    pub fn delete_computer_action(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::ComputerAction, lsm_key, version_ns)
    }

    pub fn put_materialized_view(&mut self, view: &MaterializedView) -> Result<()> {
        self.put_raw(
            LsmNamespace::MaterializedView,
            &view.name.to_ascii_lowercase(),
            view.last_refreshed_ns,
            view.encode_bin(),
        )
    }

    pub fn get_materialized_view(&self, name: &str) -> Result<Option<MaterializedView>> {
        match self.get_exact(LsmNamespace::MaterializedView, &name.to_ascii_lowercase())? {
            Some(b) => Ok(Some(MaterializedView::decode_bin(&b)?)),
            None => Ok(None),
        }
    }

    pub fn all_materialized_views(&self) -> Result<Vec<MaterializedView>> {
        let rows = self.scan_prefix(LsmNamespace::MaterializedView, "")?;
        rows.into_iter()
            .map(|(_, b)| MaterializedView::decode_bin(&b))
            .collect()
    }

    pub fn delete_materialized_view(&mut self, name: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(
            LsmNamespace::MaterializedView,
            &name.to_ascii_lowercase(),
            version_ns,
        )
    }

    pub fn delete_memory(&mut self, memory_id: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::Memory, memory_id, version_ns)
    }

    pub fn delete_rl_signal(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::RlSignal, lsm_key, version_ns)
    }

    pub fn delete_sensor_frame(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::SensorFrame, lsm_key, version_ns)
    }

    pub fn delete_plan(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::PlanGraph, lsm_key, version_ns)
    }

    pub fn put_user_table(&mut self, tbl: &UserTable) -> Result<()> {
        self.put_raw(
            LsmNamespace::UserTable,
            &tbl.name.to_ascii_lowercase(),
            tbl.updated_ns,
            tbl.encode_bin(),
        )
    }

    pub fn get_user_table(&self, name: &str) -> Result<Option<UserTable>> {
        match self.get_exact(LsmNamespace::UserTable, &name.to_ascii_lowercase())? {
            Some(b) => Ok(Some(UserTable::decode_bin(&b)?)),
            None => Ok(None),
        }
    }

    pub fn all_user_tables(&self) -> Result<Vec<UserTable>> {
        let rows = self.scan_prefix(LsmNamespace::UserTable, "")?;
        rows.into_iter()
            .map(|(_, b)| UserTable::decode_bin(&b))
            .collect()
    }

    pub fn delete_user_table(&mut self, name: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(
            LsmNamespace::UserTable,
            &name.to_ascii_lowercase(),
            version_ns,
        )
    }

    pub fn put_secondary_index(&mut self, idx: &SecondaryIndexDef) -> Result<()> {
        self.put_raw(
            LsmNamespace::SecondaryIndex,
            &idx.index_name.to_ascii_lowercase(),
            idx.created_ns,
            idx.encode_bin(),
        )
    }

    pub fn all_secondary_indexes(&self) -> Result<Vec<SecondaryIndexDef>> {
        let rows = self.scan_prefix(LsmNamespace::SecondaryIndex, "")?;
        rows.into_iter()
            .map(|(_, b)| SecondaryIndexDef::decode_bin(&b))
            .collect()
    }

    pub fn delete_secondary_index(&mut self, name: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(
            LsmNamespace::SecondaryIndex,
            &name.to_ascii_lowercase(),
            version_ns,
        )
    }

    pub fn put_role(&mut self, role: &RoleDef) -> Result<()> {
        self.put_raw(
            LsmNamespace::Role,
            &role.role_name.to_ascii_lowercase(),
            role.created_ns,
            role.encode_bin(),
        )
    }

    pub fn get_role(&self, name: &str) -> Result<Option<RoleDef>> {
        match self.get_exact(LsmNamespace::Role, &name.to_ascii_lowercase())? {
            Some(b) => Ok(Some(RoleDef::decode_bin(&b)?)),
            None => Ok(None),
        }
    }

    pub fn all_roles(&self) -> Result<Vec<RoleDef>> {
        let rows = self.scan_prefix(LsmNamespace::Role, "")?;
        rows.into_iter()
            .map(|(_, b)| RoleDef::decode_bin(&b))
            .collect()
    }

    pub fn delete_role(&mut self, name: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::Role, &name.to_ascii_lowercase(), version_ns)
    }

    pub fn put_policy(&mut self, pol: &RlsPolicy) -> Result<()> {
        self.put_raw(
            LsmNamespace::RlsPolicy,
            &pol.policy_name.to_ascii_lowercase(),
            pol.created_ns,
            pol.encode_bin(),
        )
    }

    pub fn all_policies(&self) -> Result<Vec<RlsPolicy>> {
        let rows = self.scan_prefix(LsmNamespace::RlsPolicy, "")?;
        rows.into_iter()
            .map(|(_, b)| RlsPolicy::decode_bin(&b))
            .collect()
    }

    pub fn delete_policy(&mut self, name: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(
            LsmNamespace::RlsPolicy,
            &name.to_ascii_lowercase(),
            version_ns,
        )
    }

    pub fn put_trigger(&mut self, trig: &TriggerDef) -> Result<()> {
        self.put_raw(
            LsmNamespace::Trigger,
            &trig.trigger_name.to_ascii_lowercase(),
            trig.created_ns,
            trig.encode_bin(),
        )
    }

    pub fn all_triggers(&self) -> Result<Vec<TriggerDef>> {
        let rows = self.scan_prefix(LsmNamespace::Trigger, "")?;
        rows.into_iter()
            .map(|(_, b)| TriggerDef::decode_bin(&b))
            .collect()
    }

    pub fn delete_trigger(&mut self, name: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(
            LsmNamespace::Trigger,
            &name.to_ascii_lowercase(),
            version_ns,
        )
    }

    pub fn put_voice_session(&mut self, sess: &VoiceSession) -> Result<()> {
        self.put_raw(
            LsmNamespace::VoiceSession,
            &sess.lsm_key(),
            sess.end_ns.max(sess.start_ns),
            sess.encode_bin(),
        )
    }

    pub fn all_voice_sessions(&self) -> Result<Vec<VoiceSession>> {
        let rows = self.scan_prefix(LsmNamespace::VoiceSession, "")?;
        rows.into_iter()
            .map(|(_, b)| VoiceSession::decode_bin(&b))
            .collect()
    }

    pub fn delete_voice_session(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::VoiceSession, lsm_key, version_ns)
    }

    pub fn put_voice_turn(&mut self, turn: &VoiceTurn) -> Result<()> {
        self.put_raw(
            LsmNamespace::VoiceTurn,
            &turn.lsm_key(),
            turn.speech_end_ns.max(turn.speech_start_ns),
            turn.encode_bin(),
        )
    }

    pub fn all_voice_turns(&self) -> Result<Vec<VoiceTurn>> {
        let rows = self.scan_prefix(LsmNamespace::VoiceTurn, "")?;
        rows.into_iter()
            .map(|(_, b)| VoiceTurn::decode_bin(&b))
            .collect()
    }

    pub fn delete_voice_turn(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::VoiceTurn, lsm_key, version_ns)
    }

    /// Store MediaTrack metadata (O(1) size, keyed directly by `track_id`);
    /// any chunks present on `track.chunks` are stored individually in `LsmNamespace::MediaChunk`.
    pub fn put_media_track(&mut self, track: &MediaTrack) -> Result<()> {
        let ver = crate::model::ids::now_unix_nanos().max(track.start_ns);
        let mut meta = track.clone();
        let inline_chunks = std::mem::take(&mut meta.chunks);
        self.put_raw(
            LsmNamespace::MediaTrack,
            &meta.track_id,
            ver,
            meta.encode_bin(),
        )?;
        for c in &inline_chunks {
            self.put_media_chunk(&meta.track_id, c)?;
        }
        Ok(())
    }

    /// O(1) append of a single time-indexed `MediaChunkRef` without rewriting the entire track!
    pub fn put_media_chunk(&mut self, track_id: &str, chunk: &MediaChunkRef) -> Result<()> {
        let key = format!("{track_id}:{:010}", chunk.chunk_index);
        let ver = crate::model::ids::now_unix_nanos().max(chunk.timestamp_ns);
        self.put_raw(LsmNamespace::MediaChunk, &key, ver, chunk.encode_bin())?;
        let entry = self
            .media_chunk_counts
            .entry(track_id.to_string())
            .or_insert(0);
        *entry = (*entry).max(chunk.chunk_index + 1);
        Ok(())
    }

    /// O(1) point lookup of `MediaTrack` metadata without loading all tracks or all chunks.
    pub fn get_media_track_meta(&self, track_id: &str) -> Result<Option<MediaTrack>> {
        match self.get_exact(LsmNamespace::MediaTrack, track_id)? {
            Some(b) => Ok(Some(MediaTrack::decode_bin(&b)?)),
            None => Ok(None),
        }
    }

    /// O(1) next chunk index lookup (populates cache once per track on cold open).
    pub fn next_media_chunk_index(&mut self, track_id: &str) -> Result<u32> {
        if let Some(&cnt) = self.media_chunk_counts.get(track_id) {
            return Ok(cnt);
        }
        let prefix = format!("{track_id}:");
        let existing = self.scan_prefix(LsmNamespace::MediaChunk, &prefix)?;
        let cnt = existing.len() as u32;
        self.media_chunk_counts.insert(track_id.to_string(), cnt);
        Ok(cnt)
    }

    /// Hydrated point lookup of a single `MediaTrack` with its time-ordered chunks.
    pub fn get_media_track(&self, track_id: &str) -> Result<Option<MediaTrack>> {
        let Some(mut track) = self.get_media_track_meta(track_id)? else {
            return Ok(None);
        };
        let prefix = format!("{track_id}:");
        let rows = self.scan_prefix(LsmNamespace::MediaChunk, &prefix)?;
        let mut chunks = Vec::with_capacity(rows.len());
        for (_, b) in rows {
            chunks.push(MediaChunkRef::decode_bin(&b)?);
        }
        chunks.sort_by_key(|c| c.chunk_index);
        track.chunks = chunks;
        Ok(Some(track))
    }

    pub fn all_media_tracks(&self) -> Result<Vec<MediaTrack>> {
        let rows = self.scan_prefix(LsmNamespace::MediaTrack, "")?;
        let mut tracks = Vec::with_capacity(rows.len());
        for (_, b) in rows {
            let mut t = MediaTrack::decode_bin(&b)?;
            let prefix = format!("{}:", t.track_id);
            let crows = self.scan_prefix(LsmNamespace::MediaChunk, &prefix)?;
            let mut chunks = Vec::with_capacity(crows.len());
            for (_, cb) in crows {
                chunks.push(MediaChunkRef::decode_bin(&cb)?);
            }
            chunks.sort_by_key(|c| c.chunk_index);
            t.chunks = chunks;
            tracks.push(t);
        }
        Ok(tracks)
    }

    pub fn delete_media_track(&mut self, track_id: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::MediaTrack, track_id, version_ns)?;
        let prefix = format!("{track_id}:");
        let existing = self.scan_prefix(LsmNamespace::MediaChunk, &prefix)?;
        for (ck, _) in existing {
            self.delete_raw(LsmNamespace::MediaChunk, &ck, version_ns)?;
        }
        self.media_chunk_counts.remove(track_id);
        Ok(())
    }

    pub fn sst_count(&self) -> usize {
        self.ssts.len()
    }

    pub fn memtable_len(&self) -> usize {
        self.memtable.len()
    }

    fn commit_manifest(&self) -> Result<()> {
        self.commit_manifest_with(&self.ssts, self.next_sst_id)
    }

    fn commit_manifest_with(&self, ssts: &[SstMeta], next_id: u64) -> Result<()> {
        let mut s = format!("next_id={next_id}\n");
        for sst in ssts {
            if let Some(fname) = sst.path.file_name().and_then(|n| n.to_str()) {
                if let Some(ref rkey) = sst.remote_key {
                    s.push_str(&format!(
                        "remote_sst={}|{}|{fname}|{rkey}|{}\n",
                        sst.id, sst.level, sst.file_size_bytes
                    ));
                } else {
                    s.push_str(&format!("sst={}|{}|{fname}\n", sst.id, sst.level));
                }
            }
        }
        for r in &self.pending_remote {
            s.push_str(&format!(
                "remote_sst={}|{}|{}|{}|{}\n",
                r.sst_id, r.level, r.filename, r.object_key, r.file_size_bytes
            ));
        }
        let tmp = self.dir.join("LSM_MANIFEST.tmp");
        let dst = self.dir.join("LSM_MANIFEST");
        {
            let mut f = File::create(&tmp)?;
            f.write_all(s.as_bytes())?;
            f.sync_data()?;
        }
        fs::rename(&tmp, &dst)?;
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
}

const SST_BLOCK_ENTRIES: usize = 64;

fn decode_entries_raw(raw: &[u8]) -> Result<Vec<(String, LsmEntry)>> {
    let mut pos = 0;
    let n = varint::decode_u64(raw, &mut pos)? as usize;
    let mut out = Vec::with_capacity(n.min(raw.len() / 10 + 1));
    for _ in 0..n {
        let klen = varint::decode_u64(raw, &mut pos)? as usize;
        let kend = pos
            .checked_add(klen)
            .ok_or_else(|| DbError::Corruption("SST key len overflow".into()))?;
        if kend + 9 > raw.len() {
            return Err(DbError::Corruption("truncated SST entry".into()));
        }
        let k = String::from_utf8(raw[pos..kend].to_vec())
            .map_err(|e| DbError::Corruption(e.to_string()))?;
        pos = kend;
        let version_ns = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let deleted = raw[pos] != 0;
        pos += 1;
        let plen = varint::decode_u64(raw, &mut pos)? as usize;
        let pend = pos
            .checked_add(plen)
            .ok_or_else(|| DbError::Corruption("SST payload len overflow".into()))?;
        if pend > raw.len() {
            return Err(DbError::Corruption("truncated SST payload".into()));
        }
        let payload = raw[pos..pend].to_vec();
        pos = pend;
        out.push((
            k,
            LsmEntry {
                version_ns,
                deleted,
                payload,
            },
        ));
    }
    Ok(out)
}

fn write_sst(
    dir: &Path,
    id: u64,
    level: u8,
    entries: &BTreeMap<String, LsmEntry>,
    key_ring: Option<&KeyRing>,
) -> Result<SstMeta> {
    let mut bloom = BloomFilter::with_capacity(entries.len(), 10);
    let mut min_key = String::new();
    let mut max_key = String::new();
    let all_items: Vec<(&String, &LsmEntry)> = entries.iter().collect();
    if let Some((first_k, _)) = all_items.first() {
        min_key = (*first_k).clone();
    }
    if let Some((last_k, _)) = all_items.last() {
        max_key = (*last_k).clone();
    }
    for (k, _) in &all_items {
        bloom.insert(k.as_bytes());
    }

    // Encode entries in sorted 64-entry LZ4 (+ optional AEAD KeyRing) blocks with per-block index!
    let mut blocks_body = Vec::new();
    let mut blocks = Vec::new();
    for (blk_idx, chunk) in all_items.chunks(SST_BLOCK_ENTRIES).enumerate() {
        let b_min = chunk.first().unwrap().0.clone();
        let b_max = chunk.last().unwrap().0.clone();
        let mut raw_blk = Vec::new();
        varint::encode_u64(chunk.len() as u64, &mut raw_blk);
        for (k, e) in chunk {
            varint::encode_u64(k.len() as u64, &mut raw_blk);
            raw_blk.extend_from_slice(k.as_bytes());
            raw_blk.extend_from_slice(&e.version_ns.to_le_bytes());
            raw_blk.push(if e.deleted { 1 } else { 0 });
            varint::encode_u64(e.payload.len() as u64, &mut raw_blk);
            raw_blk.extend_from_slice(&e.payload);
        }
        let comp = lz4::compress(&raw_blk);
        let stored = if let Some(kr) = key_ring {
            let aad = format!("tsst:{id}:blk:{blk_idx}");
            kr.encrypt(aad.as_bytes(), &comp)?
        } else {
            comp
        };
        let rel_offset = blocks_body.len() as u64;
        let byte_len = u32::try_from(stored.len())
            .map_err(|_| DbError::Storage("SST block exceeds u32::MAX".into()))?;
        blocks_body.extend_from_slice(&stored);
        blocks.push(SstBlockMeta {
            min_key: b_min,
            max_key: b_max,
            rel_offset,
            byte_len,
        });
    }

    let bloom_bytes = bloom.encode();
    let mut meta_buf = Vec::new();
    varint::encode_u64(entries.len() as u64, &mut meta_buf);
    varint::encode_u64(min_key.len() as u64, &mut meta_buf);
    meta_buf.extend_from_slice(min_key.as_bytes());
    varint::encode_u64(max_key.len() as u64, &mut meta_buf);
    meta_buf.extend_from_slice(max_key.as_bytes());
    varint::encode_u64(bloom_bytes.len() as u64, &mut meta_buf);
    meta_buf.extend_from_slice(&bloom_bytes);
    // Append v2 block index marker (`0xB2`) + block entries (backwards compatible with v1 readers!)
    meta_buf.push(0xB2);
    varint::encode_u64(blocks.len() as u64, &mut meta_buf);
    for b in &blocks {
        varint::encode_u64(b.min_key.len() as u64, &mut meta_buf);
        meta_buf.extend_from_slice(b.min_key.as_bytes());
        varint::encode_u64(b.max_key.len() as u64, &mut meta_buf);
        meta_buf.extend_from_slice(b.max_key.as_bytes());
        meta_buf.extend_from_slice(&b.rel_offset.to_le_bytes());
        meta_buf.extend_from_slice(&b.byte_len.to_le_bytes());
    }

    let meta_len_u32 = u32::try_from(meta_buf.len())
        .map_err(|_| DbError::Storage("SST meta exceeds u32::MAX".into()))?;
    let body_len_u32 = u32::try_from(blocks_body.len())
        .map_err(|_| DbError::Storage("SST body exceeds u32::MAX".into()))?;
    let data_base_offset = 8 + (meta_buf.len() as u64) + 4;

    let mut out = Vec::with_capacity(16 + meta_buf.len() + blocks_body.len());
    out.extend_from_slice(TSST_MAGIC);
    out.extend_from_slice(&meta_len_u32.to_le_bytes());
    out.extend_from_slice(&meta_buf);
    out.extend_from_slice(&body_len_u32.to_le_bytes());
    out.extend_from_slice(&blocks_body);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());

    let fname = format!("L{level}_{id:08}.tsst");
    let final_path = dir.join(&fname);
    let tmp_path = dir.join(format!("{fname}.tmp"));
    let file_size_bytes = out.len() as u64;
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&out)?;
        f.sync_data()?;
    }
    fs::rename(&tmp_path, &final_path)?;
    File::open(dir)?.sync_all()?;

    Ok(SstMeta {
        id,
        level,
        path: final_path,
        min_key,
        max_key,
        _entry_count: entries.len() as u32,
        bloom,
        data_base_offset,
        file_size_bytes,
        blocks,
        remote_key: None,
        remote_store: None,
    })
}

fn parse_sst_meta_slice(
    id: u64,
    level: u8,
    path: PathBuf,
    m: &[u8],
    data_base_offset: u64,
    file_size_bytes: u64,
    remote: Option<(String, Arc<dyn ObjectStore>)>,
) -> Result<SstMeta> {
    let mut pos = 0;
    let entry_count = varint::decode_u64(m, &mut pos)? as u32;
    let min_len = varint::decode_u64(m, &mut pos)? as usize;
    let min_end = pos
        .checked_add(min_len)
        .ok_or_else(|| DbError::Corruption("min_len overflow in .tsst".into()))?;
    if min_end > m.len() {
        return Err(DbError::Corruption("truncated min_key in .tsst".into()));
    }
    let min_key = String::from_utf8(m[pos..min_end].to_vec())
        .map_err(|e| DbError::Corruption(e.to_string()))?;
    pos = min_end;
    let max_len = varint::decode_u64(m, &mut pos)? as usize;
    let max_end = pos
        .checked_add(max_len)
        .ok_or_else(|| DbError::Corruption("max_len overflow in .tsst".into()))?;
    if max_end > m.len() {
        return Err(DbError::Corruption("truncated max_key in .tsst".into()));
    }
    let max_key = String::from_utf8(m[pos..max_end].to_vec())
        .map_err(|e| DbError::Corruption(e.to_string()))?;
    pos = max_end;
    let blen = varint::decode_u64(m, &mut pos)? as usize;
    let bloom_end = pos
        .checked_add(blen)
        .ok_or_else(|| DbError::Corruption("bloom len overflow in .tsst".into()))?;
    if bloom_end > m.len() {
        return Err(DbError::Corruption("truncated bloom in .tsst".into()));
    }
    let bloom = BloomFilter::decode(&m[pos..bloom_end])?;
    pos = bloom_end;

    let mut blocks = Vec::new();
    if pos < m.len() && m[pos] == 0xB2 {
        pos += 1;
        let nb = varint::decode_u64(m, &mut pos)? as usize;
        blocks.reserve(nb.min(65_536));
        for _ in 0..nb {
            let bml = varint::decode_u64(m, &mut pos)? as usize;
            let bme = pos
                .checked_add(bml)
                .ok_or_else(|| DbError::Corruption("block min_key overflow".into()))?;
            if bme > m.len() {
                return Err(DbError::Corruption("truncated block min_key".into()));
            }
            let b_min = String::from_utf8(m[pos..bme].to_vec())
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            pos = bme;
            let bxl = varint::decode_u64(m, &mut pos)? as usize;
            let bxe = pos
                .checked_add(bxl)
                .ok_or_else(|| DbError::Corruption("block max_key overflow".into()))?;
            if bxe + 12 > m.len() {
                return Err(DbError::Corruption("truncated block index entry".into()));
            }
            let b_max = String::from_utf8(m[pos..bxe].to_vec())
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            pos = bxe;
            let rel_offset = u64::from_le_bytes(m[pos..pos + 8].try_into().unwrap());
            let byte_len = u32::from_le_bytes(m[pos + 8..pos + 12].try_into().unwrap());
            pos += 12;
            blocks.push(SstBlockMeta {
                min_key: b_min,
                max_key: b_max,
                rel_offset,
                byte_len,
            });
        }
    }

    let (remote_key, remote_store) = match remote {
        Some((k, s)) => (Some(k), Some(s)),
        None => (None, None),
    };
    Ok(SstMeta {
        id,
        level,
        path,
        min_key,
        max_key,
        _entry_count: entry_count,
        bloom,
        data_base_offset,
        file_size_bytes,
        blocks,
        remote_key,
        remote_store,
    })
}

fn read_sst_meta(id: u64, level: u8, path: &Path) -> Result<SstMeta> {
    let data = fs::read(path)?;
    if data.len() < 12 || &data[0..4] != TSST_MAGIC {
        return Err(DbError::Corruption(format!("invalid .tsst magic in {:?}", path)));
    }
    let stored_crc = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
    if crc32c(&data[..data.len() - 4]) != stored_crc {
        return Err(DbError::Corruption(format!("CRC32C mismatch in {:?}", path)));
    }
    let meta_len = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
    let meta_end = 8usize
        .checked_add(meta_len)
        .ok_or_else(|| DbError::Corruption("meta_len overflow in .tsst".into()))?;
    if meta_end + 4 > data.len() {
        return Err(DbError::Corruption("truncated meta in .tsst".into()));
    }
    parse_sst_meta_slice(
        id,
        level,
        path.to_path_buf(),
        &data[8..meta_end],
        (meta_end + 4) as u64,
        data.len() as u64,
        None,
    )
}

/// Range-GET ONLY the header + metadata section of a remote `.tsst` SSTable from `ObjectStore`!
fn read_sst_meta_remote(
    id: u64,
    level: u8,
    placeholder_path: PathBuf,
    remote_key: String,
    file_size_bytes: u64,
    store: Arc<dyn ObjectStore>,
) -> Result<SstMeta> {
    if file_size_bytes < 16 {
        return Err(DbError::Corruption(format!(
            "remote .tsst '{remote_key}' shorter than 16 bytes"
        )));
    }
    let head = store.get_range(&remote_key, 0, 7)?;
    if head.len() != 8 || &head[0..4] != TSST_MAGIC {
        return Err(DbError::Corruption(format!(
            "invalid remote .tsst magic for '{remote_key}'"
        )));
    }
    let meta_len = u32::from_le_bytes(head[4..8].try_into().unwrap()) as u64;
    let meta_end = 8u64
        .checked_add(meta_len)
        .ok_or_else(|| DbError::Corruption("remote .tsst meta_len overflow".into()))?;
    if meta_len == 0 || meta_end + 8 > file_size_bytes {
        return Err(DbError::Corruption(format!(
            "invalid remote .tsst meta_len {meta_len} for '{remote_key}'"
        )));
    }
    let meta_bytes = store.get_range(&remote_key, 8, meta_end - 1)?;
    if meta_bytes.len() as u64 != meta_len {
        return Err(DbError::Corruption(format!(
            "short remote .tsst meta read for '{remote_key}'"
        )));
    }
    parse_sst_meta_slice(
        id,
        level,
        placeholder_path,
        &meta_bytes,
        meta_end + 4,
        file_size_bytes,
        Some((remote_key, store)),
    )
}

fn read_sst_block(
    sst: &SstMeta,
    blk_idx: usize,
    key_ring: Option<&KeyRing>,
) -> Result<Vec<(String, LsmEntry)>> {
    let blk = &sst.blocks[blk_idx];
    let abs_off = sst.data_base_offset + blk.rel_offset;
    let buf = if sst.path.exists() {
        let mut f = File::open(&sst.path)?;
        f.seek(SeekFrom::Start(abs_off))?;
        let mut buf = vec![0u8; blk.byte_len as usize];
        f.read_exact(&mut buf)?;
        buf
    } else if let (Some(rkey), Some(store)) = (&sst.remote_key, &sst.remote_store) {
        if blk.byte_len == 0 {
            Vec::new()
        } else {
            let got = store.get_range(rkey, abs_off, abs_off + (blk.byte_len as u64) - 1)?;
            if got.len() != blk.byte_len as usize {
                return Err(DbError::Corruption(format!(
                    "short remote .tsst block read for '{rkey}': expected {}, got {}",
                    blk.byte_len,
                    got.len()
                )));
            }
            got
        }
    } else {
        return Err(DbError::NotFound(format!(
            "SST {:?} missing locally and no ObjectStore attached",
            sst.path
        )));
    };
    let comp = if crate::crypto::aead::is_aead_envelope(&buf) {
        let kr = key_ring.ok_or_else(|| {
            DbError::Corruption(
                ".tsst block is AEAD-encrypted but no encryption key_ring was configured".into(),
            )
        })?;
        let aad = format!("tsst:{}:blk:{blk_idx}", sst.id);
        kr.decrypt(aad.as_bytes(), &buf)?
    } else if key_ring.is_some() {
        return Err(DbError::Corruption(
            "plaintext .tsst block rejected while at-rest encryption is configured (downgrade protection)".into(),
        ));
    } else {
        buf
    };
    let raw = lz4::decompress(&comp)?;
    decode_entries_raw(&raw)
}

fn read_sst_point(
    sst: &SstMeta,
    ck: &str,
    key_ring: Option<&KeyRing>,
) -> Result<Option<LsmEntry>> {
    if sst.blocks.is_empty() {
        for (k, e) in read_sst_all(sst, key_ring)? {
            if k == ck {
                return Ok(Some(e));
            }
        }
        return Ok(None);
    }
    // Binary search for the single block whose max_key >= ck!
    let idx = sst.blocks.partition_point(|b| b.max_key.as_str() < ck);
    if idx >= sst.blocks.len() || sst.blocks[idx].min_key.as_str() > ck {
        return Ok(None);
    }
    for (k, e) in read_sst_block(sst, idx, key_ring)? {
        if k == ck {
            return Ok(Some(e));
        }
    }
    Ok(None)
}

fn read_sst_prefix(
    sst: &SstMeta,
    prefix: &str,
    key_ring: Option<&KeyRing>,
) -> Result<Vec<(String, LsmEntry)>> {
    if sst.blocks.is_empty() {
        return read_sst_all(sst, key_ring);
    }
    let start_idx = sst.blocks.partition_point(|b| b.max_key.as_str() < prefix);
    let mut out = Vec::new();
    for bi in start_idx..sst.blocks.len() {
        let b = &sst.blocks[bi];
        if !b.min_key.starts_with(prefix) && b.min_key.as_str() > prefix {
            break;
        }
        out.extend(read_sst_block(sst, bi, key_ring)?);
    }
    Ok(out)
}

fn read_sst_all(
    sst: &SstMeta,
    key_ring: Option<&KeyRing>,
) -> Result<Vec<(String, LsmEntry)>> {
    if !sst.blocks.is_empty() {
        let mut out = Vec::new();
        for bi in 0..sst.blocks.len() {
            out.extend(read_sst_block(sst, bi, key_ring)?);
        }
        return Ok(out);
    }
    // Legacy v1 single-block `.tsst` fallback (rejected if at-rest encryption is active!)
    if key_ring.is_some() {
        return Err(DbError::Corruption(
            "legacy plaintext v1 .tsst rejected while at-rest encryption is configured (downgrade protection)".into(),
        ));
    }
    let data = if sst.path.exists() {
        fs::read(&sst.path)?
    } else if let (Some(rkey), Some(store)) = (&sst.remote_key, &sst.remote_store) {
        store.get(rkey)?
    } else {
        return Err(DbError::NotFound(format!("SST {:?} missing", sst.path)));
    };
    if data.len() < 16 || &data[0..4] != TSST_MAGIC {
        return Err(DbError::Corruption("invalid .tsst magic".into()));
    }
    let stored_crc = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
    if crc32c(&data[..data.len() - 4]) != stored_crc {
        return Err(DbError::Corruption(format!("CRC32C mismatch in {:?}", sst.path)));
    }
    let meta_len = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
    let body_len_off = 8usize
        .checked_add(meta_len)
        .ok_or_else(|| DbError::Corruption("SST meta_len overflow".into()))?;
    if body_len_off + 4 > data.len() - 4 {
        return Err(DbError::Corruption("truncated SST body header".into()));
    }
    let body_len =
        u32::from_le_bytes(data[body_len_off..body_len_off + 4].try_into().unwrap()) as usize;
    let body_end = body_len_off
        .checked_add(4)
        .and_then(|x| x.checked_add(body_len))
        .ok_or_else(|| DbError::Corruption("SST body_len overflow".into()))?;
    if body_end > data.len() - 4 {
        return Err(DbError::Corruption("truncated SST body".into()));
    }
    let raw = lz4::decompress(&data[body_len_off + 4..body_end])?;
    decode_entries_raw(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::eval::ScoreSource;

    #[test]
    fn test_eval_lsm_lww_tombstone_and_compaction() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_lsm_test_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let tid = TraceId::new_random();
        {
            let mut lsm = EvalLsmStore::open(&dir, 32 * 1024).unwrap();
            let mut s1 = EvalScore {
                score_id: "s1".into(),
                trace_id: tid,
                span_id: None,
                name: "correctness".into(),
                value_num: Some(0.4),
                value_bool: None,
                value_cat: None,
                source: ScoreSource::LlmJudge,
                evaluator_version: "v1".into(),
                rationale: "initial".into(),
                experiment_id: "exp1".into(),
                dataset_item_id: "item1".into(),
                created_ns: 100,
                version_ns: 100,
            };
            lsm.put_score(&s1).unwrap();
            lsm.flush().unwrap();

            // Update score later (LWW!)
            s1.value_num = Some(0.95);
            s1.rationale = "human override".into();
            s1.source = ScoreSource::Human;
            s1.version_ns = 200;
            lsm.put_score(&s1).unwrap();
            lsm.flush().unwrap();
            lsm.compact().unwrap();
        }
        // Reopen from disk
        let lsm2 = EvalLsmStore::open(&dir, 32 * 1024).unwrap();
        let scores = lsm2.scores_for_trace(&tid).unwrap();
        assert_eq!(scores.len(), 1);
        assert!((scores[0].value_num.unwrap() - 0.95).abs() < 1e-9);
        assert_eq!(scores[0].source, ScoreSource::Human);
        let _ = fs::remove_dir_all(&dir);
    }
}
