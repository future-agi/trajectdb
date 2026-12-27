//! Last-Writer-Wins (LWW) span tombstone store.
//!
//! Backed by [`crate::storage::seen_store::KeyedRecordStore`]: hot tombstones live in memory
//! and spill to sorted, Bloom-filtered, CRC32C-checked (and optionally KMS AEAD-encrypted)
//! `.rrun` files on disk so tombstones are not evicted to bound RAM.
//!
//! In local and `object_store_primary` modes, flushes checkpoint tombstones before advancing
//! segment `flushed_lsn` and before pruning the WAL, and `TrajectDb::open` replays any
//! retained WAL frames above the persisted `last_mutation_lsn` so tombstones survive
//! restarts, flushes, failed checkpoints, and `VACUUM`. In `stateless_s3` mode, this store
//! runs in memory only (stateless pods rely on S3 micro-segments for persistence). On Multi-Raft
//! shards operating below [`crate::cluster::apply_level::LEVEL_DURABLE_LWW_TOMBSTONES`], replicas
//! use the bounded in-memory legacy tombstone map instead to preserve level-1 apply parity.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::crypto::aead::KeyRing;
use crate::error::{DbError, Result};
use crate::model::ids::{SpanId, TraceId};
use crate::model::span::{Span, SpanLwwKey};
use crate::storage::seen_store::{
    KeyedRecordStore, RunHandle, StoreRecord, remove_unlisted_runs,
};
use crate::streaming::{
    MAX_STREAMING_STATE_FILE_BYTES, load_sealed_envelope, save_sealed_envelope,
};

pub(crate) const LWW_TOMBSTONE_DIR: &str = "lww_tombstones";
pub(crate) const LWW_TOMBSTONE_MANIFEST: &str = "manifest.tlwt";
const LWW_TOMBSTONE_MAGIC: &[u8; 6] = b"TLWT01";
const LWW_TOMBSTONE_AAD: &[u8] = b"trajectdb.spans.lww_tombstones.v1";
const LWW_TOMBSTONE_RUN_NAME: &str = "tomb";
const LWW_TOMBSTONE_MANIFEST_VERSION: u32 = 1;
const MAX_LWW_TOMBSTONE_RUNS: usize = 4_096;
/// Spill hot tombstones to a sorted `.rrun` file once the in-memory map reaches this size,
/// bounding RAM without ever evicting or forgetting a tombstone.
const LWW_TOMBSTONE_SPILL_THRESHOLD: usize = 65_536;

const VIEW_MARK_TENANT_FIELDS: [&str; 4] = ["project_id", "tenant_id", "org_id", "workspace_id"];

/// Input batch delivered to span view rebuild callbacks: either active delete marks (sent before
/// the scan so newer live rows replace them) or scanned winning span batches paired with any
/// active eligible delete marks for spans in that batch.
pub(crate) enum SpanRebuildInput<'a> {
    Spans {
        spans: &'a [Span],
        prior_marks: Option<&'a HashMap<SpanLwwKey, u64>>,
    },
    DeleteMarks(&'a [(SpanLwwKey, u64)]),
}

/// Return `true` when `key`'s tenant scope is eligible for span view rebuild filtering and delete
/// records: either the scope contains no `=` binding (empty or bare tenant/project/org/workspace
/// ID), or every `;`-separated `col=val` binding names only `project_id`, `tenant_id`, `org_id`,
/// or `workspace_id`. Scopes naming other columns (such as `user_id=alice`) return `false` so
/// erased identifiers are never written back into view state files.
pub(crate) fn view_uses_mark(key: &SpanLwwKey) -> bool {
    let scope = key.tenant_scope.as_str();
    if !scope.contains('=') {
        return true;
    }
    scope.split(';').all(|part| {
        let Some((name, _value)) = part.split_once('=') else {
            return false;
        };
        VIEW_MARK_TENANT_FIELDS.contains(&name)
    })
}

/// Extract the rollup routing tenant for a delete mark satisfying [`view_uses_mark`], matching
/// [`crate::model::span::Span::routing_tenant`] priority order.
pub(crate) fn mark_routing_tenant(key: &SpanLwwKey) -> &str {
    let scope = key.tenant_scope.as_str();
    if !scope.contains('=') {
        return scope;
    }
    let bound = |column: &str| {
        scope.split(';').find_map(|part| {
            let (name, value) = part.split_once('=')?;
            (name == column && !value.is_empty()).then_some(value)
        })
    };
    VIEW_MARK_TENANT_FIELDS
        .iter()
        .find_map(|field| bound(field))
        .unwrap_or("")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LwwTombstoneRecord {
    pub version: u64,
    pub active: bool,
}

impl StoreRecord for LwwTombstoneRecord {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.version.to_le_bytes());
        out.push(u8::from(self.active));
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 9 || bytes[8] > 1 {
            return Err(DbError::Corruption(
                "corrupt LWW tombstone record in .rrun".into(),
            ));
        }
        let version = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let active = bytes[8] != 0;
        Ok(Self { version, active })
    }
}

pub(crate) fn encode_lww_key(key: &SpanLwwKey) -> Vec<u8> {
    let raw_extra = key.raw_span_id.as_ref().map_or(0, |s| 4 + s.len());
    let mut out = Vec::with_capacity(4 + key.tenant_scope.len() + 16 + 8 + 1 + raw_extra);
    out.extend_from_slice(&(key.tenant_scope.len() as u32).to_le_bytes());
    out.extend_from_slice(key.tenant_scope.as_bytes());
    out.extend_from_slice(&key.trace_id.0);
    out.extend_from_slice(&key.span_id.0);
    match &key.raw_span_id {
        Some(raw) => {
            out.push(1);
            out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            out.extend_from_slice(raw.as_bytes());
        }
        None => {
            out.push(0);
        }
    }
    out
}

pub(crate) fn decode_lww_key(bytes: &[u8]) -> Result<SpanLwwKey> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8]> {
        let end = pos
            .checked_add(n)
            .filter(|&e| e <= bytes.len())
            .ok_or_else(|| DbError::Corruption("truncated LWW tombstone key".into()))?;
        let slice = &bytes[*pos..end];
        *pos = end;
        Ok(slice)
    };
    let tlen = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
    let tenant_scope = std::str::from_utf8(take(&mut pos, tlen)?)
        .map_err(|_| DbError::Corruption("invalid UTF-8 tenant_scope in LWW tombstone key".into()))?
        .to_string();
    let mut tid = [0u8; 16];
    tid.copy_from_slice(take(&mut pos, 16)?);
    let mut sid = [0u8; 8];
    sid.copy_from_slice(take(&mut pos, 8)?);
    let has_raw = take(&mut pos, 1)?[0];
    let raw_span_id = match has_raw {
        0 => None,
        1 => {
            let rlen = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
            let raw = std::str::from_utf8(take(&mut pos, rlen)?)
                .map_err(|_| {
                    DbError::Corruption("invalid UTF-8 raw_span_id in LWW tombstone key".into())
                })?
                .to_string();
            Some(raw)
        }
        _ => {
            return Err(DbError::Corruption(
                "invalid raw_span_id tag in LWW tombstone key".into(),
            ));
        }
    };
    if pos != bytes.len() {
        return Err(DbError::Corruption(
            "trailing bytes in LWW tombstone key".into(),
        ));
    }
    Ok(SpanLwwKey {
        tenant_scope,
        trace_id: TraceId(tid),
        span_id: SpanId(sid),
        raw_span_id,
    })
}

/// Durable, unbounded store of LWW span delete watermarks (`SpanLwwKey -> deleted_version`).
#[derive(Debug)]
pub struct LwwTombstoneStore {
    store: KeyedRecordStore<LwwTombstoneRecord>,
    dir: Option<PathBuf>,
    writable: bool,
    last_mutation_lsn: u64,
    dirty: bool,
}

impl Default for LwwTombstoneStore {
    fn default() -> Self {
        Self::new_in_memory()
    }
}

impl LwwTombstoneStore {
    pub fn new_in_memory() -> Self {
        Self {
            store: KeyedRecordStore::new(),
            dir: None,
            writable: false,
            last_mutation_lsn: 0,
            dirty: false,
        }
    }

    pub fn open(dir: Option<PathBuf>, kr: Option<&KeyRing>, writable: bool) -> Result<Self> {
        let Some(dir) = dir else {
            return Ok(Self::new_in_memory());
        };
        let manifest_path = dir.join(LWW_TOMBSTONE_MANIFEST);
        if !manifest_path.exists() {
            return Ok(Self {
                store: KeyedRecordStore::new(),
                dir: Some(dir),
                writable,
                last_mutation_lsn: 0,
                dirty: false,
            });
        }
        let raw = load_sealed_envelope(
            &manifest_path,
            LWW_TOMBSTONE_MAGIC,
            LWW_TOMBSTONE_AAD,
            kr,
            MAX_STREAMING_STATE_FILE_BYTES,
        )?;
        let mut pos = 0usize;
        let take = |pos: &mut usize, n: usize| -> Result<&[u8]> {
            let end = pos
                .checked_add(n)
                .filter(|&e| e <= raw.len())
                .ok_or_else(|| {
                    DbError::Corruption("truncated LWW tombstone manifest".into())
                })?;
            let s = &raw[*pos..end];
            *pos = end;
            Ok(s)
        };
        let ver = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap());
        if ver != LWW_TOMBSTONE_MANIFEST_VERSION {
            return Err(DbError::Corruption(format!(
                "unsupported LWW tombstone manifest version {ver}"
            )));
        }
        let last_mutation_lsn = u64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap());
        let next_seq = u64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap());
        let n_runs = u64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap()) as usize;
        if n_runs > MAX_LWW_TOMBSTONE_RUNS {
            return Err(DbError::Corruption(format!(
                "LWW tombstone manifest run count {n_runs} exceeds limit"
            )));
        }
        let mut runs = Vec::with_capacity(n_runs);
        for _ in 0..n_runs {
            let seq = u64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap());
            let handle =
                RunHandle::open(&dir, LWW_TOMBSTONE_RUN_NAME, seq, kr, kr.is_some())?;
            runs.push(Arc::new(handle));
        }
        if pos != raw.len() {
            return Err(DbError::Corruption(
                "trailing bytes in LWW tombstone manifest".into(),
            ));
        }
        Ok(Self {
            store: KeyedRecordStore::from_parts(HashMap::new(), runs, next_seq),
            dir: Some(dir),
            writable,
            last_mutation_lsn,
            dirty: false,
        })
    }

    pub fn is_empty(&self) -> bool {
        if self.store.has_runs() {
            return false;
        }
        !self.store.hot_iter().any(|(_, r)| r.active)
    }

    pub fn hot_len(&self) -> usize {
        self.store.hot_len()
    }

    pub fn last_mutation_lsn(&self) -> u64 {
        self.last_mutation_lsn
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn has_dir(&self) -> bool {
        self.dir.is_some()
    }

    fn get_encoded(&self, kb: &[u8], kr: Option<&KeyRing>) -> Result<Option<u64>> {
        if let Some(rec) = self.store.get(kb) {
            return Ok(rec.active.then_some(rec.version));
        }
        if !self.store.has_runs() {
            return Ok(None);
        }
        let lookup = self.store.lookup([kb.to_vec()]);
        let found = lookup.read::<LwwTombstoneRecord>(kr)?;
        Ok(found
            .get(kb)
            .and_then(|rec| rec.active.then_some(rec.version)))
    }

    /// Look up the active LWW delete watermark for `key`.
    pub fn get(&self, key: &SpanLwwKey, kr: Option<&KeyRing>) -> Result<Option<u64>> {
        if self.store.is_empty() {
            return Ok(None);
        }
        let kb = encode_lww_key(key);
        self.get_encoded(&kb, kr)
    }

    /// Batch lookup of active LWW delete watermarks for `keys`.
    pub fn lookup_many<'a>(
        &self,
        keys: impl IntoIterator<Item = &'a SpanLwwKey>,
        kr: Option<&KeyRing>,
    ) -> Result<HashMap<SpanLwwKey, u64>> {
        let mut out = HashMap::new();
        if self.store.is_empty() {
            return Ok(out);
        }
        let has_runs = self.store.has_runs();
        let mut missed: Vec<(SpanLwwKey, Vec<u8>)> = Vec::new();
        for key in keys {
            let kb = encode_lww_key(key);
            if let Some(rec) = self.store.get(&kb) {
                if rec.active {
                    out.insert(key.clone(), rec.version);
                }
            } else if has_runs {
                missed.push((key.clone(), kb));
            }
        }
        if !missed.is_empty() {
            let lookup = self.store.lookup(missed.iter().map(|(_, kb)| kb.clone()));
            let found = lookup.read::<LwwTombstoneRecord>(kr)?;
            for (key, kb) in missed {
                if let Some(rec) = found.get(&kb)
                    && rec.active
                {
                    out.insert(key, rec.version);
                }
            }
        }
        Ok(out)
    }

    /// Record a winning LWW tombstone `(key -> ver)`. Keeps `max(existing, ver)` and spills
    /// to an on-disk `.rrun` automatically once the hot map hits `LWW_TOMBSTONE_SPILL_THRESHOLD`.
    pub fn record_tombstone(
        &mut self,
        key: &SpanLwwKey,
        ver: u64,
        lsn: u64,
        kr: Option<&KeyRing>,
    ) -> Result<()> {
        let kb = encode_lww_key(key);
        let cur = self.get_encoded(&kb, kr)?;
        let next_ver = cur.map_or(ver, |c| c.max(ver));
        if cur != Some(next_ver) {
            self.store.insert(
                kb,
                LwwTombstoneRecord {
                    version: next_ver,
                    active: true,
                },
            );
            self.dirty = true;
        }
        if lsn > self.last_mutation_lsn {
            self.last_mutation_lsn = lsn;
            self.dirty = true;
        }
        if self.writable
            && self.dir.is_some()
            && self.store.hot_len() >= LWW_TOMBSTONE_SPILL_THRESHOLD
        {
            self.checkpoint(kr, false)?;
        }
        Ok(())
    }

    /// Apply a batch of live-supersede clears and winning tombstones sharing `batch_lsn`.
    /// Every key in the batch is inserted into hot memory BEFORE `last_mutation_lsn` is raised
    /// to `batch_lsn` and BEFORE any spill checkpoint runs, so a crash mid-batch can never
    /// persist a floor LSN covering keys still only in memory. Returns the keys cleared by
    /// `clears`.
    pub fn apply_batch<'a>(
        &mut self,
        clears: impl IntoIterator<Item = (&'a SpanLwwKey, u64)>,
        tombstones: impl IntoIterator<Item = (&'a SpanLwwKey, u64)>,
        batch_lsn: u64,
        kr: Option<&KeyRing>,
    ) -> Result<Vec<(TraceId, SpanId)>> {
        self.apply_batch_with_spill_threshold(
            clears,
            tombstones,
            batch_lsn,
            kr,
            LWW_TOMBSTONE_SPILL_THRESHOLD,
        )
    }

    fn apply_batch_with_spill_threshold<'a>(
        &mut self,
        clears: impl IntoIterator<Item = (&'a SpanLwwKey, u64)>,
        tombstones: impl IntoIterator<Item = (&'a SpanLwwKey, u64)>,
        batch_lsn: u64,
        kr: Option<&KeyRing>,
        spill_threshold: usize,
    ) -> Result<Vec<(TraceId, SpanId)>> {
        let mut cleared_pairs = Vec::new();
        let mut mutated = false;
        if !self.store.is_empty() {
            for (key, live_ver) in clears {
                let kb = encode_lww_key(key);
                let Some(t_ver) = self.get_encoded(&kb, kr)? else {
                    continue;
                };
                if live_ver <= t_ver {
                    continue;
                }
                if !self.store.has_runs() {
                    self.store.remove_hot(&kb);
                } else {
                    self.store.insert(
                        kb,
                        LwwTombstoneRecord {
                            version: live_ver,
                            active: false,
                        },
                    );
                }
                cleared_pairs.push((key.trace_id, key.span_id));
                mutated = true;
            }
        }
        for (key, ver) in tombstones {
            let kb = encode_lww_key(key);
            let cur = self.get_encoded(&kb, kr)?;
            let next_ver = cur.map_or(ver, |c| c.max(ver));
            if cur != Some(next_ver) {
                self.store.insert(
                    kb,
                    LwwTombstoneRecord {
                        version: next_ver,
                        active: true,
                    },
                );
                mutated = true;
            }
        }
        if mutated {
            self.dirty = true;
        }
        if batch_lsn > self.last_mutation_lsn {
            self.last_mutation_lsn = batch_lsn;
            self.dirty = true;
        }
        if self.writable && self.dir.is_some() && self.store.hot_len() >= spill_threshold {
            self.checkpoint(kr, false)?;
        }
        Ok(cleared_pairs)
    }

    /// Clear a tombstone when a strictly higher live version (`live_ver > t_ver`) commits.
    /// Returns `true` if an active tombstone was cleared.
    pub fn clear_superseded(
        &mut self,
        key: &SpanLwwKey,
        live_ver: u64,
        lsn: u64,
        kr: Option<&KeyRing>,
    ) -> Result<bool> {
        if self.store.is_empty() {
            return Ok(false);
        }
        let kb = encode_lww_key(key);
        let Some(t_ver) = self.get_encoded(&kb, kr)? else {
            return Ok(false);
        };
        if live_ver <= t_ver {
            return Ok(false);
        }
        if !self.store.has_runs() {
            self.store.remove_hot(&kb);
        } else {
            self.store.insert(
                kb,
                LwwTombstoneRecord {
                    version: live_ver,
                    active: false,
                },
            );
        }
        if lsn > self.last_mutation_lsn {
            self.last_mutation_lsn = lsn;
        }
        self.dirty = true;
        Ok(true)
    }

    /// Advance the durable tombstone floor LSN to at least `lsn` and persist the manifest.
    /// Used when transitioning a Multi-Raft replica into durable mode at apply level 2 so
    /// pre-adoption level-1 WAL frames at `<= lsn` are never replayed into the durable store.
    pub fn advance_floor_lsn(&mut self, lsn: u64, kr: Option<&KeyRing>) -> Result<()> {
        if lsn > self.last_mutation_lsn {
            self.last_mutation_lsn = lsn;
            self.dirty = true;
        }
        if self.dirty {
            self.checkpoint(kr, false)?;
        }
        Ok(())
    }

    /// Persist an initial manifest if none exists on disk yet (e.g., when a fresh Multi-Raft
    /// shard adopts apply level 2 while the database WAL is still at LSN 0), so a later reopen
    /// distinguishes this store from a pre-durable-tombstone upgrade.
    pub fn ensure_manifest(&mut self, kr: Option<&KeyRing>) -> Result<()> {
        if !self.writable {
            return Ok(());
        }
        let Some(dir) = self.dir.clone() else {
            return Ok(());
        };
        if !dir.join(LWW_TOMBSTONE_MANIFEST).exists() {
            self.dirty = true;
            self.checkpoint(kr, false)?;
        }
        Ok(())
    }

    /// Reconcile this store for a Multi-Raft shard snapshot covering `owned_traces`:
    /// any existing active tombstone belonging to `owned_traces` that is absent from
    /// `snapshot_tombs` is deactivated, every `(key, version)` in `snapshot_tombs` is set to its
    /// exact snapshot version, tombstones belonging to other shards' traces are untouched, and
    /// changes are checkpointed immediately when backed by disk.
    pub fn reconcile_shard_snapshot(
        &mut self,
        owned_traces: &HashSet<TraceId>,
        snapshot_tombs: &HashMap<SpanLwwKey, u64>,
        lsn: u64,
        kr: Option<&KeyRing>,
    ) -> Result<()> {
        let mut existing_in_shard: Vec<(SpanLwwKey, u64)> = Vec::new();
        if !owned_traces.is_empty() && !self.store.is_empty() {
            self.for_each_active_key(kr, |k, v| {
                if owned_traces.contains(&k.trace_id) {
                    existing_in_shard.push((k, v));
                }
            })?;
        }
        let mut changed = false;
        for (k, existing_ver) in existing_in_shard {
            if !snapshot_tombs.contains_key(&k) {
                let kb = encode_lww_key(&k);
                if !self.store.has_runs() {
                    self.store.remove_hot(&kb);
                } else {
                    self.store.insert(
                        kb,
                        LwwTombstoneRecord {
                            version: existing_ver,
                            active: false,
                        },
                    );
                }
                changed = true;
            }
        }
        for (k, &ver) in snapshot_tombs {
            let kb = encode_lww_key(k);
            let cur = self.get_encoded(&kb, kr)?;
            if cur != Some(ver) {
                self.store.insert(
                    kb,
                    LwwTombstoneRecord {
                        version: ver,
                        active: true,
                    },
                );
                changed = true;
            }
        }
        if lsn > self.last_mutation_lsn {
            self.last_mutation_lsn = lsn;
            changed = true;
        }
        if changed {
            self.dirty = true;
            self.checkpoint(kr, false)?;
        }
        Ok(())
    }

    /// Persist all hot tombstones to sorted `.rrun` files and atomically update `manifest.tlwt`.
    pub fn checkpoint(&mut self, kr: Option<&KeyRing>, force_full: bool) -> Result<()> {
        if !self.writable {
            return Ok(());
        }
        let Some(dir) = self.dir.clone() else {
            return Ok(());
        };
        let needs_reenc = self.store.needs_reencrypt(kr);
        if !self.dirty && self.store.hot_len() == 0 && !force_full && !needs_reenc {
            return Ok(());
        }
        fs::create_dir_all(&dir)?;
        let mut obsolete: Vec<PathBuf> = Vec::new();
        if let Some(plan) = self.store.begin_spill(kr, force_full || needs_reenc) {
            let reclaim = |r: &LwwTombstoneRecord| !r.active;
            match plan.write(&dir, LWW_TOMBSTONE_RUN_NAME, kr, Some(&reclaim)) {
                Ok(done) => {
                    obsolete = self.store.finish_spill(done);
                }
                Err(e) => {
                    self.store.abort_spill();
                    return Err(e);
                }
            }
        }
        self.write_manifest(&dir, kr)?;
        for p in obsolete {
            let _ = fs::remove_file(p);
        }
        let listed: HashSet<PathBuf> = self
            .store
            .runs()
            .iter()
            .map(|r| r.path().to_path_buf())
            .collect();
        let _ = remove_unlisted_runs(&dir, &listed);
        self.dirty = false;
        Ok(())
    }

    fn write_manifest(&self, dir: &Path, kr: Option<&KeyRing>) -> Result<()> {
        let runs = self.store.runs();
        let mut payload = Vec::with_capacity(28 + runs.len() * 8);
        payload.extend_from_slice(&LWW_TOMBSTONE_MANIFEST_VERSION.to_le_bytes());
        payload.extend_from_slice(&self.last_mutation_lsn.to_le_bytes());
        payload.extend_from_slice(&self.store.next_seq().to_le_bytes());
        payload.extend_from_slice(&(runs.len() as u64).to_le_bytes());
        for r in runs {
            payload.extend_from_slice(&r.seq().to_le_bytes());
        }
        save_sealed_envelope(
            &dir.join(LWW_TOMBSTONE_MANIFEST),
            LWW_TOMBSTONE_MAGIC,
            LWW_TOMBSTONE_AAD,
            &payload,
            kr,
            false,
        )
    }

    /// Stream every active `(SpanLwwKey, deleted_version)` across hot memory and on-disk runs,
    /// stopping immediately if `f` returns an error.
    pub fn try_for_each_active_key(
        &self,
        kr: Option<&KeyRing>,
        mut f: impl FnMut(SpanLwwKey, u64) -> Result<()>,
    ) -> Result<()> {
        if self.store.is_empty() {
            return Ok(());
        }
        self.store.try_for_each_merged(kr, |kb, rec| {
            if !rec.active {
                return Ok(());
            }
            let key = decode_lww_key(kb)?;
            f(key, rec.version)
        })
    }

    /// Stream every active `(SpanLwwKey, deleted_version)` across hot memory and on-disk runs.
    pub fn for_each_active_key(
        &self,
        kr: Option<&KeyRing>,
        mut f: impl FnMut(SpanLwwKey, u64),
    ) -> Result<()> {
        self.try_for_each_active_key(kr, |k, v| {
            f(k, v);
            Ok(())
        })
    }

    /// Capture a cheap, lock-free read snapshot of hot records plus immutable `Arc<RunHandle>`s.
    pub fn snapshot(&self) -> LwwTombstoneSnapshot {
        let mut hot = HashMap::with_capacity(self.store.hot_len());
        for (k, v) in self.store.hot_iter() {
            hot.insert(k.clone(), *v);
        }
        LwwTombstoneSnapshot {
            hot,
            runs: self.store.runs().to_vec(),
        }
    }
}

/// Lock-free read snapshot of [`LwwTombstoneStore`] (hot records + `Arc<RunHandle>`s).
#[derive(Debug, Clone, Default)]
pub struct LwwTombstoneSnapshot {
    hot: HashMap<Vec<u8>, LwwTombstoneRecord>,
    runs: Vec<Arc<RunHandle>>,
}

impl LwwTombstoneSnapshot {
    pub fn from_legacy_map(map: &HashMap<SpanLwwKey, u64>) -> Self {
        let mut hot = HashMap::with_capacity(map.len());
        for (k, &version) in map {
            hot.insert(
                encode_lww_key(k),
                LwwTombstoneRecord {
                    version,
                    active: true,
                },
            );
        }
        Self {
            hot,
            runs: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        if !self.runs.is_empty() {
            return false;
        }
        !self.hot.values().any(|r| r.active)
    }

    pub fn get(&self, key: &SpanLwwKey, kr: Option<&KeyRing>) -> Result<Option<u64>> {
        if self.hot.is_empty() && self.runs.is_empty() {
            return Ok(None);
        }
        let kb = encode_lww_key(key);
        if let Some(rec) = self.hot.get(&kb) {
            return Ok(rec.active.then_some(rec.version));
        }
        if self.runs.is_empty() {
            return Ok(None);
        }
        let temp = KeyedRecordStore::<LwwTombstoneRecord>::from_parts(
            HashMap::new(),
            self.runs.clone(),
            1,
        );
        let lookup = temp.lookup([kb.clone()]);
        let found = lookup.read::<LwwTombstoneRecord>(kr)?;
        Ok(found
            .get(&kb)
            .and_then(|rec| rec.active.then_some(rec.version)))
    }

    /// Stream every active `(SpanLwwKey, deleted_version)` across this lock-free snapshot.
    pub fn for_each_active_key(
        &self,
        kr: Option<&KeyRing>,
        mut f: impl FnMut(SpanLwwKey, u64),
    ) -> Result<()> {
        if self.hot.is_empty() && self.runs.is_empty() {
            return Ok(());
        }
        let temp = KeyedRecordStore::<LwwTombstoneRecord>::from_parts(
            self.hot.clone(),
            self.runs.clone(),
            1,
        );
        let mut decode_err: Option<DbError> = None;
        temp.for_each_merged(kr, |kb, rec| {
            if decode_err.is_some() || !rec.active {
                return;
            }
            match decode_lww_key(kb) {
                Ok(key) => f(key, rec.version),
                Err(e) => decode_err = Some(e),
            }
        })?;
        if let Some(e) = decode_err {
            return Err(e);
        }
        Ok(())
    }

    pub fn lookup_many<'a>(
        &self,
        keys: impl IntoIterator<Item = &'a SpanLwwKey>,
        kr: Option<&KeyRing>,
    ) -> Result<HashMap<SpanLwwKey, u64>> {
        let mut out = HashMap::new();
        if self.hot.is_empty() && self.runs.is_empty() {
            return Ok(out);
        }
        let has_runs = !self.runs.is_empty();
        let mut missed: Vec<(SpanLwwKey, Vec<u8>)> = Vec::new();
        for key in keys {
            let kb = encode_lww_key(key);
            if let Some(rec) = self.hot.get(&kb) {
                if rec.active {
                    out.insert(key.clone(), rec.version);
                }
            } else if has_runs {
                missed.push((key.clone(), kb));
            }
        }
        if !missed.is_empty() {
            let temp = KeyedRecordStore::<LwwTombstoneRecord>::from_parts(
                HashMap::new(),
                self.runs.clone(),
                1,
            );
            let lookup = temp.lookup(missed.iter().map(|(_, kb)| kb.clone()));
            let found = lookup.read::<LwwTombstoneRecord>(kr)?;
            for (key, kb) in missed {
                if let Some(rec) = found.get(&kb)
                    && rec.active
                {
                    out.insert(key, rec.version);
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_batch_defers_floor_and_spill_until_all_keys_inserted() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_lww_tomb_batch_spill_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut store = LwwTombstoneStore::open(Some(dir.clone()), None, true).unwrap();
        let tid = TraceId::new_random();
        let keys: Vec<(SpanLwwKey, u64)> = (1..=10u64)
            .map(|i| {
                (
                    SpanLwwKey {
                        tenant_scope: "t1".into(),
                        trace_id: tid,
                        span_id: SpanId(i.to_le_bytes()),
                        raw_span_id: None,
                    },
                    10 + i,
                )
            })
            .collect();
        // Use a small spill threshold (4) with a 10-key batch (not a multiple of 4) sharing LSN
        // 77: per-key spilling would flush at 4 and 8 leaving 2 hot keys, whereas deferred
        // `apply_batch` inserts all 10 keys before spilling once, ending with `hot_len() == 0`
        // and persisting all 10 keys alongside `last_mutation_lsn = 77`.
        store
            .apply_batch_with_spill_threshold(
                std::iter::empty(),
                keys.iter().map(|(k, v)| (k, *v)),
                77,
                None,
                4,
            )
            .unwrap();
        assert_eq!(store.last_mutation_lsn(), 77);
        assert_eq!(store.hot_len(), 0, "all 10 keys must be spilled together");
        drop(store);

        let reopened = LwwTombstoneStore::open(Some(dir.clone()), None, true).unwrap();
        assert_eq!(reopened.last_mutation_lsn(), 77);
        for (k, v) in &keys {
            assert_eq!(
                reopened.get(k, None).unwrap(),
                Some(*v),
                "reopened store must retain every key from spilled batch"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn view_uses_mark_and_routing_tenant_filter_scopes() {
        let make_key = |scope: &str| SpanLwwKey {
            tenant_scope: scope.into(),
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            raw_span_id: None,
        };
        for (scope, expected_tenant) in [
            ("", ""),
            ("acme", "acme"),
            ("project_id=p1", "p1"),
            ("tenant_id=acme", "acme"),
            ("org_id=o1", "o1"),
            ("workspace_id=w1", "w1"),
            ("project_id=p1;tenant_id=acme", "p1"),
            ("org_id=o1;workspace_id=w1", "o1"),
            ("tenant_id=a=b", "a=b"),
        ] {
            let k = make_key(scope);
            assert!(view_uses_mark(&k), "scope '{scope}' must be eligible");
            assert_eq!(
                mark_routing_tenant(&k),
                expected_tenant,
                "routing tenant mismatch for '{scope}'"
            );
        }
        for rejected in [
            "user_id=alice",
            "project_id=acme;user_id=alice",
            "tenant_id=acme;custom_col=foo",
            "tenant_id=acme;bare",
            "custom=val",
        ] {
            let k = make_key(rejected);
            assert!(!view_uses_mark(&k), "scope '{rejected}' must be rejected");
        }
    }
}
