//! Object-Store-First Versioned Manifest Catalog (`If-None-Match: *` Atomic CAS with
//! Commit-Nonce Ambiguity Resolution) & Distributed Stateless Compaction Worker with
//! Deferred Grace-Period Garbage Collection!
//!
//! Guarantees at petabyte scale (matching Snowflake / ClickHouse SharedMergeTree / Turbopuffer):
//! - Compute pods are 100% stateless and boot directly from `{prefix}/manifests/v{epoch:016}.json`.
//! - Every manifest commit carries a unique random `commit_nonce`. If S3 conditional `PUT If-None-Match: *`
//!   returns `412` OR an ambiguous transport/5xx error (lost response), `try_commit` reads back
//!   `manifest_key(epoch)` and checks `commit_nonce` — so a lost HTTP response NEVER tricks a compactor
//!   into deleting its own newly committed live segment!
//! - Compaction NEVER deletes replaced input segments immediately; instead it appends them to the
//!   manifest's `retired_segments` tombstone queue with `retired_at_ns`. `gc_retired_segments(grace_period_ns)`
//!   ONLY deletes objects after the grace period elapses AND after committing the tombstone removal via CAS!

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::KeyRing;
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, SpanId, ATTR_RAW_SPAN_ID};
use crate::model::span::{lww_winner_replaces, SpanLwwKey};
use crate::storage::columnar_seg::{ColMask, ColumnarSegment};
use crate::storage::object_store::ObjectStore;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestSegmentEntry {
    pub segment_id: u64,
    pub filename: String,
    pub object_key: String,
    pub file_size_bytes: u64,
    pub row_count: u64,
    pub min_start_ns: u64,
    pub max_start_ns: u64,
    pub min_lsn: u64,
    pub max_lsn: u64,
}

impl ManifestSegmentEntry {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("segment_id".into(), JsonValue::Int(self.segment_id as i64));
        m.insert("filename".into(), JsonValue::String(self.filename.clone()));
        m.insert(
            "object_key".into(),
            JsonValue::String(self.object_key.clone()),
        );
        m.insert(
            "file_size_bytes".into(),
            JsonValue::Int(self.file_size_bytes as i64),
        );
        m.insert("row_count".into(), JsonValue::Int(self.row_count as i64));
        m.insert(
            "min_start_ns".into(),
            JsonValue::Int(self.min_start_ns as i64),
        );
        m.insert(
            "max_start_ns".into(),
            JsonValue::Int(self.max_start_ns as i64),
        );
        m.insert("min_lsn".into(), JsonValue::Int(self.min_lsn as i64));
        m.insert("max_lsn".into(), JsonValue::Int(self.max_lsn as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let segment_id = v
            .get("segment_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("manifest segment missing segment_id".into()))?;
        let filename = v
            .get("filename")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("manifest segment missing filename".into()))?
            .to_string();
        let object_key = v
            .get("object_key")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("manifest segment missing object_key".into()))?
            .to_string();
        let file_size_bytes = v
            .get("file_size_bytes")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| {
                DbError::Corruption("manifest segment missing file_size_bytes".into())
            })?;
        let row_count = v.get("row_count").and_then(|x| x.as_u64()).unwrap_or(0);
        let min_start_ns = v.get("min_start_ns").and_then(|x| x.as_u64()).unwrap_or(0);
        let max_start_ns = v.get("max_start_ns").and_then(|x| x.as_u64()).unwrap_or(0);
        let min_lsn = v.get("min_lsn").and_then(|x| x.as_u64()).unwrap_or(0);
        let max_lsn = v.get("max_lsn").and_then(|x| x.as_u64()).unwrap_or(0);
        Ok(Self {
            segment_id,
            filename,
            object_key,
            file_size_bytes,
            row_count,
            min_start_ns,
            max_start_ns,
            min_lsn,
            max_lsn,
        })
    }
}

/// Tombstone entry for deferred grace-period garbage collection of compacted segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredSegmentEntry {
    pub object_key: String,
    pub retired_at_ns: u64,
    pub retired_at_epoch: u64,
}

impl RetiredSegmentEntry {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "object_key".into(),
            JsonValue::String(self.object_key.clone()),
        );
        m.insert(
            "retired_at_ns".into(),
            JsonValue::Int(self.retired_at_ns as i64),
        );
        m.insert(
            "retired_at_epoch".into(),
            JsonValue::Int(self.retired_at_epoch as i64),
        );
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let object_key = v
            .get("object_key")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("retired segment missing object_key".into()))?
            .to_string();
        let retired_at_ns = v.get("retired_at_ns").and_then(|x| x.as_u64()).unwrap_or(0);
        let retired_at_epoch = v
            .get("retired_at_epoch")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        Ok(Self {
            object_key,
            retired_at_ns,
            retired_at_epoch,
        })
    }
}

/// Remote Eval LSM `.tsst` entry tracked in `ObjectStoreManifest` so stateless compute pods
/// transparently serve scores, RL signals, voice sessions, media tracks, roles, and views from S3!
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEvalSstEntry {
    pub sst_id: u64,
    pub level: u8,
    pub filename: String,
    pub object_key: String,
    pub file_size_bytes: u64,
}

impl ManifestEvalSstEntry {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("sst_id".into(), JsonValue::Int(self.sst_id as i64));
        m.insert("level".into(), JsonValue::Int(self.level as i64));
        m.insert("filename".into(), JsonValue::String(self.filename.clone()));
        m.insert(
            "object_key".into(),
            JsonValue::String(self.object_key.clone()),
        );
        m.insert(
            "file_size_bytes".into(),
            JsonValue::Int(self.file_size_bytes as i64),
        );
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let sst_id = v
            .get("sst_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("manifest eval_sst missing sst_id".into()))?;
        let level = v.get("level").and_then(|x| x.as_u64()).unwrap_or(0) as u8;
        let filename = v
            .get("filename")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("manifest eval_sst missing filename".into()))?
            .to_string();
        let object_key = v
            .get("object_key")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("manifest eval_sst missing object_key".into()))?
            .to_string();
        let file_size_bytes = v
            .get("file_size_bytes")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| {
                DbError::Corruption("manifest eval_sst missing file_size_bytes".into())
            })?;
        Ok(Self {
            sst_id,
            level,
            filename,
            object_key,
            file_size_bytes,
        })
    }
}

/// Maximum inline segment entries before freezing older entries into an immutable
/// Iceberg-style manifest partition file (`{prefix}/manifests/part_{epoch}_{nonce}.json`)
/// so every CAS commit remains O(1) KB even at 1,000,000+ segments!
const INLINE_MANIFEST_SEGMENTS_LIMIT: usize = 256;

/// Immutable, monotonically versioned object-store manifest snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectStoreManifest {
    pub epoch: u64,
    pub parent_epoch: u64,
    pub flushed_lsn: u64,
    pub next_segment_id: u64,
    pub created_ns: u64,
    pub writer_id: String,
    /// Unique random per-commit nonce enabling exact ambiguity resolution after lost S3 responses!
    pub commit_nonce: String,
    /// Inline delta segments (bounded <= `INLINE_MANIFEST_SEGMENTS_LIMIT` during normal commits).
    pub segments: Vec<ManifestSegmentEntry>,
    /// Immutable Iceberg-style sub-manifest partition object keys holding historical segments.
    pub segment_list_refs: Vec<String>,
    /// Remote Eval LSM `.tsst` files published alongside columnar segments.
    pub eval_ssts: Vec<ManifestEvalSstEntry>,
    /// Deferred GC queue of replaced segments awaiting grace-period expiration before physical delete.
    pub retired_segments: Vec<RetiredSegmentEntry>,
}

impl ObjectStoreManifest {
    pub fn empty(writer_id: impl Into<String>) -> Self {
        Self {
            epoch: 0,
            parent_epoch: 0,
            flushed_lsn: 0,
            next_segment_id: 1,
            created_ns: now_unix_nanos(),
            writer_id: writer_id.into(),
            commit_nonce: SpanId::new_random().to_hex(),
            segments: Vec::new(),
            segment_list_refs: Vec::new(),
            eval_ssts: Vec::new(),
            retired_segments: Vec::new(),
        }
    }

    /// Resolve all live segments across immutable `segment_list_refs` partitions AND inline `segments`.
    pub fn all_segments(&self, store: &dyn ObjectStore) -> Result<Vec<ManifestSegmentEntry>> {
        if self.segment_list_refs.is_empty() {
            return Ok(self.segments.clone());
        }
        let mut out = Vec::with_capacity(self.segments.len() + self.segment_list_refs.len() * 64);
        let mut seen = HashSet::new();
        for part_key in &self.segment_list_refs {
            let bytes = store.get(part_key)?;
            let s = std::str::from_utf8(&bytes)
                .map_err(|_| DbError::Corruption("non-utf8 manifest partition".into()))?;
            let v = json::parse(s)?;
            if let Some(arr) = v.as_array() {
                for sv in arr {
                    let entry = ManifestSegmentEntry::from_json(sv)?;
                    if seen.insert(entry.object_key.clone()) {
                        out.push(entry);
                    }
                }
            }
        }
        for entry in &self.segments {
            if seen.insert(entry.object_key.clone()) {
                out.push(entry.clone());
            }
        }
        Ok(out)
    }

    pub fn to_json_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        m.insert("epoch".into(), JsonValue::Int(self.epoch as i64));
        m.insert(
            "parent_epoch".into(),
            JsonValue::Int(self.parent_epoch as i64),
        );
        m.insert("flushed_lsn".into(), JsonValue::Int(self.flushed_lsn as i64));
        m.insert(
            "next_segment_id".into(),
            JsonValue::Int(self.next_segment_id as i64),
        );
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        m.insert(
            "writer_id".into(),
            JsonValue::String(self.writer_id.clone()),
        );
        m.insert(
            "commit_nonce".into(),
            JsonValue::String(self.commit_nonce.clone()),
        );
        m.insert(
            "segments".into(),
            JsonValue::Array(self.segments.iter().map(|s| s.to_json()).collect()),
        );
        if !self.segment_list_refs.is_empty() {
            m.insert(
                "segment_list_refs".into(),
                JsonValue::Array(
                    self.segment_list_refs
                        .iter()
                        .map(|k| JsonValue::String(k.clone()))
                        .collect(),
                ),
            );
        }
        m.insert(
            "eval_ssts".into(),
            JsonValue::Array(self.eval_ssts.iter().map(|s| s.to_json()).collect()),
        );
        m.insert(
            "retired_segments".into(),
            JsonValue::Array(self.retired_segments.iter().map(|r| r.to_json()).collect()),
        );
        JsonValue::Object(m).to_canonical_string().into_bytes()
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(bytes)
            .map_err(|_| DbError::Corruption("non-utf8 ObjectStoreManifest".into()))?;
        let v = json::parse(s)?;
        let epoch = v
            .get("epoch")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("manifest missing epoch".into()))?;
        let parent_epoch = v.get("parent_epoch").and_then(|x| x.as_u64()).unwrap_or(0);
        let flushed_lsn = v.get("flushed_lsn").and_then(|x| x.as_u64()).unwrap_or(0);
        let next_segment_id = v
            .get("next_segment_id")
            .and_then(|x| x.as_u64())
            .unwrap_or(1);
        let created_ns = v.get("created_ns").and_then(|x| x.as_u64()).unwrap_or(0);
        let writer_id = v
            .get("writer_id")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let commit_nonce = v
            .get("commit_nonce")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let segs_arr = v
            .get("segments")
            .and_then(|x| x.as_array())
            .ok_or_else(|| DbError::Corruption("manifest missing segments array".into()))?;
        let mut segments = Vec::with_capacity(segs_arr.len());
        for sv in segs_arr {
            segments.push(ManifestSegmentEntry::from_json(sv)?);
        }
        let mut segment_list_refs = Vec::new();
        if let Some(parr) = v.get("segment_list_refs").and_then(|x| x.as_array()) {
            for pv in parr {
                if let Some(k) = pv.as_str() {
                    segment_list_refs.push(k.to_string());
                }
            }
        }
        let mut eval_ssts = Vec::new();
        if let Some(earr) = v.get("eval_ssts").and_then(|x| x.as_array()) {
            for ev in earr {
                eval_ssts.push(ManifestEvalSstEntry::from_json(ev)?);
            }
        }
        let mut retired_segments = Vec::new();
        if let Some(rarr) = v.get("retired_segments").and_then(|x| x.as_array()) {
            for rv in rarr {
                retired_segments.push(RetiredSegmentEntry::from_json(rv)?);
            }
        }
        Ok(Self {
            epoch,
            parent_epoch,
            flushed_lsn,
            next_segment_id,
            created_ns,
            writer_id,
            commit_nonce,
            segments,
            segment_list_refs,
            eval_ssts,
            retired_segments,
        })
    }
}

/// Manages versioned manifests under `{prefix}/manifests/v{epoch:016}.json` using S3 conditional CAS
/// plus an O(1) `{prefix}/manifests/_latest` hint pointer with forward `HEAD` probing!
pub struct ManifestCatalog {
    store: Arc<dyn ObjectStore>,
    prefix: String,
}

impl ManifestCatalog {
    pub fn new(store: Arc<dyn ObjectStore>, prefix: impl Into<String>) -> Self {
        let clean = prefix.into().trim_matches('/').to_string();
        Self {
            store,
            prefix: if clean.is_empty() {
                "trajectdb".into()
            } else {
                clean
            },
        }
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub fn manifest_key(&self, epoch: u64) -> String {
        format!("{}/manifests/v{epoch:016}.json", self.prefix)
    }

    pub fn latest_hint_key(&self) -> String {
        format!("{}/manifests/_latest", self.prefix)
    }

    /// Monotonic pruned-epoch floor key (`{prefix}/manifests/_floor`): prevents a heavily stalled
    /// writer from committing into an already-pruned historical epoch slot (even when `min_age_ns == 0`).
    pub fn floor_hint_key(&self) -> String {
        format!("{}/manifests/_floor", self.prefix)
    }

    pub fn segment_key(&self, segment_id: u64) -> String {
        let nonce = SpanId::new_random().to_hex();
        format!("{}/segments/seg_{segment_id:08}_{nonce}.tseg", self.prefix)
    }

    /// O(1) discovery of the highest committed manifest epoch:
    /// 1. Reads `{prefix}/manifests/_latest` hint and probes `epoch+1, epoch+2, ...` via cheap `HEAD`
    ///    (`exists`) until the first miss (zero unbounded S3 `LIST` scans!).
    /// 2. Falls back to `store.list` ONLY when `_latest` hint is absent or stale beyond probe window.
    pub fn load_latest(&self) -> Result<Option<ObjectStoreManifest>> {
        let hint_key = self.latest_hint_key();
        if let Ok(hint_bytes) = self.store.get(&hint_key)
            && let Ok(s) = std::str::from_utf8(&hint_bytes)
            && let Ok(hint_epoch) = s.trim().parse::<u64>()
            && hint_epoch >= 1
        {
            let mut best = hint_epoch;
            if self.store.exists(&self.manifest_key(best))? {
                // True exponential + binary forward probe (O(log gap) HEADs — zero O(N) S3 LIST!)
                let mut step = 1u64;
                while self.store.exists(&self.manifest_key(best + step))? {
                    best += step;
                    step = step.saturating_mul(2);
                }
                // Binary search within (best, best + step)
                let mut lo = best;
                let mut hi = best + step;
                while lo + 1 < hi {
                    let mid = lo + (hi - lo) / 2;
                    if self.store.exists(&self.manifest_key(mid))? {
                        lo = mid;
                    } else {
                        hi = mid;
                    }
                }
                best = lo;
                let key = self.manifest_key(best);
                let bytes = self.store.get(&key)?;
                let manifest = ObjectStoreManifest::from_json_bytes(&bytes)?;
                if manifest.epoch != best {
                    return Err(DbError::Corruption(format!(
                        "manifest epoch mismatch: key '{key}' implies {best}, payload says {}",
                        manifest.epoch
                    )));
                }
                if best > hint_epoch {
                    let _ = self.store.put(&hint_key, best.to_string().as_bytes());
                }
                return Ok(Some(manifest));
            }
        }

        // Cold-start / legacy bucket fallback: discover via LIST and seed `_latest` hint!
        let dir_prefix = format!("{}/manifests/", self.prefix);
        let keys = self.store.list(&dir_prefix)?;
        let mut best: Option<(u64, String)> = None;
        for k in keys {
            if let Some(ep) = parse_manifest_epoch(&k)
                && best.as_ref().is_none_or(|(b, _)| ep > *b)
            {
                best = Some((ep, k));
            }
        }
        let Some((expected_epoch, key)) = best else {
            return Ok(None);
        };
        let bytes = self.store.get(&key)?;
        let manifest = ObjectStoreManifest::from_json_bytes(&bytes)?;
        if manifest.epoch != expected_epoch {
            return Err(DbError::Corruption(format!(
                "manifest epoch mismatch: key '{key}' implies {expected_epoch}, payload says {}",
                manifest.epoch
            )));
        }
        let _ = self.store.put(&hint_key, expected_epoch.to_string().as_bytes());
        Ok(Some(manifest))
    }

    /// Prune historical `v{epoch}.json` manifests beyond the most recent `keep_last_n`
    /// whose `created_ns + min_age_ns <= now_ns`, AND safely garbage-collect expired unreferenced
    /// `part_{epoch}_{nonce}.json` manifest partition files (Iceberg orphan-file rule: NEVER deletes
    /// any partition with `part_epoch >= oldest_surviving_epoch`, nor if any surviving manifest failed to load!).
    pub fn prune_manifests(&self, keep_last_n: usize, min_age_ns: u64) -> Result<usize> {
        let keep_last_n = keep_last_n.max(1);
        let dir_prefix = format!("{}/manifests/", self.prefix);
        let keys = self.store.list(&dir_prefix)?;
        let mut epochs: Vec<(u64, String)> = Vec::new();
        let mut part_keys: Vec<(u64, String)> = Vec::new();
        for k in keys {
            if let Some(ep) = parse_manifest_epoch(&k) {
                epochs.push((ep, k));
            } else if let Some(pep) = parse_part_epoch(&k) {
                part_keys.push((pep, k));
            }
        }
        epochs.sort_by_key(|(ep, _)| *ep);
        let now_ns = now_unix_nanos();
        let cutoff = epochs.len().saturating_sub(keep_last_n);
        let mut pruned = 0usize;
        let mut live_refs: HashSet<String> = HashSet::new();
        let mut oldest_surviving_epoch: Option<u64> = None;
        let mut all_surviving_loaded = true;

        for (idx, (ep, key)) in epochs.iter().enumerate() {
            let loaded_manifest = self
                .store
                .get(key)
                .ok()
                .and_then(|bytes| ObjectStoreManifest::from_json_bytes(&bytes).ok());
            let should_delete = idx < cutoff
                && match (&loaded_manifest, min_age_ns) {
                    (_, 0) => true,
                    (Some(m), _) => m.created_ns.saturating_add(min_age_ns) <= now_ns,
                    (None, _) => false,
                };
            if should_delete && self.store.delete(key).is_ok() {
                pruned += 1;
            } else {
                oldest_surviving_epoch = Some(match oldest_surviving_epoch {
                    Some(cur) => cur.min(*ep),
                    None => *ep,
                });
                if let Some(m) = loaded_manifest {
                    for r in m.segment_list_refs {
                        live_refs.insert(r);
                    }
                } else {
                    all_surviving_loaded = false;
                }
            }
        }

        // Iceberg-safe orphan partition GC:
        // Only delete unreferenced `part_{epoch}_{nonce}.json` when:
        // 1. ALL surviving manifests loaded cleanly (so `live_refs` is 100% complete), AND
        // 2. `part_epoch < oldest_surviving_epoch` (so pre-commit in-flight writers targeting
        //    `latest_epoch + 1` or any epoch >= oldest_surviving_epoch can NEVER be raced!).
        if all_surviving_loaded
            && let Some(oldest_ep) = oldest_surviving_epoch
        {
            // Advance monotonic floor hint BEFORE deleting orphaned historical partition files so
            // any stalled writer targeting an epoch < oldest_ep is immediately rejected by try_commit!
            if pruned > 0 {
                let prev_floor = self
                    .store
                    .get(&self.floor_hint_key())
                    .ok()
                    .and_then(|b| std::str::from_utf8(&b).ok().and_then(|s| s.trim().parse::<u64>().ok()))
                    .unwrap_or(0);
                let new_floor = prev_floor.max(oldest_ep.saturating_sub(1));
                if new_floor > prev_floor {
                    let _ = self
                        .store
                        .put(&self.floor_hint_key(), new_floor.to_string().as_bytes());
                }
            }
            for (pep, pk) in part_keys {
                if pep < oldest_ep && !live_refs.contains(&pk) && self.store.delete(&pk).is_ok() {
                    pruned += 1;
                }
            }
        }
        Ok(pruned)
    }

    /// Atomically commit `manifest` at `manifest.epoch` using conditional `put_if_none_match`.
    /// On HTTP 412 OR ambiguous transport/5xx error (lost response!), reads back `manifest_key(epoch)`
    /// and verifies `commit_nonce` so a lost response is NEVER misclassified as a lost race!
    /// Refuses stale epochs at or below `_floor` or `_latest` so a stalled writer can NEVER commit
    /// into an already-pruned epoch slot.
    pub fn try_commit(&self, manifest: &ObjectStoreManifest) -> Result<bool> {
        if manifest.epoch == 0 {
            return Err(DbError::InvalidArgument(
                "manifest epoch must be >= 1".into(),
            ));
        }
        // Guard against stalled writers reusing an already-pruned or superseded epoch slot!
        if let Ok(b) = self.store.get(&self.floor_hint_key())
            && let Ok(s) = std::str::from_utf8(&b)
            && let Ok(floor_ep) = s.trim().parse::<u64>()
            && manifest.epoch <= floor_ep
        {
            return Ok(false);
        }
        if let Ok(b) = self.store.get(&self.latest_hint_key())
            && let Ok(s) = std::str::from_utf8(&b)
            && let Ok(latest_ep) = s.trim().parse::<u64>()
            && manifest.epoch < latest_ep
        {
            return Ok(false);
        }
        let key = self.manifest_key(manifest.epoch);
        let bytes = manifest.to_json_bytes();
        let committed = match self.store.put_if_none_match(&key, &bytes) {
            Ok(true) => true,
            Ok(false) => {
                // Verify whether OUR commit_nonce actually landed (e.g., proxy/retry ambiguity)
                !manifest.commit_nonce.is_empty()
                    && self
                        .store
                        .get(&key)
                        .ok()
                        .and_then(|b| ObjectStoreManifest::from_json_bytes(&b).ok())
                        .is_some_and(|existing| existing.commit_nonce == manifest.commit_nonce)
            }
            Err(e) => {
                // Ambiguous transport/5xx error: read back key to determine exact outcome!
                if !manifest.commit_nonce.is_empty()
                    && let Ok(existing_bytes) = self.store.get(&key)
                    && let Ok(existing) = ObjectStoreManifest::from_json_bytes(&existing_bytes)
                {
                    existing.commit_nonce == manifest.commit_nonce
                } else {
                    return Err(e);
                }
            }
        };
        if committed {
            let _ = self
                .store
                .put(&self.latest_hint_key(), manifest.epoch.to_string().as_bytes());
        }
        Ok(committed)
    }

    /// Atomically append newly uploaded remote segments using a CAS retry loop.
    pub fn append_segments_cas(
        &self,
        writer_id: &str,
        new_segments: &[ManifestSegmentEntry],
        flushed_lsn: u64,
        max_retries: usize,
    ) -> Result<ObjectStoreManifest> {
        self.append_entries_cas(writer_id, new_segments, &[], flushed_lsn, max_retries)
    }

    /// Freeze inline segments into an immutable sub-manifest partition object if inline length exceeds limit.
    fn maybe_partition_segments(
        &self,
        next_epoch: u64,
        mut segments: Vec<ManifestSegmentEntry>,
        mut refs: Vec<String>,
    ) -> Result<(Vec<ManifestSegmentEntry>, Vec<String>)> {
        if segments.len() > INLINE_MANIFEST_SEGMENTS_LIMIT {
            let nonce = SpanId::new_random().to_hex();
            let part_key = format!(
                "{}/manifests/part_{next_epoch:016}_{nonce}.json",
                self.prefix
            );
            let bytes = JsonValue::Array(segments.iter().map(|s| s.to_json()).collect())
                .to_canonical_string()
                .into_bytes();
            self.store.put(&part_key, &bytes)?;
            refs.push(part_key);
            segments.clear();
        }
        Ok((segments, refs))
    }

    /// Atomically append newly uploaded remote `.tseg` segments AND Eval LSM `.tsst` entries via CAS.
    pub fn append_entries_cas(
        &self,
        writer_id: &str,
        new_segments: &[ManifestSegmentEntry],
        new_eval_ssts: &[ManifestEvalSstEntry],
        flushed_lsn: u64,
        max_retries: usize,
    ) -> Result<ObjectStoreManifest> {
        for _attempt in 0..max_retries.max(1) {
            let base = self
                .load_latest()?
                .unwrap_or_else(|| ObjectStoreManifest::empty(writer_id));
            let mut merged = base.segments.clone();
            let existing_keys: HashSet<&str> =
                base.segments.iter().map(|s| s.object_key.as_str()).collect();
            let mut next_seg_id = base.next_segment_id;
            let mut max_lsn = base.flushed_lsn.max(flushed_lsn);
            for ns in new_segments {
                if !existing_keys.contains(ns.object_key.as_str()) {
                    merged.push(ns.clone());
                }
                next_seg_id = next_seg_id.max(ns.segment_id + 1);
                max_lsn = max_lsn.max(ns.max_lsn);
            }
            let (inline_segs, seg_refs) =
                self.maybe_partition_segments(base.epoch + 1, merged, base.segment_list_refs)?;
            let mut merged_eval = base.eval_ssts.clone();
            let existing_eval_keys: HashSet<&str> =
                base.eval_ssts.iter().map(|s| s.object_key.as_str()).collect();
            for es in new_eval_ssts {
                if !existing_eval_keys.contains(es.object_key.as_str()) {
                    merged_eval.push(es.clone());
                }
            }
            let next = ObjectStoreManifest {
                epoch: base.epoch + 1,
                parent_epoch: base.epoch,
                flushed_lsn: max_lsn,
                next_segment_id: next_seg_id,
                created_ns: now_unix_nanos(),
                writer_id: writer_id.to_string(),
                commit_nonce: SpanId::new_random().to_hex(),
                segments: inline_segs,
                segment_list_refs: seg_refs,
                eval_ssts: merged_eval,
                retired_segments: base.retired_segments,
            };
            if self.try_commit(&next)? {
                return Ok(next);
            }
        }
        Err(DbError::Storage(format!(
            "manifest CAS append exceeded {max_retries} retries due to contention"
        )))
    }
}

fn parse_segment_list_bytes(raw: &[u8]) -> Result<Vec<ManifestSegmentEntry>> {
    let text = std::str::from_utf8(raw)
        .map_err(|e| DbError::Corruption(format!("manifest partition utf8: {e}")))?;
    let v = json::parse(text)?;
    let arr = v
        .as_array()
        .ok_or_else(|| DbError::Corruption("manifest partition must be JSON array".into()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(ManifestSegmentEntry::from_json(item)?);
    }
    Ok(out)
}

fn parse_part_epoch(key: &str) -> Option<u64> {
    let fname = key.rsplit('/').next()?;
    let rest = fname.strip_prefix("part_")?.strip_suffix(".json")?;
    let epoch_str = rest.split('_').next()?;
    epoch_str.parse::<u64>().ok()
}

fn parse_manifest_epoch(key: &str) -> Option<u64> {
    let fname = key.rsplit('/').next()?;
    let inner = fname.strip_prefix('v')?.strip_suffix(".json")?;
    inner.parse::<u64>().ok()
}

#[derive(Debug, Clone)]
pub struct CompactionReport {
    pub committed: bool,
    pub cas_conflict: bool,
    pub base_epoch: u64,
    pub new_epoch: Option<u64>,
    pub input_segments: usize,
    pub compacted_rows: usize,
    pub output_key: Option<String>,
    pub retired_keys: Vec<String>,
}

/// Handle to a running continuous stateless compaction + deferred GC + manifest pruning daemon.
pub struct CompactorDaemonHandle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl CompactorDaemonHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    pub fn join(mut self) {
        self.stop();
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for CompactorDaemonHandle {
    fn drop(&mut self) {
        self.stop();
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

/// Maximum entries held in the compaction sliding dedup window (`~16 MiB` hard ceiling
/// regardless of total compaction row count at petabyte scale).
const DEFAULT_DEDUP_WINDOW_CAP: usize = 262_144;

/// Independent stateless distributed compaction worker operating purely over `ObjectStore` + scratch dir.
pub struct StatelessCompactor {
    pub worker_id: String,
    store: Arc<dyn ObjectStore>,
    catalog: ManifestCatalog,
    scratch_dir: PathBuf,
    key_ring: Option<KeyRing>,
    pub target_segment_rows: u64,
    /// Time bucket width (nanoseconds) for zonemap-preserving tiered compaction (default 1 hour).
    pub time_bucket_ns: u64,
    /// Tombstone retention TTL (nanoseconds relative to the manifest's max `start_ns`, default 7 days).
    /// When uncompacted time buckets exist in the manifest, winning tombstones younger than this TTL
    /// are retained as compact tombstone rows so older versions in other buckets NEVER resurrect!
    pub tombstone_ttl_ns: u64,
    /// Hard upper bound on sliding dedup window entries (consecutive duplicates are always caught in O(1)).
    dedup_window_cap: usize,
}

/// Default cross-bucket LWW tombstone retention window (7 days in nanoseconds).
pub const DEFAULT_TOMBSTONE_TTL_NS: u64 = 7 * 86_400 * 1_000_000_000;

impl StatelessCompactor {
    pub fn new(
        worker_id: impl Into<String>,
        store: Arc<dyn ObjectStore>,
        prefix: impl Into<String>,
        scratch_dir: impl AsRef<Path>,
        encryption_key: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::new_with_keyring(
            worker_id,
            store,
            prefix,
            scratch_dir,
            KeyRing::from_optional_key(encryption_key),
        )
    }

    pub fn new_with_keyring(
        worker_id: impl Into<String>,
        store: Arc<dyn ObjectStore>,
        prefix: impl Into<String>,
        scratch_dir: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        fs::create_dir_all(scratch_dir.as_ref())?;
        let catalog = ManifestCatalog::new(store.clone(), prefix);
        Ok(Self {
            worker_id: worker_id.into(),
            store,
            catalog,
            scratch_dir: scratch_dir.as_ref().to_path_buf(),
            key_ring,
            target_segment_rows: 131_072,
            time_bucket_ns: 3_600_000_000_000, // 1 hour
            tombstone_ttl_ns: DEFAULT_TOMBSTONE_TTL_NS,
            dedup_window_cap: DEFAULT_DEDUP_WINDOW_CAP,
        })
    }

    pub fn catalog(&self) -> &ManifestCatalog {
        &self.catalog
    }

    /// Spawn a continuous background compaction + deferred GC + manifest pruning daemon loop!
    pub fn spawn_daemon(
        self: Arc<Self>,
        interval: Duration,
        gc_grace_ns: u64,
        keep_manifests: usize,
        max_segments: usize,
        max_rows: usize,
    ) -> CompactorDaemonHandle {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let thread = thread::spawn(move || {
            let sleep_step = Duration::from_millis(100);
            while !stop_bg.load(Ordering::Acquire) {
                let _ = self.compact_with_retry(max_segments, max_rows, 4);
                let _ = self.gc_retired_segments(gc_grace_ns);
                let _ = self.catalog.prune_manifests(keep_manifests, gc_grace_ns);

                let mut slept = Duration::ZERO;
                while slept < interval && !stop_bg.load(Ordering::Acquire) {
                    let chunk = (interval - slept).min(sleep_step);
                    thread::sleep(chunk);
                    slept += chunk;
                }
            }
        });
        CompactorDaemonHandle {
            stop,
            thread: Some(thread),
        }
    }

    /// Execute one atomic CAS compaction round with time-bucketed size-tiered selection and DEFERRED GC:
    /// 1. Read latest manifest (`base_epoch`)
    /// 2. Pick up to `max_segments` small segments (`<= max_rows` combined), preferring same time bucket
    ///    so compaction preserves tight time-range zonemaps (falling back to adjacent small segments)
    /// 3. Merge into one compacted row-group `.tseg` and upload under a globally unique object key
    /// 4. Atomically commit `base_epoch + 1` (moving replaced keys into `retired_segments` tombstone queue!)
    /// 5. ONLY if `try_commit` conclusively reports `Ok(false)` (a DIFFERENT `commit_nonce` won),
    ///    delete our unreferenced orphan output `.tseg`! On ambiguous error, leave orphan for GC (zero data loss!).
    pub fn compact_once(&self, max_segments: usize, max_rows: usize) -> Result<CompactionReport> {
        let Some(base) = self.catalog.load_latest()? else {
            return Ok(CompactionReport {
                committed: false,
                cas_conflict: false,
                base_epoch: 0,
                new_epoch: None,
                input_segments: 0,
                compacted_rows: 0,
                output_key: None,
                retired_keys: Vec::new(),
            });
        };

        // Resolve full segment set across Iceberg-style partition refs + inline delta
        let all_base_segments = base.all_segments(self.store.as_ref())?;
        // Group candidate small segments by time bucket to preserve tight zonemaps; pick the
        // bucket with the most small segments (>= 2), else fall back to time-ordered small segments.
        let mut small: Vec<ManifestSegmentEntry> = all_base_segments
            .iter()
            .filter(|s| s.row_count < self.target_segment_rows)
            .cloned()
            .collect();
        small.sort_by_key(|s| (s.min_start_ns, s.row_count, s.segment_id));

        let bucket_ns = self.time_bucket_ns.max(1);
        let mut buckets: BTreeMap<u64, Vec<ManifestSegmentEntry>> = BTreeMap::new();
        for seg in &small {
            buckets.entry(seg.min_start_ns / bucket_ns).or_default().push(seg.clone());
        }
        let candidates: Vec<ManifestSegmentEntry> = buckets
            .into_values()
            .filter(|b| b.len() >= 2)
            .max_by_key(|b| b.len())
            .unwrap_or(small);

        let mut selected: Vec<ManifestSegmentEntry> = Vec::new();
        let mut selected_rows = 0usize;
        for seg in candidates {
            if !selected.is_empty()
                && (selected.len() >= max_segments
                    || selected_rows.saturating_add(seg.row_count as usize) > max_rows)
            {
                break;
            }
            selected_rows = selected_rows.saturating_add(seg.row_count as usize);
            selected.push(seg);
        }
        if selected.len() < 2 {
            return Ok(CompactionReport {
                committed: false,
                cas_conflict: false,
                base_epoch: base.epoch,
                new_epoch: None,
                input_segments: 0,
                compacted_rows: 0,
                output_key: None,
                retired_keys: Vec::new(),
            });
        }

        // Bounded streaming K-way row-group min-heap merge across sorted input segments:
        // pulls at most ONE compressed row group per input segment at a time (never loads all
        // input segments simultaneously into memory!), aligns per-trace `trace_proj` sort keys
        // with `ColumnarSegment::write`, deduplicates `(trace_id, span_id)` in strictly bounded
        // memory (O(1) `last_key` + bounded sliding window), and flushes bounded `.tseg` chunks!
        use std::collections::{BinaryHeap, HashMap, VecDeque};

        #[inline]
        fn span_proj_key(sp: &crate::model::span::Span) -> &str {
            sp.attributes
                .get("project_id")
                .or_else(|| sp.attributes.get("org_id"))
                .or_else(|| sp.attributes.get("workspace_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
        }

        struct SegRgCursor {
            seg: ColumnarSegment,
            rg_indices: VecDeque<u32>,
            legacy_done: bool,
            emitted_ord: usize,
            last_trace: Option<(crate::model::ids::TraceId, String)>,
            buf: VecDeque<(String, crate::model::span::Span)>,
        }
        impl SegRgCursor {
            fn refill_from_spans(&mut self, spans: Vec<crate::model::span::Span>) {
                if spans.is_empty() {
                    return;
                }
                // Match `ColumnarSegment::write`'s exact per-trace `trace_proj` sort key so
                // untagged spans inside a tagged trace stay monotonically sorted in the heap!
                let mut trace_proj: HashMap<crate::model::ids::TraceId, String> =
                    HashMap::with_capacity(spans.len() / 4 + 1);
                if let Some((prev_tid, prev_proj)) = &self.last_trace
                    && !prev_proj.is_empty()
                {
                    trace_proj.insert(*prev_tid, prev_proj.clone());
                }
                for s in &spans {
                    let pk = span_proj_key(s);
                    trace_proj
                        .entry(s.trace_id)
                        .and_modify(|cur| {
                            if cur.is_empty() && !pk.is_empty() {
                                *cur = pk.to_string();
                            }
                        })
                        .or_insert_with(|| pk.to_string());
                }
                if let Some(last_sp) = spans.last() {
                    let lp = trace_proj
                        .get(&last_sp.trace_id)
                        .cloned()
                        .unwrap_or_default();
                    self.last_trace = Some((last_sp.trace_id, lp));
                }
                for sp in spans {
                    let proj = trace_proj.get(&sp.trace_id).cloned().unwrap_or_default();
                    self.buf.push_back((proj, sp));
                }
            }

            fn next_span(&mut self) -> Result<Option<(String, crate::model::span::Span, usize)>> {
                if self.buf.is_empty() {
                    if self.seg.has_row_groups() {
                        if let Some(rg_idx) = self.rg_indices.pop_front() {
                            let spans = self.seg.read_row_group(rg_idx)?;
                            self.refill_from_spans(spans);
                        }
                    } else if !self.legacy_done {
                        self.legacy_done = true;
                        let spans = self.seg.read_all_spans()?;
                        self.refill_from_spans(spans);
                    }
                }
                Ok(self.buf.pop_front().map(|(proj, sp)| {
                    let ord = self.emitted_ord;
                    self.emitted_ord += 1;
                    (proj, sp, ord)
                }))
            }
        }
        #[inline]
        fn json_val_is_deleted(val: &JsonValue) -> bool {
            match val {
                JsonValue::Bool(b) => *b,
                JsonValue::Int(i) => *i != 0,
                JsonValue::Float(f) => *f != 0.0,
                JsonValue::String(s) => {
                    let t = s.trim();
                    t.eq_ignore_ascii_case("true") || t == "1"
                }
                _ => false,
            }
        }

        #[inline]
        fn span_lww_version(sp: &crate::model::span::Span) -> u64 {
            sp.attributes
                .get("_version")
                .and_then(|v| v.as_u64())
                .or_else(|| sp.attributes.get("_peerdb_version").and_then(|v| v.as_u64()))
                .unwrap_or(0)
        }

        #[inline]
        fn span_is_deleted(sp: &crate::model::span::Span) -> bool {
            sp.attributes
                .get("is_deleted")
                .or_else(|| sp.attributes.get("_peerdb_is_deleted"))
                .is_some_and(json_val_is_deleted)
        }

        #[inline]
        fn extract_attr_scope_from_cols(
            row_id: u32,
            col_proj: Option<&crate::storage::attr_store::DecodedAttrColumn>,
            col_tenant: Option<&crate::storage::attr_store::DecodedAttrColumn>,
            col_org: Option<&crate::storage::attr_store::DecodedAttrColumn>,
            col_ws: Option<&crate::storage::attr_store::DecodedAttrColumn>,
        ) -> String {
            for col in [col_proj, col_tenant, col_org, col_ws].into_iter().flatten() {
                if let Some(val) = col.get_row(row_id) {
                    match val {
                        JsonValue::String(s) if !s.trim().is_empty() => {
                            return s.trim().to_string();
                        }
                        JsonValue::Int(i) => return i.to_string(),
                        _ => {}
                    }
                }
            }
            String::new()
        }

        #[derive(Eq, PartialEq)]
        struct MergeHeapEntry {
            primary_project: String,
            trace_id: crate::model::ids::TraceId,
            start_ns: u64,
            span_id: SpanId,
            tenant_scope: String,
            raw_span_id: Option<String>,
            version: u64,
            is_deleted: bool,
            segment_id: u64,
            row_ord: usize,
            cursor_idx: usize,
        }
        impl Ord for MergeHeapEntry {
            fn cmp(&self, other: &Self) -> std::cmp::Ordering {
                // Reverse for min-heap matching `.tseg` physical sort order
                // `(trace_proj ASC, trace_id ASC, start_ns ASC, span_id ASC)`,
                // partitioning distinct `SpanLwwKey`s (`tenant_scope`, `raw_span_id`) cleanly,
                // and breaking duplicate `SpanLwwKey` ties by `lww_winner_replaces` order
                // (`version DESC, is_deleted DESC, segment_id DESC, row_ord DESC`)!
                other
                    .primary_project
                    .cmp(&self.primary_project)
                    .then_with(|| other.trace_id.cmp(&self.trace_id))
                    .then_with(|| other.start_ns.cmp(&self.start_ns))
                    .then_with(|| other.span_id.cmp(&self.span_id))
                    .then_with(|| other.tenant_scope.cmp(&self.tenant_scope))
                    .then_with(|| other.raw_span_id.cmp(&self.raw_span_id))
                    .then_with(|| self.version.cmp(&other.version))
                    .then_with(|| self.is_deleted.cmp(&other.is_deleted))
                    .then_with(|| self.segment_id.cmp(&other.segment_id))
                    .then_with(|| self.row_ord.cmp(&other.row_ord))
                    .then_with(|| other.cursor_idx.cmp(&self.cursor_idx))
            }
        }
        impl PartialOrd for MergeHeapEntry {
            fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }

        let mut cursors: Vec<SegRgCursor> = Vec::with_capacity(selected.len());
        let mut cursor_seg_ids: Vec<u64> = Vec::with_capacity(selected.len());
        let mut min_lsn = u64::MAX;
        let mut max_lsn = 0u64;
        for entry in &selected {
            let remote_seg = ColumnarSegment::open_remote_with_keyring(
                self.scratch_dir.join(&entry.filename),
                entry.object_key.clone(),
                entry.file_size_bytes,
                self.store.clone(),
                self.key_ring.clone(),
            )?;
            min_lsn = min_lsn.min(remote_seg.zonemap.min_lsn);
            max_lsn = max_lsn.max(entry.max_lsn).max(remote_seg.zonemap.max_lsn);
            let rg_indices: VecDeque<u32> = if remote_seg.has_row_groups() {
                let mut rgs: Vec<u32> = remote_seg
                    .read_row_group_dir()?
                    .into_iter()
                    .map(|rg| rg.rg_idx)
                    .collect();
                rgs.sort_unstable();
                rgs.into_iter().collect()
            } else {
                VecDeque::new()
            };
            cursors.push(SegRgCursor {
                seg: remote_seg,
                rg_indices,
                legacy_done: false,
                emitted_ord: 0,
                last_trace: None,
                buf: VecDeque::new(),
            });
            cursor_seg_ids.push(entry.segment_id);
        }
        if min_lsn == u64::MAX {
            min_lsn = 0;
        }

        // Global O(1)-per-span LWW winner index across the compaction batch (ONLY allocated when
        // input segments actually contain LWW attributes `_version` / `_peerdb_version` /
        // `is_deleted` / `_peerdb_is_deleted`, so non-LWW compactions pay ZERO extra RAM!).
        // Guarantees exact LWW deduplication & tombstone suppression EVEN WHEN `start_ns` changes
        // across versions and rows are non-adjacent in merge sort order or span chunk boundaries!
        let lww_probe_keys = [
            "_version".to_string(),
            "_peerdb_version".to_string(),
            "is_deleted".to_string(),
            "_peerdb_is_deleted".to_string(),
        ];
        let mut seg_lww_probe = Vec::with_capacity(cursors.len());
        let mut has_any_lww = false;
        for c in &cursors {
            let probed = c.seg.read_shredded_attributes(&lww_probe_keys)?;
            if probed.values().any(|col| !col.is_empty()) {
                has_any_lww = true;
            }
            seg_lww_probe.push(probed);
        }

        let mut seg_base_rank = vec![0usize; cursors.len()];
        let global_lww_winners: Option<HashMap<SpanLwwKey, (u64, bool, usize)>> = if has_any_lww {
            let mut order: Vec<(u64, usize)> = cursor_seg_ids
                .iter()
                .enumerate()
                .map(|(i, &sid)| (sid, i))
                .collect();
            order.sort_unstable();
            let mut next_rank = 0usize;
            for &(_, idx) in &order {
                seg_base_rank[idx] = next_rank;
                next_rank =
                    next_rank.saturating_add(cursors[idx].seg.zonemap.row_count as usize + 1);
            }

            let extra_attr_keys = [
                "project_id".to_string(),
                "tenant_id".to_string(),
                "org_id".to_string(),
                "workspace_id".to_string(),
                ATTR_RAW_SPAN_ID.to_string(),
            ];
            let mut winners: HashMap<SpanLwwKey, (u64, bool, usize)> =
                HashMap::with_capacity(selected_rows);

            for (idx, c) in cursors.iter().enumerate() {
                let cols = c
                    .seg
                    .read_projected_columns(ColMask(ColMask::TRACE_ID | ColMask::SPAN_ID))?;
                let trace_ids = cols.trace_ids.as_deref().ok_or_else(|| {
                    DbError::Corruption("compactor missing col_trace_ids projection".into())
                })?;
                let span_ids = cols.span_ids.as_deref().ok_or_else(|| {
                    DbError::Corruption("compactor missing col_span_ids projection".into())
                })?;
                let lww_cols = &seg_lww_probe[idx];
                let extra_cols = c.seg.read_shredded_attributes(&extra_attr_keys)?;
                let col_ver = lww_cols.get("_version");
                let col_pver = lww_cols.get("_peerdb_version");
                let col_del = lww_cols.get("is_deleted");
                let col_pdel = lww_cols.get("_peerdb_is_deleted");
                let col_proj = extra_cols.get("project_id");
                let col_tenant = extra_cols.get("tenant_id");
                let col_org = extra_cols.get("org_id");
                let col_ws = extra_cols.get("workspace_id");
                let col_raw_sid = extra_cols.get(ATTR_RAW_SPAN_ID);

                let mut live_ord = 0usize;
                let row_count = trace_ids.len().min(span_ids.len());
                for row_idx in 0..row_count {
                    if c.seg.is_row_deleted(row_idx) {
                        continue;
                    }
                    let r = row_idx as u32;
                    let tenant_scope = extract_attr_scope_from_cols(
                        r, col_proj, col_tenant, col_org, col_ws,
                    );
                    let raw_span_id = col_raw_sid
                        .and_then(|col| col.get_row(r))
                        .and_then(|v| match v {
                            JsonValue::String(s) if !s.is_empty() => Some(s),
                            _ => None,
                        });
                    let ver = col_ver
                        .and_then(|col| col.get_row(r))
                        .and_then(|v| v.as_u64())
                        .or_else(|| {
                            col_pver
                                .and_then(|col| col.get_row(r))
                                .and_then(|v| v.as_u64())
                        })
                        .unwrap_or(0);
                    let is_del = col_del
                        .and_then(|col| col.get_row(r))
                        .or_else(|| col_pdel.and_then(|col| col.get_row(r)))
                        .is_some_and(|v| json_val_is_deleted(&v));

                    let key = SpanLwwKey {
                        tenant_scope,
                        trace_id: trace_ids[row_idx],
                        span_id: span_ids[row_idx],
                        raw_span_id,
                    };
                    let rank = seg_base_rank[idx] + live_ord;
                    live_ord += 1;

                    winners
                        .entry(key)
                        .and_modify(|cur| {
                            if lww_winner_replaces(cur.0, cur.1, cur.2, ver, is_del, rank) {
                                *cur = (ver, is_del, rank);
                            }
                        })
                        .or_insert((ver, is_del, rank));
                }
            }
            Some(winners)
        } else {
            None
        };
        drop(seg_lww_probe);

        // Determine whether OTHER uncompacted segments / time buckets exist outside `selected`:
        // when uncompacted buckets exist, retain winning tombstones as compact tombstone rows
        // (until all buckets are compacted together OR the tombstone exceeds `tombstone_ttl_ns`)
        // so older live versions in other time buckets NEVER resurrect!
        let has_uncompacted_segments = selected.len() < all_base_segments.len();
        let catalog_max_start_ns = all_base_segments
            .iter()
            .map(|s| s.max_start_ns)
            .max()
            .unwrap_or(0);

        let mut heap: BinaryHeap<MergeHeapEntry> = BinaryHeap::new();
        let mut head_spans: Vec<Option<crate::model::span::Span>> = vec![None; cursors.len()];
        for (idx, slot) in head_spans.iter_mut().enumerate() {
            if let Some((proj, sp, row_ord)) = cursors[idx].next_span()? {
                heap.push(MergeHeapEntry {
                    primary_project: proj,
                    trace_id: sp.trace_id,
                    start_ns: sp.start_ns,
                    span_id: sp.span_id,
                    tenant_scope: sp.tenant_scope(),
                    raw_span_id: sp.raw_span_id().map(|s| s.to_string()),
                    version: span_lww_version(&sp),
                    is_deleted: span_is_deleted(&sp),
                    segment_id: cursor_seg_ids[idx],
                    row_ord,
                    cursor_idx: idx,
                });
                *slot = Some(sp);
            }
        }

        let chunk_limit = self.target_segment_rows.max(1) as usize;
        let mut next_seg_id = base.next_segment_id.max(
            all_base_segments
                .iter()
                .map(|s| s.segment_id + 1)
                .max()
                .unwrap_or(1),
        );
        let run_nonce = SpanId::new_random().to_hex();
        let run_dir = self.scratch_dir.join(format!("run_{run_nonce}"));
        fs::create_dir_all(&run_dir)?;

        let mut out_batch: Vec<Option<crate::model::span::Span>> =
            Vec::with_capacity(selected_rows.min(chunk_limit));
        let mut live_in_batch = 0usize;
        let mut built_entries: Vec<ManifestSegmentEntry> = Vec::new();
        let mut uploaded_keys: Vec<String> = Vec::new();
        let mut total_compacted_rows = 0usize;
        // Strictly bounded tenant-isolated dedup for non-LWW runs (zero extra RAM vs LWW global winner map):
        // - O(1) consecutive `last_key` catches sorted duplicates across arbitrary petabyte runs
        // - Bounded FIFO sliding window (`<= dedup_window_cap`) catches out-of-order duplicates!
        struct LwwEntryMeta {
            version: u64,
            segment_id: u64,
            batch_slot: Option<usize>,
        }
        let dedup_cap = self.dedup_window_cap.max(1);
        let init_dedup_cap = if global_lww_winners.is_some() {
            0
        } else {
            selected_rows.min(dedup_cap)
        };
        let mut last_key: Option<(SpanLwwKey, u64, u64)> = None;
        let mut seen_meta: HashMap<SpanLwwKey, LwwEntryMeta> =
            HashMap::with_capacity(init_dedup_cap);
        let mut seen_order: VecDeque<SpanLwwKey> = VecDeque::with_capacity(init_dedup_cap);

        let flush_chunk = |batch: &mut Vec<Option<crate::model::span::Span>>,
                           live_cnt: &mut usize,
                           seen_meta: &mut HashMap<SpanLwwKey, LwwEntryMeta>,
                           seg_id: &mut u64,
                           built_entries: &mut Vec<ManifestSegmentEntry>,
                           uploaded_keys: &mut Vec<String>,
                           total_rows: &mut usize|
         -> Result<()> {
            let live_spans: Vec<crate::model::span::Span> = batch.drain(..).flatten().collect();
            *live_cnt = 0;
            for meta in seen_meta.values_mut() {
                meta.batch_slot = None;
            }
            if live_spans.is_empty() {
                return Ok(());
            }
            let sid = *seg_id;
            *seg_id += 1;
            let built = ColumnarSegment::write_with_keyring(
                &run_dir,
                sid,
                min_lsn,
                max_lsn,
                &live_spans,
                self.key_ring.clone(),
            )?;
            let raw_bytes = fs::read(&built.path)?;
            let tidx_local = crate::storage::fst_index::tidx_path_for_segment(&built.path);
            let tidx_bytes = if tidx_local.exists() {
                let bytes = fs::read(&tidx_local)?;
                let _ = fs::remove_file(&tidx_local);
                Some(bytes)
            } else {
                None
            };
            let _ = fs::remove_file(&built.path);
            let output_key = self.catalog.segment_key(sid);
            let output_filename = format!("seg_{sid:08}.tseg");
            self.store.put(&output_key, &raw_bytes)?;
            uploaded_keys.push(output_key.clone());
            // Upload Row-ID-aligned `.tidx` FST inverted index sidecar alongside compacted `.tseg`
            // so compacted remote segments retain full FST index acceleration immediately!
            if let Some(tb) = tidx_bytes {
                let tidx_key = crate::storage::fst_index::tidx_key_for_segment_key(&output_key);
                self.store.put(&tidx_key, &tb)?;
            }
            *total_rows += live_spans.len();
            built_entries.push(ManifestSegmentEntry {
                segment_id: sid,
                filename: output_filename,
                object_key: output_key,
                file_size_bytes: raw_bytes.len() as u64,
                row_count: built.zonemap.row_count as u64,
                min_start_ns: built.zonemap.min_start_ns,
                max_start_ns: built.zonemap.max_start_ns,
                min_lsn: built.zonemap.min_lsn,
                max_lsn: built.zonemap.max_lsn,
            });
            Ok(())
        };

        let merge_res: Result<()> = (|| {
            while let Some(top) = heap.pop() {
                let idx = top.cursor_idx;
                let ver = top.version;
                let seg_id = top.segment_id;
                let row_ord = top.row_ord;
                let sp = head_spans[idx].take().unwrap();
                if let Some((next_proj, next_sp, next_ord)) = cursors[idx].next_span()? {
                    heap.push(MergeHeapEntry {
                        primary_project: next_proj,
                        trace_id: next_sp.trace_id,
                        start_ns: next_sp.start_ns,
                        span_id: next_sp.span_id,
                        tenant_scope: next_sp.tenant_scope(),
                        raw_span_id: next_sp.raw_span_id().map(|s| s.to_string()),
                        version: span_lww_version(&next_sp),
                        is_deleted: span_is_deleted(&next_sp),
                        segment_id: cursor_seg_ids[idx],
                        row_ord: next_ord,
                        cursor_idx: idx,
                    });
                    head_spans[idx] = Some(next_sp);
                }
                let k = SpanLwwKey {
                    tenant_scope: top.tenant_scope,
                    trace_id: top.trace_id,
                    span_id: top.span_id,
                    raw_span_id: top.raw_span_id,
                };

                // Exact global LWW winner filter when LWW attributes exist on the compaction batch:
                // handles arbitrary `start_ns` shifts across versions AND retains compact winning
                // tombstones whenever uncompacted time buckets exist (preventing cross-bucket
                // resurrection until all buckets compact or tombstone TTL expires)!
                if let Some(ref winners) = global_lww_winners {
                    let rank = seg_base_rank[idx] + row_ord;
                    let Some(&(win_ver, win_del, win_rank)) = winners.get(&k) else {
                        continue;
                    };
                    if ver != win_ver || rank != win_rank {
                        continue;
                    }
                    let row_to_emit = if win_del {
                        let expired = self.tombstone_ttl_ns == 0
                            || catalog_max_start_ns.saturating_sub(sp.start_ns)
                                > self.tombstone_ttl_ns;
                        if has_uncompacted_segments && !expired {
                            sp.compact_tombstone_copy()
                        } else {
                            continue;
                        }
                    } else {
                        sp
                    };
                    out_batch.push(Some(row_to_emit));
                    live_in_batch += 1;
                    if live_in_batch >= chunk_limit {
                        flush_chunk(
                            &mut out_batch,
                            &mut live_in_batch,
                            &mut seen_meta,
                            &mut next_seg_id,
                            &mut built_entries,
                            &mut uploaded_keys,
                            &mut total_compacted_rows,
                        )?;
                    }
                    continue;
                }

                let is_del = span_is_deleted(&sp);

                // O(1) sorted consecutive fast-path: highest `(version, segment_id)` already popped first!
                if let Some((ref lk, lver, lseg)) = last_key
                    && lk == &k
                    && (ver, seg_id) <= (lver, lseg)
                {
                    continue;
                }

                if let Some(prev) = seen_meta.get(&k) {
                    if (ver, seg_id) <= (prev.version, prev.segment_id) {
                        continue;
                    }
                    let prev_slot = prev.batch_slot;
                    // Strictly newer `_version` (or newer segment tie-break) arrived out-of-order:
                    // supersede or physically drop the earlier buffered copy!
                    if let Some(slot) = prev_slot {
                        if is_del {
                            if out_batch[slot].take().is_some() {
                                live_in_batch = live_in_batch.saturating_sub(1);
                            }
                            seen_meta.insert(
                                k.clone(),
                                LwwEntryMeta {
                                    version: ver,
                                    segment_id: seg_id,
                                    batch_slot: None,
                                },
                            );
                        } else {
                            out_batch[slot] = Some(sp);
                            seen_meta.insert(
                                k.clone(),
                                LwwEntryMeta {
                                    version: ver,
                                    segment_id: seg_id,
                                    batch_slot: Some(slot),
                                },
                            );
                        }
                    } else if is_del {
                        seen_meta.insert(
                            k.clone(),
                            LwwEntryMeta {
                                version: ver,
                                segment_id: seg_id,
                                batch_slot: None,
                            },
                        );
                    } else {
                        let slot = out_batch.len();
                        out_batch.push(Some(sp));
                        live_in_batch += 1;
                        seen_meta.insert(
                            k.clone(),
                            LwwEntryMeta {
                                version: ver,
                                segment_id: seg_id,
                                batch_slot: Some(slot),
                            },
                        );
                    }
                    last_key = Some((k, ver, seg_id));
                    if live_in_batch >= chunk_limit {
                        flush_chunk(
                            &mut out_batch,
                            &mut live_in_batch,
                            &mut seen_meta,
                            &mut next_seg_id,
                            &mut built_entries,
                            &mut uploaded_keys,
                            &mut total_compacted_rows,
                        )?;
                    }
                    continue;
                }

                if seen_meta.len() >= dedup_cap
                    && let Some(evicted) = seen_order.pop_front()
                {
                    seen_meta.remove(&evicted);
                }
                seen_order.push_back(k.clone());
                last_key = Some((k.clone(), ver, seg_id));

                if is_del {
                    // Winning version is marked `is_deleted` -> physically drop span (and remember
                    // its version so older copies in lower-version segments are dropped too!).
                    seen_meta.insert(
                        k,
                        LwwEntryMeta {
                            version: ver,
                            segment_id: seg_id,
                            batch_slot: None,
                        },
                    );
                } else {
                    let slot = out_batch.len();
                    out_batch.push(Some(sp));
                    live_in_batch += 1;
                    seen_meta.insert(
                        k,
                        LwwEntryMeta {
                            version: ver,
                            segment_id: seg_id,
                            batch_slot: Some(slot),
                        },
                    );
                    if live_in_batch >= chunk_limit {
                        flush_chunk(
                            &mut out_batch,
                            &mut live_in_batch,
                            &mut seen_meta,
                            &mut next_seg_id,
                            &mut built_entries,
                            &mut uploaded_keys,
                            &mut total_compacted_rows,
                        )?;
                    }
                }
            }
            flush_chunk(
                &mut out_batch,
                &mut live_in_batch,
                &mut seen_meta,
                &mut next_seg_id,
                &mut built_entries,
                &mut uploaded_keys,
                &mut total_compacted_rows,
            )?;
            Ok(())
        })();
        let _ = fs::remove_dir_all(&run_dir);
        if let Err(e) = merge_res {
            for k in &uploaded_keys {
                let _ = self.store.delete(k);
                let _ = self
                    .store
                    .delete(&crate::storage::fst_index::tidx_key_for_segment_key(k));
            }
            return Err(e);
        }

        let output_key = uploaded_keys.first().cloned();
        let replaced_keys: HashSet<&str> =
            selected.iter().map(|s| s.object_key.as_str()).collect();
        let now_ns = now_unix_nanos();
        let next_epoch = base.epoch + 1;

        // Preserve unmodified Iceberg-style manifest partition files! Only rewrite a partition
        // if it actually contained one of the compacted segments (never collapses all partitions!).
        let mut kept_part_refs: Vec<String> = Vec::with_capacity(base.segment_list_refs.len());
        let mut inline_candidates: Vec<ManifestSegmentEntry> = Vec::new();
        for part_key in &base.segment_list_refs {
            let raw = self.store.get(part_key)?;
            let part_segs = parse_segment_list_bytes(&raw)?;
            let touched = part_segs
                .iter()
                .any(|s| replaced_keys.contains(s.object_key.as_str()));
            if !touched {
                kept_part_refs.push(part_key.clone());
            } else {
                for s in part_segs {
                    if !replaced_keys.contains(s.object_key.as_str()) {
                        inline_candidates.push(s);
                    }
                }
            }
        }
        for s in base.segments {
            if !replaced_keys.contains(s.object_key.as_str()) {
                inline_candidates.push(s);
            }
        }
        inline_candidates.extend(built_entries);
        let (inline_segs, seg_refs) =
            self.catalog
                .maybe_partition_segments(next_epoch, inline_candidates, kept_part_refs)?;
        let mut next_retired = base.retired_segments.clone();
        for s in &selected {
            next_retired.push(RetiredSegmentEntry {
                object_key: s.object_key.clone(),
                retired_at_ns: now_ns,
                retired_at_epoch: next_epoch,
            });
        }

        let next_manifest = ObjectStoreManifest {
            epoch: next_epoch,
            parent_epoch: base.epoch,
            flushed_lsn: base.flushed_lsn.max(max_lsn),
            next_segment_id: next_seg_id,
            created_ns: now_ns,
            writer_id: self.worker_id.clone(),
            commit_nonce: SpanId::new_random().to_hex(),
            segments: inline_segs,
            segment_list_refs: seg_refs,
            eval_ssts: base.eval_ssts,
            retired_segments: next_retired,
        };

        // Atomic S3 Conditional CAS commit with commit_nonce ambiguity resolution!
        let won_cas = self.catalog.try_commit(&next_manifest)?;
        if !won_cas {
            // Conclusively confirmed a DIFFERENT commit_nonce won `next_epoch` -> safe to remove our orphans!
            for k in &uploaded_keys {
                let _ = self.store.delete(k);
                let _ = self
                    .store
                    .delete(&crate::storage::fst_index::tidx_key_for_segment_key(k));
            }
            return Ok(CompactionReport {
                committed: false,
                cas_conflict: true,
                base_epoch: base.epoch,
                new_epoch: None,
                input_segments: selected.len(),
                compacted_rows: total_compacted_rows,
                output_key: None,
                retired_keys: Vec::new(),
            });
        }

        let retired_keys: Vec<String> = selected.into_iter().map(|s| s.object_key).collect();
        Ok(CompactionReport {
            committed: true,
            cas_conflict: false,
            base_epoch: base.epoch,
            new_epoch: Some(next_manifest.epoch),
            input_segments: retired_keys.len(),
            compacted_rows: total_compacted_rows,
            output_key,
            retired_keys,
        })
    }

    /// Deferred grace-period garbage collector: deletes ONLY retired segments whose
    /// `retired_at_ns + grace_period_ns <= now` AND are not active in the latest manifest,
    /// committing the updated manifest via CAS BEFORE physically removing objects!
    pub fn gc_retired_segments(&self, grace_period_ns: u64) -> Result<Vec<String>> {
        let Some(base) = self.catalog.load_latest()? else {
            return Ok(Vec::new());
        };
        let now_ns = now_unix_nanos();
        let all_active = base.all_segments(self.store.as_ref())?;
        let active: HashSet<&str> = all_active.iter().map(|s| s.object_key.as_str()).collect();
        let mut to_delete = Vec::new();
        let mut keep_retired = Vec::new();
        for r in &base.retired_segments {
            if !active.contains(r.object_key.as_str())
                && r.retired_at_ns.saturating_add(grace_period_ns) <= now_ns
            {
                to_delete.push(r.object_key.clone());
            } else {
                keep_retired.push(r.clone());
            }
        }
        if to_delete.is_empty() {
            return Ok(Vec::new());
        }
        let next = ObjectStoreManifest {
            epoch: base.epoch + 1,
            parent_epoch: base.epoch,
            flushed_lsn: base.flushed_lsn,
            next_segment_id: base.next_segment_id,
            created_ns: now_ns,
            writer_id: self.worker_id.clone(),
            commit_nonce: SpanId::new_random().to_hex(),
            segments: base.segments,
            segment_list_refs: base.segment_list_refs,
            eval_ssts: base.eval_ssts,
            retired_segments: keep_retired,
        };
        if !self.catalog.try_commit(&next)? {
            return Ok(Vec::new());
        }
        for k in &to_delete {
            let _ = self.store.delete(k);
            let _ = self
                .store
                .delete(&crate::storage::fst_index::tidx_key_for_segment_key(k));
        }
        Ok(to_delete)
    }

    /// Retry compaction on transient CAS conflicts up to `max_attempts`.
    pub fn compact_with_retry(
        &self,
        max_segments: usize,
        max_rows: usize,
        max_attempts: usize,
    ) -> Result<CompactionReport> {
        let mut last = None;
        for _ in 0..max_attempts.max(1) {
            let rep = self.compact_once(max_segments, max_rows)?;
            if !rep.cas_conflict {
                return Ok(rep);
            }
            last = Some(rep);
        }
        Ok(last.unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ids::TraceId;
    use crate::model::span::{Span, SpanKind, SpanStatus};
    use crate::storage::object_store::LocalFsObjectStore;

    fn make_test_span(
        trace_id: TraceId,
        span_id: SpanId,
        start_ns: u64,
        project_id: Option<&str>,
    ) -> Span {
        let mut attrs = BTreeMap::new();
        if let Some(p) = project_id {
            attrs.insert("project_id".into(), JsonValue::String(p.into()));
        }
        Span {
            trace_id,
            span_id,
            name: "op".into(),
            kind: SpanKind::Llm,
            start_ns,
            end_ns: start_ns + 1_000,
            status: SpanStatus::Ok,
            attributes: attrs,
            ..Default::default()
        }
    }

    fn publish_segment(
        store: &Arc<dyn ObjectStore>,
        catalog: &ManifestCatalog,
        tmp_dir: &Path,
        seg_id: u64,
        spans: &[Span],
    ) {
        let built = ColumnarSegment::write_with_keyring(tmp_dir, seg_id, seg_id, seg_id, spans, None)
            .unwrap();
        let raw = fs::read(&built.path).unwrap();
        let _ = fs::remove_file(&built.path);
        let key = catalog.segment_key(seg_id);
        store.put(&key, &raw).unwrap();
        let entry = ManifestSegmentEntry {
            segment_id: seg_id,
            filename: format!("seg_{seg_id:08}.tseg"),
            object_key: key,
            file_size_bytes: raw.len() as u64,
            row_count: built.zonemap.row_count as u64,
            min_start_ns: built.zonemap.min_start_ns,
            max_start_ns: built.zonemap.max_start_ns,
            min_lsn: built.zonemap.min_lsn,
            max_lsn: built.zonemap.max_lsn,
        };
        catalog
            .append_segments_cas("test-writer", &[entry], seg_id, 4)
            .unwrap();
    }

    #[test]
    fn test_compactor_bounded_dedup_window_and_mixed_trace_project_order() {
        let nonce = SpanId::new_random().to_hex();
        let base_dir = std::env::temp_dir().join(format!("trajectdb_compactor_unit_{nonce}"));
        let obj_dir = base_dir.join("obj");
        let seg_dir = base_dir.join("segs");
        let scratch_dir = base_dir.join("scratch");
        fs::create_dir_all(&seg_dir).unwrap();

        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        let prefix = "trajectdb/compactor_unit";
        let catalog = ManifestCatalog::new(store.clone(), prefix);
        let base_ns = 1_730_000_000_000_000_000u64;

        // Build 60 unique traces (each with 2 spans: one UNTAGGED earlier span + one TAGGED `proj_z`
        // later span so `ColumnarSegment::write` sorts BOTH under `trace_proj = "proj_z"`!).
        let mut all_spans = Vec::new();
        for i in 0..60u64 {
            let tid = TraceId::new_random();
            let s1 = make_test_span(tid, SpanId::new_random(), base_ns + i * 100, None);
            let s2 = make_test_span(tid, SpanId::new_random(), base_ns + i * 100 + 50, Some("proj_z"));
            all_spans.push(s1);
            all_spans.push(s2);
        }

        // Segment 1: all 120 spans; Segment 2: duplicate copy of all 120 spans!
        publish_segment(&store, &catalog, &seg_dir, 1, &all_spans);
        publish_segment(&store, &catalog, &seg_dir, 2, &all_spans);

        let mut compactor =
            StatelessCompactor::new("worker-bounded", store.clone(), prefix, &scratch_dir, None)
                .unwrap();
        // Tiny dedup window cap (far smaller than 120 rows!) proves sorted consecutive dedup +
        // aligned per-trace `trace_proj` sort keys eliminate ALL 120 duplicates with O(1) RAM!
        compactor.dedup_window_cap = 8;

        let report = compactor.compact_once(4, 100_000).unwrap();
        assert!(report.committed);
        assert_eq!(report.input_segments, 2);
        assert_eq!(
            report.compacted_rows, 120,
            "all 120 duplicate spans (including untagged spans inside tagged traces) must be deduplicated even with tiny bounded dedup window"
        );

        let _ = fs::remove_dir_all(&base_dir);
    }
}
