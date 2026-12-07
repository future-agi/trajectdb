//! 100% Stateless S3-Direct Micro-Segment Ingest Mode, Optimistic-CAS Incremental Delta
//! Manifests, KMS-Encrypted `.tseg` + `.tidx` (`TIXE`), Orphan GC, and Server-Ready Query
//! Hydration (`v0.8.0` -> `v0.9.0`).
//!
//! Architecture (zero external Postgres metastore, zero sticky pod volumes):
//! - **Sync-by-Default Durability (`StatelessDurability::Sync` | `Async`)**: `Sync` (default)
//!   flushes and awaits S3 `.tseg` + `.tidx` PUT and optimistic-CAS manifest commit before
//!   acknowledging writes (fail-closed on S3/CAS errors — never false-ACKs!). `Async` preserves
//!   fast micro-batch buffering with strictly bounded `max_retry_bytes` (HTTP 429 backpressure).
//! - **Incremental Delta Manifests + Periodic Full Snapshot Compaction**: Immutable versioned
//!   manifests at `<prefix>/stateless_manifests/v0000000001.json`, `v0000000002.json`, ... plus
//!   advisory `<prefix>/stateless_manifests/CURRENT` (strictly isolated from `compactor.rs`'s
//!   `<prefix>/manifests/`). Commits between checkpoints write compact `ManifestFormat::Delta`
//!   entries, automatically compacting to `ManifestFormat::Full` every `snapshot_every` versions
//!   (default `64`), while staying 100% backward compatible with `v0.8.0` full manifests.
//! - **KMS-Encrypted `.tseg` + `.tidx` (`TIXE`)**: Optional `Arc<KeyRing>` encrypts both micro-
//!   segments and `.tidx` FST inverted index sidecars end-to-end with downgrade protection.
//! - **Safe Grace-Period Orphan Segment GC**: Isolated under `<prefix>/stateless_segments/` with
//!   embedded UTC creation timestamps and snapshot-after-list barrier so in-flight, fresh, and
//!   manifest-referenced segments are never deleted.
//! - **Server-Ready `StatelessS3ServerEngine`**: Bundles ingestor + reader + object store with
//!   poll-TTL manifest refresh, `.tidx` FST range-GET search, coalesced S3 range-GET span reads
//!   backed by a bounded in-RAM LRU cache (ZERO local disk segment files!), and zone-map pruning.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::codec::base64::{base64_decode, base64_encode, hex_encode};
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::KeyRing;
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, Rng64, SpanId, TraceId};
use crate::model::span::{lww_winner_replaces, Span, SpanLwwKey};
use crate::storage::bloom::BloomFilter;
use crate::storage::columnar_seg::{ColumnarSegment, SegmentZoneMap};
use crate::storage::fst_index::{
    is_unicode_fold_queryable, tidx_key_for_segment_key, FstQueryScope, SegmentFstIndex,
};
use crate::storage::object_store::{
    plan_coalesced_ranges, ByteRange, CoalescedGetStats, ObjectStore,
    DEFAULT_COALESCE_MAX_GAP_BYTES, DEFAULT_COALESCE_MAX_MERGED_BYTES,
};

/// Default maximum optimistic-CAS retries with randomized backoff on manifest commit contention.
pub const DEFAULT_MAX_CAS_RETRIES: usize = 32;
/// Default upper bound on buffered + in-flight retry RAM before failing closed with backpressure (`32 MiB`).
pub const DEFAULT_MAX_RETRY_BYTES: usize = 32 * 1024 * 1024;
/// Default full-snapshot compaction cadence for incremental delta manifests (every 64 commits).
pub const DEFAULT_SNAPSHOT_EVERY: usize = 64;
/// Default manifest poll TTL in milliseconds for `StatelessS3ServerEngine::list_active_segments`.
pub const DEFAULT_MANIFEST_POLL_TTL_MS: u64 = 250;
/// Maximum number of remote `ColumnarSegment` / `SegmentFstIndex` metadata handles kept in RAM.
const MAX_REMOTE_HANDLE_CACHE_ENTRIES: usize = 1_024;
/// Threshold below which full-segment reads coalesce into a single range GET into RAM LRU cache.
const COALESCE_FULL_SEGMENT_THRESHOLD_BYTES: u64 = 512 * 1024;
/// Upper bound on unique trace capacity sized into inline manifest TraceId Bloom filters (~2 KiB max).
const MAX_INLINE_TRACE_BLOOM_ITEMS: usize = 1_600;
/// Maximum input segments merged in a single `compact_segments()` call to bound peak RAM.
const MAX_COMPACT_INPUT_SEGMENTS: usize = 256;

/// Write durability mode for stateless S3-direct ingest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StatelessDurability {
    /// Flush immediately and await S3 `.tseg`/`.tidx` PUT + optimistic-CAS manifest commit
    /// BEFORE returning `Ok`. Fails closed on any S3 or CAS error (zero false ACKs).
    #[default]
    Sync,
    /// Fast micro-batch buffering in RAM up to `max_batch_spans` / `max_batch_bytes` /
    /// `flush_interval_ms`, strictly bounded by `max_retry_bytes` (`DbError::ResourceExhausted`).
    Async,
}

impl StatelessDurability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sync => "sync",
            Self::Async => "async",
        }
    }

    pub fn parse_env(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sync" | "durable" | "strict" => Some(Self::Sync),
            "async" | "buffered" | "fast" => Some(Self::Async),
            _ => None,
        }
    }
}

/// Configuration for 100% stateless S3-direct ingest and query pods.
#[derive(Debug, Clone)]
pub struct StatelessS3Config {
    pub max_batch_spans: usize,
    pub max_batch_bytes: usize,
    /// Hard upper bound on RAM retained in the ingest/retry buffer during S3 outages or CAS contention;
    /// once reached, new writes fail closed with `DbError::ResourceExhausted` backpressure.
    pub max_retry_bytes: usize,
    pub flush_interval_ms: u64,
    pub local_cache_dir: PathBuf,
    pub max_cache_bytes: usize,
    pub prefix: String,
    /// Durability mode (`Sync` [default] or `Async`), env `TRAJECTDB_STATELESS_DURABILITY`.
    pub durability: StatelessDurability,
    /// Automatic full-snapshot compaction cadence (write `ManifestFormat::Full` every N versions;
    /// commits between checkpoints use compact `ManifestFormat::Delta`), default `64`,
    /// env `TRAJECTDB_STATELESS_SNAPSHOT_EVERY`.
    pub snapshot_every: usize,
    /// Poll TTL in milliseconds for caching `list_active_segments` manifest refreshes (`0` = always poll),
    /// default `250`, env `TRAJECTDB_STATELESS_MANIFEST_POLL_TTL_MS`.
    pub manifest_poll_ttl_ms: u64,
}

impl Default for StatelessS3Config {
    fn default() -> Self {
        Self {
            max_batch_spans: 4_096,
            max_batch_bytes: 8 * 1024 * 1024,
            max_retry_bytes: DEFAULT_MAX_RETRY_BYTES,
            flush_interval_ms: 5_000,
            local_cache_dir: std::env::temp_dir().join("trajectdb-stateless-cache"),
            max_cache_bytes: 256 * 1024 * 1024,
            prefix: "trajectdb".into(),
            durability: StatelessDurability::Sync,
            snapshot_every: DEFAULT_SNAPSHOT_EVERY,
            manifest_poll_ttl_ms: DEFAULT_MANIFEST_POLL_TTL_MS,
        }
    }
}

impl StatelessS3Config {
    pub fn new(prefix: impl Into<String>, local_cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            prefix: prefix.into(),
            local_cache_dir: local_cache_dir.into(),
            ..Self::default()
        }
    }

    pub fn with_max_retry_bytes(mut self, max_retry_bytes: usize) -> Self {
        self.max_retry_bytes = max_retry_bytes;
        self
    }

    pub fn with_durability(mut self, durability: StatelessDurability) -> Self {
        self.durability = durability;
        self
    }

    pub fn with_snapshot_every(mut self, snapshot_every: usize) -> Self {
        self.snapshot_every = snapshot_every.max(1);
        self
    }

    pub fn with_manifest_poll_ttl_ms(mut self, manifest_poll_ttl_ms: u64) -> Self {
        self.manifest_poll_ttl_ms = manifest_poll_ttl_ms;
        self
    }

    /// Construct a `StatelessS3Config` honoring standard `TRAJECTDB_STATELESS_*` environment variables.
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        let mut explicit_retry_bytes = false;
        if let Ok(v) = std::env::var("TRAJECTDB_STATELESS_PREFIX") {
            cfg.prefix = v;
        }
        if let Ok(v) = std::env::var("TRAJECTDB_STATELESS_CACHE_DIR")
            && !v.trim().is_empty()
        {
            cfg.local_cache_dir = PathBuf::from(v.trim());
        }
        if let Ok(v) = std::env::var("TRAJECTDB_STATELESS_MAX_CACHE_BYTES")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            cfg.max_cache_bytes = n;
        }
        if let Ok(v) = std::env::var("TRAJECTDB_STATELESS_MAX_BATCH_SPANS")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            cfg.max_batch_spans = n.max(1);
        }
        if let Ok(v) = std::env::var("TRAJECTDB_STATELESS_MAX_BATCH_BYTES")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            cfg.max_batch_bytes = n.max(1);
        }
        if let Ok(v) = std::env::var("TRAJECTDB_STATELESS_MAX_RETRY_BYTES")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            cfg.max_retry_bytes = n;
            explicit_retry_bytes = true;
        }
        if !explicit_retry_bytes {
            cfg.max_retry_bytes = cfg
                .max_retry_bytes
                .max(cfg.max_batch_bytes.saturating_mul(2));
        }
        if let Ok(v) = std::env::var("TRAJECTDB_STATELESS_FLUSH_INTERVAL_MS")
            && let Ok(n) = v.trim().parse::<u64>()
        {
            cfg.flush_interval_ms = n;
        }
        if let Ok(v) = std::env::var("TRAJECTDB_STATELESS_DURABILITY")
            && let Some(mode) = StatelessDurability::parse_env(&v)
        {
            cfg.durability = mode;
        }
        if let Ok(v) = std::env::var("TRAJECTDB_STATELESS_SNAPSHOT_EVERY")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            cfg.snapshot_every = n.max(1);
        }
        if let Ok(v) = std::env::var("TRAJECTDB_STATELESS_MANIFEST_POLL_TTL_MS")
            && let Ok(n) = v.trim().parse::<u64>()
        {
            cfg.manifest_poll_ttl_ms = n;
        }
        cfg
    }
}

fn join_prefix(prefix: &str, rel: &str) -> String {
    let p = prefix.trim_matches('/');
    let r = rel.trim_start_matches('/');
    if p.is_empty() {
        r.to_string()
    } else {
        format!("{p}/{r}")
    }
}

/// Canonical object key for immutable manifest snapshot/delta `version`
/// (`stateless_manifests/v0000000001.json`), strictly isolated from `compactor.rs`'s `manifests/`.
pub fn stateless_manifest_key(prefix: &str, version: u64) -> String {
    join_prefix(prefix, &format!("stateless_manifests/v{version:010}.json"))
}

/// Canonical object key for advisory latest-version pointer (`stateless_manifests/CURRENT`).
pub fn stateless_current_key(prefix: &str) -> String {
    join_prefix(prefix, "stateless_manifests/CURRENT")
}

/// Canonical prefix for stateless S3 micro-segments (`stateless_segments/`), strictly isolated
/// from `compactor.rs`'s `segments/` namespace for safe orphan GC.
pub fn stateless_segments_prefix(prefix: &str) -> String {
    join_prefix(prefix, "stateless_segments/")
}

/// Canonical object key for an immutable micro-segment (`stateless_segments/seg_<id>.tseg`).
pub fn stateless_segment_key(prefix: &str, segment_id: u64) -> String {
    join_prefix(
        prefix,
        &format!("stateless_segments/seg_{segment_id:016x}.tseg"),
    )
}

/// Canonical object key for an immutable timestamped micro-segment
/// (`stateless_segments/seg_<created_secs>_<id>.tseg`), enabling backend-agnostic grace-period GC.
pub fn stateless_segment_key_with_ts(prefix: &str, created_secs: u64, segment_id: u64) -> String {
    join_prefix(
        prefix,
        &format!("stateless_segments/seg_{created_secs:012}_{segment_id:016x}.tseg"),
    )
}

/// Canonical object key for an optional FST inverted index sidecar (`stateless_segments/seg_<id>.tidx`).
pub fn stateless_tidx_key(prefix: &str, segment_id: u64) -> String {
    join_prefix(
        prefix,
        &format!("stateless_segments/seg_{segment_id:016x}.tidx"),
    )
}

/// Canonical object key for an optional timestamped `.tidx` sidecar
/// (`stateless_segments/seg_<created_secs>_<id>.tidx`).
pub fn stateless_tidx_key_with_ts(prefix: &str, created_secs: u64, segment_id: u64) -> String {
    join_prefix(
        prefix,
        &format!("stateless_segments/seg_{created_secs:012}_{segment_id:016x}.tidx"),
    )
}

/// Extract the embedded UTC Unix-seconds creation timestamp from a timestamped stateless segment
/// or `.tidx` key (`seg_<created_secs>_<segment_id_hex>.{tseg|tidx}`).
pub fn parse_stateless_segment_timestamp_secs(key: &str) -> Option<u64> {
    let fname = key.rsplit('/').next()?;
    let stem = fname
        .strip_prefix("seg_")?
        .strip_suffix(".tseg")
        .or_else(|| fname.strip_prefix("seg_")?.strip_suffix(".tidx"))?;
    let (ts_str, id_hex) = stem.split_once('_')?;
    if ts_str.is_empty() || id_hex.is_empty() {
        return None;
    }
    if u64::from_str_radix(id_hex, 16).is_err() {
        return None;
    }
    ts_str.parse::<u64>().ok()
}

/// Canonical object key for a stateless control-plane/catalog state blob
/// (`<prefix>/stateless_state/{name}`), strictly validated against path traversal.
pub fn stateless_state_key(prefix: &str, name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid stateless state object name '{name}'"
        )));
    }
    Ok(join_prefix(prefix, &format!("stateless_state/{trimmed}")))
}

fn now_unix_secs() -> u64 {
    now_unix_nanos() / 1_000_000_000
}

/// Apply cross-segment LWW deduplication keyed by `SpanLwwKey` (tenant-isolated, lossless raw IDs),
/// using the crate-wide canonical [`lww_winner_replaces`] tie-breaker.
/// `ranked_spans` carries `(commit_rank, span)` where higher `commit_rank` represents later commits.
/// When `retain_tombstones` is `false`, winning tombstones are filtered out; when `true` (partial
/// compaction), winning tombstones are retained so older uncompacted segments cannot resurrect them.
fn dedup_lww_spans(ranked_spans: Vec<(usize, Span)>, retain_tombstones: bool) -> (Vec<Span>, usize) {
    if ranked_spans.is_empty() {
        return (Vec::new(), 0);
    }
    let mut winners: HashMap<SpanLwwKey, (u64, bool, usize, Span)> =
        HashMap::with_capacity(ranked_spans.len().min(65_536));
    let mut key_order: Vec<SpanLwwKey> = Vec::with_capacity(ranked_spans.len().min(65_536));

    for (rank, span) in ranked_spans {
        let key = span.lww_key();
        let ver = span.lww_version();
        let del = span.is_lww_deleted();
        match winners.get_mut(&key) {
            Some(entry) => {
                if lww_winner_replaces(entry.0, entry.1, entry.2, ver, del, rank) {
                    *entry = (ver, del, rank, span);
                }
            }
            None => {
                key_order.push(key.clone());
                winners.insert(key, (ver, del, rank, span));
            }
        }
    }

    let mut out = Vec::with_capacity(winners.len());
    let mut tombstones_retained = 0usize;
    for key in key_order {
        if let Some((_, del, _, span)) = winners.remove(&key) {
            if del {
                if retain_tombstones {
                    tombstones_retained += 1;
                    out.push(span);
                }
            } else {
                out.push(span);
            }
        }
    }
    (out, tombstones_retained)
}

/// Build a compact (~<= 2 KiB) inline Split-Block TraceId Bloom filter serialized as base64 for
/// zero-GET single-trace segment skipping in `StatelessSegmentMeta`.
fn build_inline_trace_bloom_b64(spans: &[Span]) -> Option<String> {
    if spans.is_empty() {
        return None;
    }
    let mut unique_traces: HashSet<[u8; 16]> = HashSet::with_capacity(spans.len().min(1024));
    for sp in spans {
        unique_traces.insert(sp.trace_id.0);
    }
    let cap = unique_traces.len().clamp(1, MAX_INLINE_TRACE_BLOOM_ITEMS);
    let mut bf = BloomFilter::with_capacity(cap, 10);
    for tid in unique_traces {
        bf.insert(&tid);
    }
    Some(base64_encode(&bf.encode()))
}

fn u64_to_json(v: u64) -> JsonValue {
    if v <= i64::MAX as u64 {
        JsonValue::Int(v as i64)
    } else {
        JsonValue::String(v.to_string())
    }
}

fn parse_string_vec(v: &JsonValue, field: &str) -> Vec<String> {
    v.get(field)
        .and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Immutable segment descriptor committed into [`StatelessManifest`], carrying inline zonemap
/// summaries and a compact TraceId Bloom filter for zero-GET pruning prior to fetching any `.tseg`
/// object from S3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatelessManifestSegment {
    pub segment_id: u64,
    pub object_key: String,
    pub tidx_object_key: Option<String>,
    pub file_size_bytes: u64,
    pub row_count: u64,
    pub min_ts: u64,
    pub max_ts: u64,
    pub pod_id: String,
    pub created_ns: u64,
    pub models: Vec<String>,
    pub providers: Vec<String>,
    pub agents: Vec<String>,
    pub tools: Vec<String>,
    pub experiments: Vec<String>,
    pub min_duration_ns: u64,
    pub max_duration_ns: u64,
    /// Optional compact Split-Block TraceId Bloom filter (base64-encoded, <= ~2 KiB) enabling
    /// zero-GET segment skipping on single-trace lookups (`read_trace_spans`).
    pub trace_bloom_b64: Option<String>,
    /// `true` if this segment contains at least one `is_deleted`/`_peerdb_is_deleted` tombstone
    /// row (ensuring cross-window deletes are always applied even when time-range pruning skips
    /// non-overlapping live segments).
    pub has_tombstones: bool,
    /// `true` if this segment contains any LWW version/tombstone attributes (`_version`,
    /// `_peerdb_version`, `is_deleted`, `_peerdb_is_deleted`), enabling sound cross-window LWW
    /// resolution even when an update shifts `start_ns` across time windows (zero overhead on
    /// non-LWW segments!).
    pub has_lww: bool,
}

impl StatelessManifestSegment {
    /// O(1) in-RAM TraceId Bloom filter check (returns `true` if the trace may exist in this
    /// segment or if this is a legacy manifest segment without an inline Bloom filter).
    pub fn may_contain_trace(&self, trace_id: &TraceId) -> bool {
        let Some(ref b64) = self.trace_bloom_b64 else {
            return true;
        };
        let Ok(raw) = base64_decode(b64) else {
            return true;
        };
        let Ok(bf) = BloomFilter::decode(&raw) else {
            return true;
        };
        bf.may_contain(&trace_id.0)
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("segment_id".into(), u64_to_json(self.segment_id));
        m.insert(
            "object_key".into(),
            JsonValue::String(self.object_key.clone()),
        );
        if let Some(ref tk) = self.tidx_object_key {
            m.insert("tidx_object_key".into(), JsonValue::String(tk.clone()));
        }
        m.insert("file_size_bytes".into(), u64_to_json(self.file_size_bytes));
        m.insert("row_count".into(), u64_to_json(self.row_count));
        m.insert("min_ts".into(), u64_to_json(self.min_ts));
        m.insert("max_ts".into(), u64_to_json(self.max_ts));
        m.insert("pod_id".into(), JsonValue::String(self.pod_id.clone()));
        m.insert("created_ns".into(), u64_to_json(self.created_ns));
        if !self.models.is_empty() {
            m.insert(
                "models".into(),
                JsonValue::Array(
                    self.models
                        .iter()
                        .map(|s| JsonValue::String(s.clone()))
                        .collect(),
                ),
            );
        }
        if !self.providers.is_empty() {
            m.insert(
                "providers".into(),
                JsonValue::Array(
                    self.providers
                        .iter()
                        .map(|s| JsonValue::String(s.clone()))
                        .collect(),
                ),
            );
        }
        if !self.agents.is_empty() {
            m.insert(
                "agents".into(),
                JsonValue::Array(
                    self.agents
                        .iter()
                        .map(|s| JsonValue::String(s.clone()))
                        .collect(),
                ),
            );
        }
        if !self.tools.is_empty() {
            m.insert(
                "tools".into(),
                JsonValue::Array(
                    self.tools
                        .iter()
                        .map(|s| JsonValue::String(s.clone()))
                        .collect(),
                ),
            );
        }
        if !self.experiments.is_empty() {
            m.insert(
                "experiments".into(),
                JsonValue::Array(
                    self.experiments
                        .iter()
                        .map(|s| JsonValue::String(s.clone()))
                        .collect(),
                ),
            );
        }
        m.insert("min_duration_ns".into(), u64_to_json(self.min_duration_ns));
        m.insert("max_duration_ns".into(), u64_to_json(self.max_duration_ns));
        if let Some(ref b64) = self.trace_bloom_b64 {
            m.insert("trace_bloom_b64".into(), JsonValue::String(b64.clone()));
        }
        if self.has_tombstones {
            m.insert("has_tombstones".into(), JsonValue::Bool(true));
        }
        if self.has_lww {
            m.insert("has_lww".into(), JsonValue::Bool(true));
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let segment_id = v
            .get("segment_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| {
                DbError::Corruption("stateless manifest segment missing segment_id".into())
            })?;
        let object_key = v
            .get("object_key")
            .and_then(|x| x.as_str())
            .ok_or_else(|| {
                DbError::Corruption("stateless manifest segment missing object_key".into())
            })?
            .to_string();
        let tidx_object_key = v
            .get("tidx_object_key")
            .and_then(|x| x.as_str())
            .map(str::to_string);
        let file_size_bytes = v
            .get("file_size_bytes")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| {
                DbError::Corruption("stateless manifest segment missing file_size_bytes".into())
            })?;
        let row_count = v.get("row_count").and_then(|x| x.as_u64()).unwrap_or(0);
        let min_ts = v.get("min_ts").and_then(|x| x.as_u64()).unwrap_or(0);
        let max_ts = v.get("max_ts").and_then(|x| x.as_u64()).unwrap_or(0);
        let pod_id = v
            .get("pod_id")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let created_ns = v.get("created_ns").and_then(|x| x.as_u64()).unwrap_or(0);
        let min_duration_ns = v
            .get("min_duration_ns")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let max_duration_ns = v
            .get("max_duration_ns")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let trace_bloom_b64 = v
            .get("trace_bloom_b64")
            .and_then(|x| x.as_str())
            .map(str::to_string);
        let has_tombstones = v
            .get("has_tombstones")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let has_lww = v
            .get("has_lww")
            .and_then(|x| x.as_bool())
            .unwrap_or(has_tombstones);
        Ok(Self {
            segment_id,
            object_key,
            tidx_object_key,
            file_size_bytes,
            row_count,
            min_ts,
            max_ts,
            pod_id,
            created_ns,
            models: parse_string_vec(v, "models"),
            providers: parse_string_vec(v, "providers"),
            agents: parse_string_vec(v, "agents"),
            tools: parse_string_vec(v, "tools"),
            experiments: parse_string_vec(v, "experiments"),
            min_duration_ns,
            max_duration_ns,
            trace_bloom_b64,
            has_tombstones,
            has_lww,
        })
    }
}

/// Public alias for segment metadata exposed by [`StatelessS3ServerEngine`].
pub type StatelessSegmentMeta = StatelessManifestSegment;

/// On-S3 payload format of an immutable versioned manifest file (`stateless_manifests/v{N:010}.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestFormat {
    /// Complete checkpoint containing every active segment (100% wire-compatible with `v0.8.0`).
    Full {
        segments: Vec<StatelessManifestSegment>,
    },
    /// Compact incremental delta relative to `base_version` (the latest `Full` snapshot <= `version - 1`).
    Delta {
        base_version: u64,
        added_segments: Vec<StatelessManifestSegment>,
        retired_segment_ids: Vec<u64>,
    },
}

/// Raw immutable manifest entry persisted at `stateless_manifests/v{version:010}.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatelessManifestEntry {
    pub version: u64,
    pub parent_version: u64,
    pub created_ns: u64,
    pub writer_pod_id: String,
    pub commit_nonce: String,
    pub format: ManifestFormat,
}

impl StatelessManifestEntry {
    pub fn is_full(&self) -> bool {
        matches!(self.format, ManifestFormat::Full { .. })
    }

    pub fn is_delta(&self) -> bool {
        matches!(self.format, ManifestFormat::Delta { .. })
    }

    pub fn to_json_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        m.insert("version".into(), u64_to_json(self.version));
        m.insert("parent_version".into(), u64_to_json(self.parent_version));
        m.insert("created_ns".into(), u64_to_json(self.created_ns));
        m.insert(
            "writer_pod_id".into(),
            JsonValue::String(self.writer_pod_id.clone()),
        );
        m.insert(
            "commit_nonce".into(),
            JsonValue::String(self.commit_nonce.clone()),
        );
        match &self.format {
            ManifestFormat::Full { segments } => {
                m.insert("format".into(), JsonValue::String("full".into()));
                m.insert(
                    "segments".into(),
                    JsonValue::Array(segments.iter().map(|s| s.to_json()).collect()),
                );
            }
            ManifestFormat::Delta {
                base_version,
                added_segments,
                retired_segment_ids,
            } => {
                m.insert("format".into(), JsonValue::String("delta".into()));
                m.insert("base_version".into(), u64_to_json(*base_version));
                m.insert(
                    "added_segments".into(),
                    JsonValue::Array(added_segments.iter().map(|s| s.to_json()).collect()),
                );
                if !retired_segment_ids.is_empty() {
                    m.insert(
                        "retired_segment_ids".into(),
                        JsonValue::Array(
                            retired_segment_ids
                                .iter()
                                .map(|&id| u64_to_json(id))
                                .collect(),
                        ),
                    );
                }
            }
        }
        JsonValue::Object(m).to_canonical_string().into_bytes()
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(bytes)
            .map_err(|_| DbError::Corruption("non-utf8 StatelessManifestEntry".into()))?;
        let v = json::parse(s)?;
        let version = v
            .get("version")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("stateless manifest missing version".into()))?;
        let parent_version = v
            .get("parent_version")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let created_ns = v.get("created_ns").and_then(|x| x.as_u64()).unwrap_or(0);
        let writer_pod_id = v
            .get("writer_pod_id")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let commit_nonce = v
            .get("commit_nonce")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();

        let format_tag = v.get("format").and_then(|x| x.as_str());
        let is_delta = match format_tag {
            Some("delta") => true,
            Some("full") => false,
            Some(other) => {
                return Err(DbError::Corruption(format!(
                    "unsupported stateless manifest format '{other}'"
                )));
            }
            // Legacy v0.8.0 manifests omit `"format"` and carry `"segments"` directly.
            None => v.get("segments").is_none() && v.get("base_version").is_some(),
        };

        let format = if is_delta {
            let base_version = v
                .get("base_version")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| {
                    DbError::Corruption("stateless delta manifest missing base_version".into())
                })?;
            let added_arr = v
                .get("added_segments")
                .and_then(|x| x.as_array())
                .ok_or_else(|| {
                    DbError::Corruption("stateless delta manifest missing added_segments".into())
                })?;
            let mut added_segments = Vec::with_capacity(added_arr.len());
            for item in added_arr {
                added_segments.push(StatelessManifestSegment::from_json(item)?);
            }
            let retired_segment_ids = v
                .get("retired_segment_ids")
                .and_then(|x| x.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_u64()).collect())
                .unwrap_or_default();
            ManifestFormat::Delta {
                base_version,
                added_segments,
                retired_segment_ids,
            }
        } else {
            let segs_arr = v
                .get("segments")
                .and_then(|x| x.as_array())
                .ok_or_else(|| DbError::Corruption("stateless manifest missing segments".into()))?;
            let mut segments = Vec::with_capacity(segs_arr.len());
            for item in segs_arr {
                segments.push(StatelessManifestSegment::from_json(item)?);
            }
            ManifestFormat::Full { segments }
        };

        Ok(Self {
            version,
            parent_version,
            created_ns,
            writer_pod_id,
            commit_nonce,
            format,
        })
    }
}

/// Immutable, monotonically versioned resolved S3 manifest view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatelessManifest {
    pub version: u64,
    pub parent_version: u64,
    pub created_ns: u64,
    pub writer_pod_id: String,
    pub commit_nonce: String,
    pub segments: Vec<StatelessManifestSegment>,
}

impl StatelessManifest {
    pub fn empty(writer_pod_id: impl Into<String>) -> Self {
        Self {
            version: 0,
            parent_version: 0,
            created_ns: now_unix_nanos(),
            writer_pod_id: writer_pod_id.into(),
            commit_nonce: SpanId::new_random().to_hex(),
            segments: Vec::new(),
        }
    }

    pub fn to_json_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        m.insert("version".into(), u64_to_json(self.version));
        m.insert("parent_version".into(), u64_to_json(self.parent_version));
        m.insert("created_ns".into(), u64_to_json(self.created_ns));
        m.insert(
            "writer_pod_id".into(),
            JsonValue::String(self.writer_pod_id.clone()),
        );
        m.insert(
            "commit_nonce".into(),
            JsonValue::String(self.commit_nonce.clone()),
        );
        m.insert(
            "segments".into(),
            JsonValue::Array(self.segments.iter().map(|s| s.to_json()).collect()),
        );
        JsonValue::Object(m).to_canonical_string().into_bytes()
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        let entry = StatelessManifestEntry::from_json_bytes(bytes)?;
        match entry.format {
            ManifestFormat::Full { segments } => Ok(Self {
                version: entry.version,
                parent_version: entry.parent_version,
                created_ns: entry.created_ns,
                writer_pod_id: entry.writer_pod_id,
                commit_nonce: entry.commit_nonce,
                segments,
            }),
            ManifestFormat::Delta { .. } => Err(DbError::Corruption(format!(
                "expected full StatelessManifest at v{}, found delta entry (use load_latest_stateless_manifest to resolve)",
                entry.version
            ))),
        }
    }
}

/// Cached resolved manifest state including the version of the most recent `Full` snapshot,
/// allowing incremental delta polls and compaction cadence tracking without re-reading history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedManifestState {
    pub manifest: StatelessManifest,
    pub last_full_version: u64,
}

fn apply_manifest_entry(state: &mut ResolvedManifestState, entry: StatelessManifestEntry) {
    match entry.format {
        ManifestFormat::Full { segments } => {
            state.last_full_version = entry.version;
            state.manifest = StatelessManifest {
                version: entry.version,
                parent_version: entry.parent_version,
                created_ns: entry.created_ns,
                writer_pod_id: entry.writer_pod_id,
                commit_nonce: entry.commit_nonce,
                segments,
            };
        }
        ManifestFormat::Delta {
            base_version,
            added_segments,
            retired_segment_ids,
        } => {
            if !retired_segment_ids.is_empty() {
                let retired: HashSet<u64> = retired_segment_ids.into_iter().collect();
                state
                    .manifest
                    .segments
                    .retain(|s| !retired.contains(&s.segment_id));
            }
            for seg in added_segments {
                let exists = state
                    .manifest
                    .segments
                    .iter()
                    .any(|s| s.object_key == seg.object_key || s.segment_id == seg.segment_id);
                if !exists {
                    state.manifest.segments.push(seg);
                }
            }
            if state.last_full_version == 0 {
                state.last_full_version = base_version;
            }
            state.manifest.version = entry.version;
            state.manifest.parent_version = entry.parent_version;
            state.manifest.created_ns = entry.created_ns;
            state.manifest.writer_pod_id = entry.writer_pod_id;
            state.manifest.commit_nonce = entry.commit_nonce;
        }
    }
}

fn read_manifest_entry(
    store: &dyn ObjectStore,
    prefix: &str,
    version: u64,
) -> Result<StatelessManifestEntry> {
    let key = stateless_manifest_key(prefix, version);
    let bytes = store.get(&key)?;
    let entry = StatelessManifestEntry::from_json_bytes(&bytes)?;
    if entry.version != version {
        return Err(DbError::Corruption(format!(
            "stateless manifest version mismatch: key '{key}' implies {version}, payload says {}",
            entry.version
        )));
    }
    Ok(entry)
}

fn parse_manifest_version_from_key(key: &str) -> Option<u64> {
    let fname = key.rsplit('/').next()?;
    let digits = fname.strip_prefix('v')?.strip_suffix(".json")?;
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()
}

/// Linearizable discovery of the highest committed manifest version number (plus the current
/// advisory `CURRENT` hint) using O(log gap) exponential + binary `exists` probes, falling back
/// to `list` under `stateless_manifests/` only on cold start when `CURRENT` is absent and `v1`
/// does not exist.
fn discover_latest_manifest_version(
    store: &dyn ObjectStore,
    prefix: &str,
    known_min_version: u64,
) -> Result<Option<(u64, u64)>> {
    let current_key = stateless_current_key(prefix);
    let hint_version = store
        .get(&current_key)
        .ok()
        .and_then(|b| std::str::from_utf8(&b).ok().and_then(|s| s.trim().parse::<u64>().ok()))
        .unwrap_or(0);

    let mut start = hint_version.max(known_min_version);
    if start == 0 && store.exists(&stateless_manifest_key(prefix, 1))? {
        start = 1;
    }

    if start >= 1 && store.exists(&stateless_manifest_key(prefix, start))? {
        let mut best = start;
        let mut step = 1u64;
        while store.exists(&stateless_manifest_key(prefix, best.saturating_add(step)))? {
            best = best.saturating_add(step);
            step = step.saturating_mul(2).max(1);
        }
        let mut lo = best;
        let mut hi = best.saturating_add(step);
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            if store.exists(&stateless_manifest_key(prefix, mid))? {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        return Ok(Some((lo, hint_version)));
    }

    // Fallback discovery via LIST (isolated strictly under `stateless_manifests/`).
    let list_prefix = join_prefix(prefix, "stateless_manifests/");
    let keys = store.list(&list_prefix)?;
    let mut best: Option<u64> = None;
    for k in keys {
        if let Some(ver) = parse_manifest_version_from_key(&k)
            && best.is_none_or(|b| ver > b)
        {
            best = Some(ver);
        }
    }
    Ok(best.map(|ver| (ver, hint_version)))
}

/// Resolve `target_version` cleanly from either a `ManifestFormat::Full` checkpoint or a
/// `ManifestFormat::Delta` chain, reusing `cached` whenever possible so incremental polls fetch
/// ONLY newly committed delta file(s).
fn resolve_manifest_version(
    store: &dyn ObjectStore,
    prefix: &str,
    target_version: u64,
    cached: Option<&ResolvedManifestState>,
) -> Result<ResolvedManifestState> {
    if let Some(c) = cached
        && c.manifest.version == target_version
    {
        return Ok(c.clone());
    }

    let target_entry = read_manifest_entry(store, prefix, target_version)?;
    match &target_entry.format {
        ManifestFormat::Full { .. } => {
            let mut state = ResolvedManifestState {
                manifest: StatelessManifest::empty(""),
                last_full_version: target_version,
            };
            apply_manifest_entry(&mut state, target_entry);
            Ok(state)
        }
        ManifestFormat::Delta { base_version, .. } => {
            let mut base_ver = *base_version;
            if base_ver == 0 || base_ver >= target_version {
                return Err(DbError::Corruption(format!(
                    "invalid delta manifest base_version {base_ver} at v{target_version}"
                )));
            }

            // Incremental fast path: cached state is already at or past `base_ver` and < `target_version`,
            // so we only fetch newly committed delta(s) in `(cached.version + 1)..target_version`!
            if let Some(c) = cached
                && c.manifest.version >= base_ver
                && c.manifest.version < target_version
            {
                let mut state = c.clone();
                for ver in (c.manifest.version + 1)..target_version {
                    let entry = read_manifest_entry(store, prefix, ver)?;
                    apply_manifest_entry(&mut state, entry);
                }
                apply_manifest_entry(&mut state, target_entry);
                return Ok(state);
            }

            // Cold start (or cache older than latest Full snapshot): fetch base snapshot; if base
            // itself is defensively a delta, walk backwards to the nearest Full checkpoint.
            let mut fetched: BTreeMap<u64, StatelessManifestEntry> = BTreeMap::new();
            fetched.insert(target_version, target_entry);

            let mut hops = 0usize;
            let full_ver = loop {
                hops += 1;
                if hops > 4096 {
                    return Err(DbError::Corruption(
                        "stateless delta manifest chain exceeded 4096 hops without Full base snapshot".into(),
                    ));
                }
                let base_entry = read_manifest_entry(store, prefix, base_ver)?;
                match &base_entry.format {
                    ManifestFormat::Full { .. } => {
                        fetched.insert(base_ver, base_entry);
                        break base_ver;
                    }
                    ManifestFormat::Delta {
                        base_version: prev_base,
                        ..
                    } => {
                        let next_base = *prev_base;
                        if next_base == 0 || next_base >= base_ver {
                            return Err(DbError::Corruption(format!(
                                "invalid chained delta base_version {next_base} at v{base_ver}"
                            )));
                        }
                        fetched.insert(base_ver, base_entry);
                        base_ver = next_base;
                    }
                }
            };

            let mut state = ResolvedManifestState {
                manifest: StatelessManifest::empty(""),
                last_full_version: full_ver,
            };
            let full_entry = fetched.remove(&full_ver).ok_or_else(|| {
                DbError::Corruption(format!("missing resolved full base snapshot v{full_ver}"))
            })?;
            apply_manifest_entry(&mut state, full_entry);

            for ver in (full_ver + 1)..=target_version {
                let entry = if let Some(e) = fetched.remove(&ver) {
                    e
                } else {
                    read_manifest_entry(store, prefix, ver)?
                };
                apply_manifest_entry(&mut state, entry);
            }
            Ok(state)
        }
    }
}

/// Linearizable discovery & incremental resolution of the latest committed stateless manifest,
/// reusing `cached` in RAM so incremental polls only fetch new delta file(s).
pub fn load_latest_stateless_manifest_incremental(
    store: &dyn ObjectStore,
    prefix: &str,
    cached: Option<&ResolvedManifestState>,
    known_min_version: u64,
) -> Result<Option<ResolvedManifestState>> {
    let floor = known_min_version.max(cached.map(|c| c.manifest.version).unwrap_or(0));
    let Some((latest_ver, hint_version)) =
        discover_latest_manifest_version(store, prefix, floor)?
    else {
        return Ok(None);
    };
    let resolved = resolve_manifest_version(store, prefix, latest_ver, cached)?;
    if latest_ver > hint_version {
        let current_key = stateless_current_key(prefix);
        let _ = store.put(&current_key, latest_ver.to_string().as_bytes());
    }
    Ok(Some(resolved))
}

/// Linearizable discovery of the highest committed [`StatelessManifest`] snapshot under `prefix`.
///
/// Uses `stateless_manifests/CURRENT` (and `known_min_version`) plus O(log gap) exponential + binary
/// forward `exists` probes, resolving both legacy `v0.8.0` full manifests and `v0.9.0` incremental
/// delta manifests transparently! Falls back to `list` only on cold start when `CURRENT` is absent
/// and `v1` is not found.
pub fn load_latest_stateless_manifest(
    store: &dyn ObjectStore,
    prefix: &str,
    known_min_version: u64,
) -> Result<Option<StatelessManifest>> {
    Ok(
        load_latest_stateless_manifest_incremental(store, prefix, None, known_min_version)?
            .map(|r| r.manifest),
    )
}

/// Summary statistics returned by safe grace-period orphan segment garbage collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GcStats {
    pub manifest_version: u64,
    pub objects_scanned: usize,
    pub referenced_kept: usize,
    pub skipped_within_grace: usize,
    pub orphans_deleted: usize,
    pub tseg_deleted: usize,
    pub tidx_deleted: usize,
}

/// Summary statistics returned by [`StatelessS3Ingestor::compact_segments`] /
/// [`StatelessS3ServerEngine::compact_segments`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StatelessCompactStats {
    pub manifest_version: u64,
    pub input_segments: usize,
    pub input_rows: usize,
    pub output_rows: usize,
    pub tombstones_retained: usize,
    pub compacted_segment_key: Option<String>,
    pub retired_segment_ids: Vec<u64>,
}

/// Safe grace-period orphan segment GC over `<prefix>/stateless_segments/`:
///
/// 1. Lists all objects under `<prefix>/stateless_segments/` FIRST and records `now_secs`.
/// 2. Reads the latest resolved manifest + every manifest entry in the active delta chain
///    (`last_full_version..=latest_version`) AFTER listing (snapshot-after-list barrier so a
///    concurrent commit landing during `list` is guaranteed to be protected!).
/// 3. Prefers authoritative object-store server-side `LastModified` timestamps (`last_modified_secs`)
///    whenever available, falling back to the embedded UTC creation timestamp in the segment key!
/// 4. ONLY deletes `.tseg` / `.tidx` objects that are NOT referenced anywhere in the active
///    manifest or active delta chain AND whose age `>= grace_period_secs`!
///    Fresh, in-flight, or ambiguous-CAS objects within `grace_period_secs` are NEVER deleted.
pub fn gc_orphan_segments_with_last_modified<F>(
    store: &dyn ObjectStore,
    prefix: &str,
    grace_period_secs: u64,
    now_secs: u64,
    last_modified_secs: F,
) -> Result<GcStats>
where
    F: Fn(&str) -> Option<u64>,
{
    let seg_prefix = stateless_segments_prefix(prefix);
    let listed_keys = store.list(&seg_prefix)?;

    let mut referenced: HashSet<String> = HashSet::new();
    let mut manifest_version = 0u64;

    if let Some(resolved) = load_latest_stateless_manifest_incremental(store, prefix, None, 0)? {
        manifest_version = resolved.manifest.version;
        for seg in &resolved.manifest.segments {
            referenced.insert(seg.object_key.clone());
            referenced.insert(tidx_key_for_segment_key(&seg.object_key));
            if let Some(ref tk) = seg.tidx_object_key {
                referenced.insert(tk.clone());
            }
        }
        // Protect every segment referenced anywhere in the active base..=latest delta chain so
        // concurrent readers still replaying deltas never hit 404.
        let chain_start = resolved.last_full_version.max(1);
        for ver in chain_start..=manifest_version {
            if let Ok(entry) = read_manifest_entry(store, prefix, ver) {
                match entry.format {
                    ManifestFormat::Full { segments } => {
                        for seg in segments {
                            referenced.insert(seg.object_key.clone());
                            referenced.insert(tidx_key_for_segment_key(&seg.object_key));
                            if let Some(tk) = seg.tidx_object_key {
                                referenced.insert(tk);
                            }
                        }
                    }
                    ManifestFormat::Delta { added_segments, .. } => {
                        for seg in added_segments {
                            referenced.insert(seg.object_key.clone());
                            referenced.insert(tidx_key_for_segment_key(&seg.object_key));
                            if let Some(tk) = seg.tidx_object_key {
                                referenced.insert(tk);
                            }
                        }
                    }
                }
            }
        }
    }

    let mut stats = GcStats {
        manifest_version,
        ..GcStats::default()
    };

    for key in listed_keys {
        let is_tseg = key.ends_with(".tseg");
        let is_tidx = key.ends_with(".tidx");
        if !is_tseg && !is_tidx {
            continue;
        }
        stats.objects_scanned += 1;

        if referenced.contains(&key) {
            stats.referenced_kept += 1;
            continue;
        }

        // Prefer authoritative server-side `LastModified` over client-embedded filename timestamp
        // to eliminate client clock-skew premature deletions!
        let effective_ts = last_modified_secs(&key)
            .or_else(|| parse_stateless_segment_timestamp_secs(&key));
        let expired = match effective_ts {
            Some(ts) => now_secs.saturating_sub(ts) >= grace_period_secs,
            // Fail closed for un-timestamped keys unless caller explicitly passes grace_period_secs == 0.
            None => grace_period_secs == 0,
        };
        if !expired {
            stats.skipped_within_grace += 1;
            continue;
        }

        store.delete(&key)?;
        stats.orphans_deleted += 1;
        if is_tseg {
            stats.tseg_deleted += 1;
        } else if is_tidx {
            stats.tidx_deleted += 1;
        }
    }

    Ok(stats)
}

/// Safe grace-period orphan segment GC over `<prefix>/stateless_segments/` using embedded UTC
/// creation timestamps and the current wall clock.
pub fn gc_orphan_segments(
    store: &dyn ObjectStore,
    prefix: &str,
    grace_period_secs: u64,
) -> Result<GcStats> {
    gc_orphan_segments_with_last_modified(
        store,
        prefix,
        grace_period_secs,
        now_unix_secs(),
        |_| None,
    )
}

/// Receipt returned by [`StatelessS3Ingestor::ingest_spans`],
/// [`StatelessS3Ingestor::ingest_spans_sync`], and [`StatelessS3Ingestor::flush_now`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatelessFlushReceipt {
    pub flushed: bool,
    pub spans_accepted: usize,
    pub spans_flushed: usize,
    pub manifest_version: u64,
    pub segment_key: Option<String>,
    pub tidx_key: Option<String>,
    pub segment_id: Option<u64>,
    pub segment_bytes: u64,
    pub cas_retries: u32,
}

/// Durable commit receipt returned by [`StatelessS3Ingestor::ingest_spans_sync`].
pub type StatelessCommitReceipt = StatelessFlushReceipt;

/// Live operational counters for a [`StatelessS3Ingestor`] pod.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatelessIngestStats {
    pub spans_buffered: usize,
    pub bytes_buffered: usize,
    pub spans_ingested_total: u64,
    pub spans_flushed_total: u64,
    pub segments_flushed: u64,
    pub bytes_uploaded: u64,
    pub cas_commits: u64,
    pub delta_commits: u64,
    pub full_snapshot_commits: u64,
    pub cas_conflicts: u64,
    pub backpressure_rejections: u64,
    pub last_manifest_version: u64,
}

struct IngestBuffer {
    spans: Vec<Span>,
    approx_bytes: usize,
    in_flight_bytes: usize,
    oldest_insert: Option<Instant>,
}

impl IngestBuffer {
    fn new() -> Self {
        Self {
            spans: Vec::new(),
            approx_bytes: 0,
            in_flight_bytes: 0,
            oldest_insert: None,
        }
    }

    fn reserved_bytes(&self) -> usize {
        self.approx_bytes.saturating_add(self.in_flight_bytes)
    }

    fn push_all_bounded(
        &mut self,
        incoming: Vec<Span>,
        incoming_bytes: usize,
        max_retry_bytes: usize,
    ) -> Result<usize> {
        let count = incoming.len();
        if count == 0 {
            return Ok(0);
        }
        if max_retry_bytes > 0 && self.reserved_bytes().saturating_add(incoming_bytes) > max_retry_bytes {
            return Err(DbError::ResourceExhausted(format!(
                "stateless ingest retry buffer cap exceeded: buffered={}B + in_flight={}B + incoming={}B > max_retry_bytes={}B (backpressure applied)",
                self.approx_bytes, self.in_flight_bytes, incoming_bytes, max_retry_bytes
            )));
        }
        if self.oldest_insert.is_none() {
            self.oldest_insert = Some(Instant::now());
        }
        self.approx_bytes = self.approx_bytes.saturating_add(incoming_bytes);
        self.spans.extend(incoming);
        Ok(count)
    }

    /// Re-queue a failed flush batch strictly within `max_retry_bytes`; fails closed with
    /// `DbError::ResourceExhausted` backpressure instead of allowing unbounded RAM growth.
    fn prepend_on_error(&mut self, mut failed: Vec<Span>, max_retry_bytes: usize) -> Result<()> {
        if failed.is_empty() {
            return Ok(());
        }
        let failed_bytes: usize = failed.iter().map(estimate_span_bytes).sum();
        if self.approx_bytes.saturating_add(failed_bytes) > max_retry_bytes {
            return Err(DbError::ResourceExhausted(format!(
                "stateless retry buffer cap exceeded on flush failure: buffered={}B + failed={}B > max_retry_bytes={}B (failing closed with backpressure)",
                self.approx_bytes, failed_bytes, max_retry_bytes
            )));
        }
        failed.append(&mut self.spans);
        self.spans = failed;
        self.approx_bytes = self.approx_bytes.saturating_add(failed_bytes);
        if self.oldest_insert.is_none() {
            self.oldest_insert = Some(Instant::now());
        }
        Ok(())
    }

    fn should_flush(&self, cfg: &StatelessS3Config) -> bool {
        if self.spans.is_empty() {
            return false;
        }
        let max_spans = cfg.max_batch_spans.max(1);
        let max_bytes = cfg.max_batch_bytes.max(1);
        if self.spans.len() >= max_spans || self.approx_bytes >= max_bytes {
            return true;
        }
        if cfg.flush_interval_ms == 0 {
            return true;
        }
        self.oldest_insert
            .is_some_and(|t| t.elapsed() >= Duration::from_millis(cfg.flush_interval_ms))
    }

    fn drain_for_flush(&mut self) -> (Vec<Span>, usize) {
        let bytes = self.approx_bytes;
        self.approx_bytes = 0;
        self.in_flight_bytes = self.in_flight_bytes.saturating_add(bytes);
        self.oldest_insert = None;
        (std::mem::take(&mut self.spans), bytes)
    }
}

struct InFlightBytesGuard<'a> {
    buffer: &'a Mutex<IngestBuffer>,
    bytes: usize,
    armed: bool,
}

impl<'a> InFlightBytesGuard<'a> {
    fn new(buffer: &'a Mutex<IngestBuffer>, bytes: usize) -> Self {
        Self {
            buffer,
            bytes,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for InFlightBytesGuard<'_> {
    fn drop(&mut self) {
        if self.armed
            && let Ok(mut g) = self.buffer.lock()
        {
            g.in_flight_bytes = g.in_flight_bytes.saturating_sub(self.bytes);
        }
    }
}

fn estimate_span_bytes(s: &Span) -> usize {
    let mut sz = 256usize;
    sz = sz.saturating_add(s.session_id.len());
    sz = sz.saturating_add(s.conversation_id.len());
    sz = sz.saturating_add(s.user_id.len());
    sz = sz.saturating_add(s.agent_name.len());
    sz = sz.saturating_add(s.name.len());
    sz = sz.saturating_add(s.provider.len());
    sz = sz.saturating_add(s.model.len());
    sz = sz.saturating_add(s.status_message.len());
    sz = sz.saturating_add(s.tool_name.len());
    sz = sz.saturating_add(s.output_text.len());
    sz = sz.saturating_add(s.tool_args.len());
    sz = sz.saturating_add(s.tool_result.len());
    for m in &s.input_messages {
        sz = sz.saturating_add(m.role.len() + m.content.len() + 16);
    }
    for (k, v) in &s.attributes {
        sz = sz.saturating_add(k.len() + v.to_canonical_string().len() + 8);
    }
    sz
}

fn generate_unique_segment_id() -> u64 {
    let mut buf = [0u8; 8];
    let raw = if getrandom::getrandom(&mut buf).is_ok() {
        u64::from_le_bytes(buf)
    } else {
        Rng64::from_entropy().next_u64()
    };
    // Keep within positive i64 range (63 bits of entropy, non-zero) for lossless JSON Int encoding.
    let masked = raw & 0x7FFF_FFFF_FFFF_FFFF;
    if masked == 0 { 1 } else { masked }
}

/// RAII guard guaranteeing ephemeral per-flush scratch directories are unlinked even on errors.
struct ScratchDirGuard(PathBuf);

impl Drop for ScratchDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct BgFlushHandle {
    stop: Arc<(Mutex<bool>, Condvar)>,
    join: Option<JoinHandle<()>>,
}

impl BgFlushHandle {
    fn shutdown(&mut self) {
        {
            let (lock, cvar) = &*self.stop;
            if let Ok(mut stopped) = lock.lock() {
                *stopped = true;
            }
            cvar.notify_all();
        }
        if let Some(jh) = self.join.take() {
            let _ = jh.join();
        }
    }
}

impl Drop for BgFlushHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct StatelessIngestorCore {
    store: Arc<dyn ObjectStore>,
    config: StatelessS3Config,
    pod_id: String,
    key_ring: Option<Arc<KeyRing>>,
    buffer: Mutex<IngestBuffer>,
    cached_manifest: RwLock<Option<ResolvedManifestState>>,
    max_cas_retries: usize,
    spans_ingested_total: AtomicU64,
    spans_flushed_total: AtomicU64,
    segments_flushed: AtomicU64,
    bytes_uploaded: AtomicU64,
    cas_commits: AtomicU64,
    delta_commits: AtomicU64,
    full_snapshot_commits: AtomicU64,
    cas_conflicts: AtomicU64,
    backpressure_rejections: AtomicU64,
    last_manifest_version: AtomicU64,
}

impl StatelessIngestorCore {
    fn flush_batch(&self, batch: Vec<Span>, batch_bytes: usize) -> Result<StatelessFlushReceipt> {
        let mut in_flight = InFlightBytesGuard::new(&self.buffer, batch_bytes);
        let res = self.flush_batch_inner(&batch);
        if let Ok(mut guard) = self.buffer.lock() {
            in_flight.disarm();
            guard.in_flight_bytes = guard.in_flight_bytes.saturating_sub(batch_bytes);
            if res.is_err()
                && let Err(cap_err) = guard.prepend_on_error(batch, self.config.max_retry_bytes)
            {
                self.backpressure_rejections.fetch_add(1, Ordering::Relaxed);
                return Err(cap_err);
            }
        }
        res
    }

    fn flush_if_due(&self) {
        let batch_to_flush = {
            let Ok(mut guard) = self.buffer.lock() else {
                return;
            };
            if guard.should_flush(&self.config) {
                Some(guard.drain_for_flush())
            } else {
                None
            }
        };
        if let Some((batch, batch_bytes)) = batch_to_flush {
            let _ = self.flush_batch(batch, batch_bytes);
        }
    }

    fn encode_and_upload_segment(
        &self,
        batch: &[Span],
    ) -> Result<(StatelessManifestSegment, u64, u64)> {
        let seg_id = generate_unique_segment_id();
        let scratch_base = if self.config.local_cache_dir.as_os_str().is_empty() {
            std::env::temp_dir()
        } else {
            self.config.local_cache_dir.clone()
        };
        let scratch_dir = scratch_base
            .join(".stateless_flush_scratch")
            .join(format!("seg_{seg_id:016x}_{}", SpanId::new_random().to_hex()));
        fs::create_dir_all(&scratch_dir)?;
        let _scratch_guard = ScratchDirGuard(scratch_dir.clone());

        let min_lsn = seg_id;
        let max_lsn = seg_id.saturating_add(batch.len() as u64);
        let kr_owned = self.key_ring.as_deref().cloned();
        let seg = ColumnarSegment::write_with_options(
            &scratch_dir,
            seg_id,
            min_lsn,
            max_lsn,
            batch,
            kr_owned,
            None,
            false,
        )?;

        let zm = seg.zonemap.clone();
        let seg_path = seg.path.clone();
        let tidx_path = seg_path.with_extension("tidx");
        let file_size_bytes = seg.file_size_bytes;

        let tseg_bytes = fs::read(&seg_path)?;
        let tidx_bytes = if tidx_path.exists() {
            Some(fs::read(&tidx_path)?)
        } else {
            None
        };

        // Release handle and unlink scratch files immediately before S3 upload!
        drop(seg);
        let _ = fs::remove_file(&seg_path);
        if tidx_path.exists() {
            let _ = fs::remove_file(&tidx_path);
        }

        let created_ns = now_unix_nanos();
        let created_secs = created_ns / 1_000_000_000;
        let seg_key = stateless_segment_key_with_ts(&self.config.prefix, created_secs, seg_id);
        self.store.put(&seg_key, &tseg_bytes)?;
        let mut uploaded_bytes = tseg_bytes.len() as u64;

        let tidx_key = if let Some(ref tb) = tidx_bytes {
            let tk = stateless_tidx_key_with_ts(&self.config.prefix, created_secs, seg_id);
            self.store.put(&tk, tb)?;
            uploaded_bytes = uploaded_bytes.saturating_add(tb.len() as u64);
            Some(tk)
        } else {
            None
        };

        let trace_bloom_b64 = build_inline_trace_bloom_b64(batch);
        let has_tombstones = batch.iter().any(Span::is_lww_deleted);
        let has_lww = has_tombstones || batch.iter().any(Span::has_lww_attrs);

        let seg_entry = StatelessManifestSegment {
            segment_id: seg_id,
            object_key: seg_key,
            tidx_object_key: tidx_key,
            file_size_bytes: file_size_bytes.max(tseg_bytes.len() as u64),
            row_count: zm.row_count as u64,
            min_ts: zm.min_start_ns,
            max_ts: zm.max_start_ns,
            pod_id: self.pod_id.clone(),
            created_ns,
            models: zm.models.into_iter().collect(),
            providers: zm.providers.into_iter().collect(),
            agents: zm.agents.into_iter().collect(),
            tools: zm.tools.into_iter().collect(),
            experiments: zm.experiments.into_iter().collect(),
            min_duration_ns: zm.min_duration_ns,
            max_duration_ns: zm.max_duration_ns,
            trace_bloom_b64,
            has_tombstones,
            has_lww,
        };
        Ok((seg_entry, tseg_bytes.len() as u64, uploaded_bytes))
    }

    fn flush_batch_inner(&self, batch: &[Span]) -> Result<StatelessFlushReceipt> {
        let (seg_entry, seg_bytes, uploaded_bytes) = self.encode_and_upload_segment(batch)?;
        let commit_res = self.commit_segment_cas(&seg_entry);
        match commit_res {
            Ok((manifest_version, cas_retries)) => {
                self.spans_flushed_total
                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
                self.segments_flushed.fetch_add(1, Ordering::Relaxed);
                self.bytes_uploaded
                    .fetch_add(uploaded_bytes, Ordering::Relaxed);
                self.cas_commits.fetch_add(1, Ordering::Relaxed);
                self.last_manifest_version
                    .fetch_max(manifest_version, Ordering::AcqRel);
                Ok(StatelessFlushReceipt {
                    flushed: true,
                    spans_accepted: batch.len(),
                    spans_flushed: batch.len(),
                    manifest_version,
                    segment_key: Some(seg_entry.object_key),
                    tidx_key: seg_entry.tidx_object_key,
                    segment_id: Some(seg_entry.segment_id),
                    segment_bytes: seg_bytes,
                    cas_retries,
                })
            }
            Err(e) => {
                // SAFETY (Ambiguous CAS Invariant): NEVER delete uploaded immutable `.tseg`/`.tidx`
                // objects when CAS fails or times out! A lost HTTP response or concurrent timeout
                // may still have landed on S3 — deleting `seg_key` would create a dangling manifest
                // pointer. Orphan cleanup is safely left to deferred grace-period GC.
                Err(e)
            }
        }
    }

    fn commit_segment_cas(&self, new_seg: &StatelessManifestSegment) -> Result<(u64, u32)> {
        self.commit_manifest_change_cas(Some(new_seg), &[], false, None)?
            .ok_or_else(|| {
                DbError::Storage(
                    "unexpected conflict abort on append-only stateless manifest commit".into(),
                )
            })
    }

    fn commit_manifest_change_cas(
        &self,
        new_seg: Option<&StatelessManifestSegment>,
        retired_ids: &[u64],
        force_full: bool,
        required_base_version: Option<u64>,
    ) -> Result<Option<(u64, u32)>> {
        let mut known_min = self.last_manifest_version.load(Ordering::Acquire);
        let mut conflicts = 0u32;
        let mut rng = Rng64::from_entropy();
        let snapshot_every = self.config.snapshot_every.max(1) as u64;
        let retired_set: HashSet<u64> = retired_ids.iter().copied().collect();

        for attempt in 0..self.max_cas_retries {
            let cached = self.cached_manifest.read().ok().and_then(|g| g.clone());
            let base_state = load_latest_stateless_manifest_incremental(
                self.store.as_ref(),
                &self.config.prefix,
                cached.as_ref(),
                known_min,
            )?
            .unwrap_or_else(|| ResolvedManifestState {
                manifest: StatelessManifest::empty(&self.pod_id),
                last_full_version: 0,
            });

            if let Some(seg) = new_seg
                && base_state
                    .manifest
                    .segments
                    .iter()
                    .any(|s| s.object_key == seg.object_key)
            {
                if let Ok(mut w) = self.cached_manifest.write()
                    && w.as_ref()
                        .is_none_or(|c| base_state.manifest.version >= c.manifest.version)
                {
                    *w = Some(base_state.clone());
                }
                return Ok(Some((base_state.manifest.version, conflicts)));
            }

            // Full compaction that dropped tombstones MUST abort if ANY new manifest version
            // landed since planning (otherwise concurrent flushes could resurrect deleted rows!).
            if let Some(req_ver) = required_base_version
                && base_state.manifest.version != req_ver
            {
                return Ok(None);
            }

            // Compaction retiring input segments MUST abort cleanly if ANY retired segment was
            // already compacted/retired by another pod (prevents 2x span duplication on CAS retry!).
            if !retired_set.is_empty() {
                let active_ids: HashSet<u64> = base_state
                    .manifest
                    .segments
                    .iter()
                    .map(|s| s.segment_id)
                    .collect();
                if !retired_set.iter().all(|id| active_ids.contains(id)) {
                    return Ok(None);
                }
            }

            let next_version = base_state.manifest.version + 1;
            let base_full_version = base_state.last_full_version;
            let write_full = force_full
                || next_version == 1
                || snapshot_every <= 1
                || base_full_version == 0
                || next_version.is_multiple_of(snapshot_every)
                || next_version.saturating_sub(base_full_version) >= snapshot_every;

            let commit_nonce = SpanId::new_random().to_hex();
            let created_ns = now_unix_nanos();

            let mut merged_segments: Vec<StatelessManifestSegment> = base_state
                .manifest
                .segments
                .iter()
                .filter(|s| !retired_set.contains(&s.segment_id))
                .cloned()
                .collect();
            let actually_retired: Vec<u64> = base_state
                .manifest
                .segments
                .iter()
                .filter(|s| retired_set.contains(&s.segment_id))
                .map(|s| s.segment_id)
                .collect();
            if let Some(seg) = new_seg {
                merged_segments.push(seg.clone());
            }

            let format = if write_full {
                ManifestFormat::Full {
                    segments: merged_segments.clone(),
                }
            } else {
                ManifestFormat::Delta {
                    base_version: base_full_version,
                    added_segments: new_seg.cloned().into_iter().collect(),
                    retired_segment_ids: actually_retired,
                }
            };

            let candidate = StatelessManifestEntry {
                version: next_version,
                parent_version: base_state.manifest.version,
                created_ns,
                writer_pod_id: self.pod_id.clone(),
                commit_nonce: commit_nonce.clone(),
                format,
            };

            let target_key = stateless_manifest_key(&self.config.prefix, next_version);
            let payload = candidate.to_json_bytes();

            let committed = match self.store.put_if_absent(&target_key, &payload) {
                Ok(true) => true,
                Ok(false) => {
                    // Conflict (or duplicate response): verify whether OUR commit_nonce won!
                    self.store
                        .get(&target_key)
                        .ok()
                        .and_then(|b| StatelessManifestEntry::from_json_bytes(&b).ok())
                        .is_some_and(|existing| existing.commit_nonce == candidate.commit_nonce)
                }
                Err(e) => {
                    // Ambiguous transport/5xx error: read back `target_key` to resolve outcome.
                    // If read-back ALSO fails (still ambiguous), return `Err(e)` without deleting
                    // the uploaded segment so a landed manifest can never point to a deleted object.
                    match self.store.get(&target_key) {
                        Ok(existing_bytes) => {
                            if let Ok(existing) =
                                StatelessManifestEntry::from_json_bytes(&existing_bytes)
                            {
                                existing.commit_nonce == candidate.commit_nonce
                            } else {
                                return Err(e);
                            }
                        }
                        Err(_) => return Err(e),
                    }
                }
            };

            if committed {
                let current_key = stateless_current_key(&self.config.prefix);
                let _ = self
                    .store
                    .put(&current_key, next_version.to_string().as_bytes());
                if write_full {
                    self.full_snapshot_commits.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.delta_commits.fetch_add(1, Ordering::Relaxed);
                }
                let committed_state = ResolvedManifestState {
                    manifest: StatelessManifest {
                        version: next_version,
                        parent_version: base_state.manifest.version,
                        created_ns,
                        writer_pod_id: self.pod_id.clone(),
                        commit_nonce,
                        segments: merged_segments,
                    },
                    last_full_version: if write_full {
                        next_version
                    } else {
                        base_full_version
                    },
                };
                if let Ok(mut w) = self.cached_manifest.write()
                    && w.as_ref()
                        .is_none_or(|c| committed_state.manifest.version >= c.manifest.version)
                {
                    *w = Some(committed_state);
                }
                return Ok(Some((next_version, conflicts)));
            }

            // Lost CAS race to another stateless pod: advance known floor, backoff with jitter, retry!
            conflicts = conflicts.saturating_add(1);
            self.cas_conflicts.fetch_add(1, Ordering::Relaxed);
            known_min = known_min.max(next_version);
            if attempt + 1 < self.max_cas_retries {
                let cap_ms = (1u64 << attempt.min(5)).min(32);
                let jitter_ms = (rng.next_u64() % cap_ms).saturating_add(1);
                std::thread::sleep(Duration::from_millis(jitter_ms));
            }
        }

        Err(DbError::Storage(format!(
            "stateless manifest optimistic CAS exceeded {} retries under pod contention",
            self.max_cas_retries
        )))
    }
}

/// 100% Stateless S3-Direct Micro-Segment Ingestor: encodes immutable `.tseg` micro-segments
/// (and `.tidx` FST sidecars, optionally KMS-encrypted via `KeyRing`) in ephemeral scratch
/// storage immediately unlinked after S3 PUT, and commits atomically via optimistic-CAS
/// incremental delta manifests (compacting to full snapshots every `snapshot_every` versions)
/// without any external Postgres metastore or lock server.
///
/// In `Async` mode with `flush_interval_ms > 0`, automatically runs a lightweight background
/// timer flush thread that drains buffered micro-batches once `flush_interval_ms` elapses and
/// shuts down cleanly on `Drop`.
pub struct StatelessS3Ingestor {
    core: Arc<StatelessIngestorCore>,
    bg_flusher: Mutex<Option<BgFlushHandle>>,
}

impl Drop for StatelessS3Ingestor {
    fn drop(&mut self) {
        if let Ok(mut g) = self.bg_flusher.lock()
            && let Some(mut handle) = g.take()
        {
            handle.shutdown();
        }
    }
}

impl StatelessS3Ingestor {
    pub fn new(store: Arc<dyn ObjectStore>, config: StatelessS3Config) -> Self {
        let pod_id = format!("pod-{}", SpanId::new_random().to_hex());
        Self::with_pod_id(store, config, pod_id)
    }

    pub fn with_pod_id(
        store: Arc<dyn ObjectStore>,
        config: StatelessS3Config,
        pod_id: impl Into<String>,
    ) -> Self {
        let core = Arc::new(StatelessIngestorCore {
            store,
            config,
            pod_id: pod_id.into(),
            key_ring: None,
            buffer: Mutex::new(IngestBuffer::new()),
            cached_manifest: RwLock::new(None),
            max_cas_retries: DEFAULT_MAX_CAS_RETRIES,
            spans_ingested_total: AtomicU64::new(0),
            spans_flushed_total: AtomicU64::new(0),
            segments_flushed: AtomicU64::new(0),
            bytes_uploaded: AtomicU64::new(0),
            cas_commits: AtomicU64::new(0),
            delta_commits: AtomicU64::new(0),
            full_snapshot_commits: AtomicU64::new(0),
            cas_conflicts: AtomicU64::new(0),
            backpressure_rejections: AtomicU64::new(0),
            last_manifest_version: AtomicU64::new(0),
        });
        Self {
            core,
            bg_flusher: Mutex::new(None),
        }
    }

    fn stop_bg_flusher(&self) {
        if let Ok(mut g) = self.bg_flusher.lock()
            && let Some(mut handle) = g.take()
        {
            handle.shutdown();
        }
    }

    fn ensure_bg_flusher_started(&self) {
        if self.core.config.durability != StatelessDurability::Async
            || self.core.config.flush_interval_ms == 0
        {
            return;
        }
        let Ok(mut g) = self.bg_flusher.lock() else {
            return;
        };
        if g.is_some() {
            return;
        }
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let stop_c = Arc::clone(&stop);
        let core_c = Arc::clone(&self.core);
        let tick = Duration::from_millis(self.core.config.flush_interval_ms.clamp(5, 200));
        if let Ok(jh) = thread::Builder::new()
            .name(format!("tdb-stateless-flush-{}", self.core.pod_id))
            .spawn(move || {
                let (lock, cvar) = &*stop_c;
                loop {
                    let guard = match lock.lock() {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    if *guard {
                        break;
                    }
                    let (guard, _) = match cvar.wait_timeout(guard, tick) {
                        Ok(res) => res,
                        Err(_) => break,
                    };
                    if *guard {
                        break;
                    }
                    drop(guard);
                    core_c.flush_if_due();
                }
            })
        {
            *g = Some(BgFlushHandle {
                stop,
                join: Some(jh),
            });
        }
    }

    pub fn with_key_ring(mut self, key_ring: Option<Arc<KeyRing>>) -> Self {
        self.stop_bg_flusher();
        if let Some(core) = Arc::get_mut(&mut self.core) {
            core.key_ring = key_ring;
        }
        self
    }

    pub fn with_durability(mut self, durability: StatelessDurability) -> Self {
        self.stop_bg_flusher();
        if let Some(core) = Arc::get_mut(&mut self.core) {
            core.config.durability = durability;
        }
        self
    }

    pub fn with_snapshot_every(mut self, snapshot_every: usize) -> Self {
        self.stop_bg_flusher();
        if let Some(core) = Arc::get_mut(&mut self.core) {
            core.config.snapshot_every = snapshot_every.max(1);
        }
        self
    }

    pub fn with_max_cas_retries(mut self, max_retries: usize) -> Self {
        self.stop_bg_flusher();
        if let Some(core) = Arc::get_mut(&mut self.core) {
            core.max_cas_retries = max_retries.max(1);
        }
        self
    }

    pub fn with_max_retry_bytes(mut self, max_retry_bytes: usize) -> Self {
        self.stop_bg_flusher();
        if let Some(core) = Arc::get_mut(&mut self.core) {
            core.config.max_retry_bytes = max_retry_bytes;
        }
        self
    }

    pub fn key_ring(&self) -> Option<&Arc<KeyRing>> {
        self.core.key_ring.as_ref()
    }

    pub fn max_retry_bytes(&self) -> usize {
        self.core.config.max_retry_bytes
    }

    pub fn pod_id(&self) -> &str {
        &self.core.pod_id
    }

    pub fn config(&self) -> &StatelessS3Config {
        &self.core.config
    }

    /// Durable synchronous ingest: immediately encodes `.tseg` + `.tidx` (KMS-encrypted if
    /// configured), uploads them to S3, and AWAITS the optimistic-CAS manifest commit BEFORE
    /// returning `Ok(StatelessCommitReceipt)`! Fails closed on any S3 PUT or CAS error so
    /// callers NEVER receive a false acknowledgment and failed spans are NEVER re-queued into RAM.
    pub fn ingest_spans_sync(&self, spans: Vec<Span>) -> Result<StatelessCommitReceipt> {
        let accepted = spans.len();
        if accepted == 0 {
            return Ok(StatelessCommitReceipt {
                flushed: false,
                spans_accepted: 0,
                spans_flushed: 0,
                manifest_version: self.core.last_manifest_version.load(Ordering::Acquire),
                segment_key: None,
                tidx_key: None,
                segment_id: None,
                segment_bytes: 0,
                cas_retries: 0,
            });
        }
        let mut receipt = self.core.flush_batch_inner(&spans)?;
        self.core
            .spans_ingested_total
            .fetch_add(accepted as u64, Ordering::Relaxed);
        receipt.spans_accepted = accepted;
        Ok(receipt)
    }

    /// Ingest spans honoring `config.durability`:
    /// - `StatelessDurability::Sync` (default): routes to [`Self::ingest_spans_sync`] and awaits
    ///   durable S3 PUT + optimistic-CAS manifest commit before returning `Ok`.
    /// - `StatelessDurability::Async`: buffers incoming spans in bounded RAM (with automatic
    ///   background timer flush on `flush_interval_ms`) and auto-flushes when `max_batch_spans`,
    ///   `max_batch_bytes`, or `flush_interval_ms` is reached, failing closed with
    ///   `DbError::ResourceExhausted` backpressure if `max_retry_bytes` would be exceeded.
    pub fn ingest_spans(&self, spans: Vec<Span>) -> Result<StatelessFlushReceipt> {
        match self.core.config.durability {
            StatelessDurability::Sync => self.ingest_spans_sync(spans),
            StatelessDurability::Async => self.ingest_spans_async(spans),
        }
    }

    fn ingest_spans_async(&self, spans: Vec<Span>) -> Result<StatelessFlushReceipt> {
        let accepted = spans.len();
        if accepted == 0 {
            return Ok(StatelessFlushReceipt {
                flushed: false,
                spans_accepted: 0,
                spans_flushed: 0,
                manifest_version: self.core.last_manifest_version.load(Ordering::Acquire),
                segment_key: None,
                tidx_key: None,
                segment_id: None,
                segment_bytes: 0,
                cas_retries: 0,
            });
        }

        // Safety invariant for `max_retry_bytes == 0`: NEVER silently accept/ACK un-flushed spans
        // into RAM that would be dropped on a subsequent flush error! Flush synchronously and fail
        // closed with `ResourceExhausted` if the upload/commit fails.
        if self.core.config.max_retry_bytes == 0 {
            return match self.core.flush_batch_inner(&spans) {
                Ok(mut receipt) => {
                    self.core
                        .spans_ingested_total
                        .fetch_add(accepted as u64, Ordering::Relaxed);
                    receipt.spans_accepted = accepted;
                    Ok(receipt)
                }
                Err(e) => {
                    self.core
                        .backpressure_rejections
                        .fetch_add(1, Ordering::Relaxed);
                    Err(DbError::ResourceExhausted(format!(
                        "stateless ingest flush failed with max_retry_bytes=0 (failing closed without retaining RAM): {e}"
                    )))
                }
            };
        }

        let incoming_bytes: usize = spans.iter().map(estimate_span_bytes).sum();
        let batch_to_flush = {
            let mut guard = self
                .core
                .buffer
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if let Err(e) = guard.push_all_bounded(
                spans,
                incoming_bytes,
                self.core.config.max_retry_bytes,
            ) {
                self.core
                    .backpressure_rejections
                    .fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
            self.core
                .spans_ingested_total
                .fetch_add(accepted as u64, Ordering::Relaxed);
            if guard.should_flush(&self.core.config) {
                Some(guard.drain_for_flush())
            } else {
                None
            }
        };

        if let Some((batch, batch_bytes)) = batch_to_flush {
            let mut receipt = self.core.flush_batch(batch, batch_bytes)?;
            receipt.spans_accepted = accepted;
            Ok(receipt)
        } else {
            self.ensure_bg_flusher_started();
            Ok(StatelessFlushReceipt {
                flushed: false,
                spans_accepted: accepted,
                spans_flushed: 0,
                manifest_version: self.core.last_manifest_version.load(Ordering::Acquire),
                segment_key: None,
                tidx_key: None,
                segment_id: None,
                segment_bytes: 0,
                cas_retries: 0,
            })
        }
    }

    /// Push `spans` and unconditionally flush immediately to S3 + optimistic-CAS manifest commit
    /// (retaining failed batches in the bounded retry buffer up to `max_retry_bytes`).
    pub fn ingest_and_flush(&self, spans: Vec<Span>) -> Result<StatelessFlushReceipt> {
        let accepted = spans.len();
        if self.core.config.max_retry_bytes == 0 {
            if accepted == 0 {
                return Ok(StatelessFlushReceipt {
                    flushed: false,
                    spans_accepted: 0,
                    spans_flushed: 0,
                    manifest_version: self.core.last_manifest_version.load(Ordering::Acquire),
                    segment_key: None,
                    tidx_key: None,
                    segment_id: None,
                    segment_bytes: 0,
                    cas_retries: 0,
                });
            }
            return match self.core.flush_batch_inner(&spans) {
                Ok(mut receipt) => {
                    self.core
                        .spans_ingested_total
                        .fetch_add(accepted as u64, Ordering::Relaxed);
                    receipt.spans_accepted = accepted;
                    Ok(receipt)
                }
                Err(e) => {
                    self.core
                        .backpressure_rejections
                        .fetch_add(1, Ordering::Relaxed);
                    Err(DbError::ResourceExhausted(format!(
                        "stateless retry buffer cap (0B) exceeded on flush failure: {e}"
                    )))
                }
            };
        }

        let incoming_bytes: usize = spans.iter().map(estimate_span_bytes).sum();
        let (batch, batch_bytes) = {
            let mut guard = self
                .core
                .buffer
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if let Err(e) = guard.push_all_bounded(
                spans,
                incoming_bytes,
                self.core.config.max_retry_bytes,
            ) {
                self.core
                    .backpressure_rejections
                    .fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
            if accepted > 0 {
                self.core
                    .spans_ingested_total
                    .fetch_add(accepted as u64, Ordering::Relaxed);
            }
            guard.drain_for_flush()
        };
        if batch.is_empty() {
            return Ok(StatelessFlushReceipt {
                flushed: false,
                spans_accepted: 0,
                spans_flushed: 0,
                manifest_version: self.core.last_manifest_version.load(Ordering::Acquire),
                segment_key: None,
                tidx_key: None,
                segment_id: None,
                segment_bytes: 0,
                cas_retries: 0,
            });
        }
        let mut receipt = self.core.flush_batch(batch, batch_bytes)?;
        receipt.spans_accepted = accepted;
        Ok(receipt)
    }

    /// Force an immediate flush of any currently buffered spans to S3 and commit via optimistic CAS.
    pub fn flush_now(&self) -> Result<Option<StatelessFlushReceipt>> {
        let (batch, batch_bytes) = {
            let mut guard = self
                .core
                .buffer
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if guard.spans.is_empty() {
                return Ok(None);
            }
            guard.drain_for_flush()
        };
        let mut receipt = self.core.flush_batch(batch, batch_bytes)?;
        receipt.spans_accepted = receipt.spans_flushed;
        Ok(Some(receipt))
    }

    /// Merge old micro-segments into a single compacted `.tseg` + `.tidx` (applying cross-segment
    /// `SpanLwwKey` deduplication and tombstone suppression/retention), committing atomically via
    /// optimistic CAS (`ManifestFormat::Full` checkpoint retiring the merged input segment IDs).
    ///
    /// Returns `Ok(None)` if fewer than `min_segments.max(2)` segments are currently active.
    pub fn compact_segments(&self, min_segments: usize) -> Result<Option<StatelessCompactStats>> {
        let threshold = min_segments.max(2);
        let cached = self
            .core
            .cached_manifest
            .read()
            .ok()
            .and_then(|g| g.clone());
        let known = self.core.last_manifest_version.load(Ordering::Acquire);
        let Some(resolved) = load_latest_stateless_manifest_incremental(
            self.core.store.as_ref(),
            &self.core.config.prefix,
            cached.as_ref(),
            known,
        )?
        else {
            return Ok(None);
        };

        let total_segs = resolved.manifest.segments.len();
        if total_segs < threshold {
            return Ok(None);
        }

        let take_n = total_segs.min(MAX_COMPACT_INPUT_SEGMENTS);
        let compacting_all = take_n == total_segs;
        let candidates = &resolved.manifest.segments[..take_n];
        let retired_ids: Vec<u64> = candidates.iter().map(|s| s.segment_id).collect();

        let mut ranked_spans: Vec<(usize, Span)> = Vec::new();
        let mut input_rows = 0usize;
        let mut next_rank = 0usize;
        for seg_meta in candidates {
            let placeholder =
                PathBuf::from(format!("s3-remote://seg_{}.tseg", seg_meta.segment_id));
            let remote_seg = ColumnarSegment::open_remote_with_keyring(
                placeholder,
                seg_meta.object_key.clone(),
                seg_meta.file_size_bytes,
                Arc::clone(&self.core.store),
                self.core.key_ring.as_deref().cloned(),
            )?;
            let spans = remote_seg.read_all_spans()?;
            input_rows = input_rows.saturating_add(spans.len());
            for sp in spans {
                ranked_spans.push((next_rank, sp));
                next_rank = next_rank.saturating_add(1);
            }
        }

        // Drop winning tombstones ONLY when compacting every active segment; retain winning
        // tombstones during partial compaction so uncompacted segments never resurrect deleted rows!
        let retain_tombstones = !compacting_all;
        let (output_spans, tombstones_retained) = dedup_lww_spans(ranked_spans, retain_tombstones);
        let output_rows = output_spans.len();

        let (new_seg_opt, uploaded_bytes) = if output_spans.is_empty() {
            (None, 0u64)
        } else {
            let (seg_entry, _, up_bytes) = self.core.encode_and_upload_segment(&output_spans)?;
            (Some(seg_entry), up_bytes)
        };

        let expected_base_version = resolved.manifest.version;
        let required_base_version = if compacting_all {
            Some(expected_base_version)
        } else {
            None
        };
        let Some((manifest_version, _)) = self.core.commit_manifest_change_cas(
            new_seg_opt.as_ref(),
            &retired_ids,
            true,
            required_base_version,
        )?
        else {
            // Cleanly aborted due to concurrent compaction or concurrent flush while dropping
            // tombstones: confirmed NOT committed -> safe to delete newly uploaded orphan object!
            if let Some(ref orphan) = new_seg_opt {
                let _ = self.core.store.delete(&orphan.object_key);
                if let Some(ref tidx_key) = orphan.tidx_object_key {
                    let _ = self.core.store.delete(tidx_key);
                }
            }
            return Ok(None);
        };

        self.core
            .bytes_uploaded
            .fetch_add(uploaded_bytes, Ordering::Relaxed);
        self.core.cas_commits.fetch_add(1, Ordering::Relaxed);
        self.core
            .last_manifest_version
            .fetch_max(manifest_version, Ordering::AcqRel);
        if new_seg_opt.is_some() {
            self.core.segments_flushed.fetch_add(1, Ordering::Relaxed);
        }

        Ok(Some(StatelessCompactStats {
            manifest_version,
            input_segments: take_n,
            input_rows,
            output_rows,
            tombstones_retained,
            compacted_segment_key: new_seg_opt.map(|s| s.object_key),
            retired_segment_ids: retired_ids,
        }))
    }

    /// Safe grace-period orphan segment garbage collection over `<prefix>/stateless_segments/`.
    pub fn gc_orphan_segments(&self, grace_period_secs: u64) -> Result<GcStats> {
        gc_orphan_segments(
            self.core.store.as_ref(),
            &self.core.config.prefix,
            grace_period_secs,
        )
    }

    /// Safe grace-period orphan segment GC preferring authoritative server-side `LastModified`.
    pub fn gc_orphan_segments_with_last_modified<F>(
        &self,
        grace_period_secs: u64,
        now_secs: u64,
        last_modified_secs: F,
    ) -> Result<GcStats>
    where
        F: Fn(&str) -> Option<u64>,
    {
        gc_orphan_segments_with_last_modified(
            self.core.store.as_ref(),
            &self.core.config.prefix,
            grace_period_secs,
            now_secs,
            last_modified_secs,
        )
    }

    /// Query the latest committed manifest version visible on the shared object store (0 if empty).
    pub fn current_manifest_version(&self) -> Result<u64> {
        let known = self.core.last_manifest_version.load(Ordering::Acquire);
        let cached = self
            .core
            .cached_manifest
            .read()
            .ok()
            .and_then(|g| g.clone());
        let latest = load_latest_stateless_manifest_incremental(
            self.core.store.as_ref(),
            &self.core.config.prefix,
            cached.as_ref(),
            known,
        )?;
        if let Some(ref resolved) = latest {
            let ver = resolved.manifest.version;
            if ver > known {
                self.core
                    .last_manifest_version
                    .fetch_max(ver, Ordering::AcqRel);
            }
            if let Ok(mut w) = self.core.cached_manifest.write()
                && w.as_ref().is_none_or(|c| ver >= c.manifest.version)
            {
                *w = Some(resolved.clone());
            }
            Ok(ver)
        } else {
            Ok(0)
        }
    }

    /// Load the latest committed [`StatelessManifest`] snapshot from the shared object store.
    pub fn load_latest_manifest(&self) -> Result<Option<StatelessManifest>> {
        let known = self.core.last_manifest_version.load(Ordering::Acquire);
        let cached = self
            .core
            .cached_manifest
            .read()
            .ok()
            .and_then(|g| g.clone());
        let latest = load_latest_stateless_manifest_incremental(
            self.core.store.as_ref(),
            &self.core.config.prefix,
            cached.as_ref(),
            known,
        )?;
        if let Some(ref resolved) = latest {
            self.core
                .last_manifest_version
                .fetch_max(resolved.manifest.version, Ordering::AcqRel);
            if let Ok(mut w) = self.core.cached_manifest.write()
                && w.as_ref()
                    .is_none_or(|c| resolved.manifest.version >= c.manifest.version)
            {
                *w = Some(resolved.clone());
            }
        }
        Ok(latest.map(|r| r.manifest))
    }

    /// Snapshot live ingestor metrics.
    pub fn stats(&self) -> StatelessIngestStats {
        let (spans_buffered, bytes_buffered) = self
            .core
            .buffer
            .lock()
            .map(|g| (g.spans.len(), g.approx_bytes))
            .unwrap_or((0, 0));
        StatelessIngestStats {
            spans_buffered,
            bytes_buffered,
            spans_ingested_total: self.core.spans_ingested_total.load(Ordering::Relaxed),
            spans_flushed_total: self.core.spans_flushed_total.load(Ordering::Relaxed),
            segments_flushed: self.core.segments_flushed.load(Ordering::Relaxed),
            bytes_uploaded: self.core.bytes_uploaded.load(Ordering::Relaxed),
            cas_commits: self.core.cas_commits.load(Ordering::Relaxed),
            delta_commits: self.core.delta_commits.load(Ordering::Relaxed),
            full_snapshot_commits: self.core.full_snapshot_commits.load(Ordering::Relaxed),
            cas_conflicts: self.core.cas_conflicts.load(Ordering::Relaxed),
            backpressure_rejections: self.core.backpressure_rejections.load(Ordering::Relaxed),
            last_manifest_version: self.core.last_manifest_version.load(Ordering::Acquire),
        }
    }
}

/// Optional structured pushdown filter for [`StatelessS3Reader::scan_progressive_newest_first_filtered`],
/// enabling zero-GET manifest pruning and footer/Bloom pruning prior to segment download.
#[derive(Debug, Clone, Default)]
pub struct StatelessScanFilter {
    pub min_start_ns: Option<u64>,
    pub max_start_ns: Option<u64>,
    pub model: Option<String>,
    pub provider: Option<String>,
    pub agent_name: Option<String>,
    pub tool_name: Option<String>,
    pub experiment_id: Option<String>,
    pub trace_id: Option<TraceId>,
    pub user_id: Option<String>,
    pub project_id: Option<String>,
}

impl StatelessScanFilter {
    pub fn matches_manifest_segment(&self, seg: &StatelessManifestSegment) -> bool {
        if let Some(lo) = self.min_start_ns
            && seg.max_ts < lo
        {
            return false;
        }
        if let Some(hi) = self.max_start_ns
            && seg.min_ts > hi
        {
            return false;
        }
        if let Some(ref m) = self.model
            && !m.is_empty()
            && !seg.models.iter().any(|x| x == m)
        {
            return false;
        }
        if let Some(ref p) = self.provider
            && !p.is_empty()
            && !seg.providers.iter().any(|x| x == p)
        {
            return false;
        }
        if let Some(ref a) = self.agent_name
            && !a.is_empty()
            && !seg.agents.iter().any(|x| x == a)
        {
            return false;
        }
        if let Some(ref t) = self.tool_name
            && !t.is_empty()
            && !seg.tools.iter().any(|x| x == t)
        {
            return false;
        }
        if let Some(ref e) = self.experiment_id
            && !e.is_empty()
            && !seg.experiments.iter().any(|x| x == e)
        {
            return false;
        }
        if let Some(ref tid) = self.trace_id
            && !seg.may_contain_trace(tid)
        {
            return false;
        }
        true
    }

    pub fn needs_bloom_check(&self) -> bool {
        self.trace_id.is_some()
            || self.user_id.as_deref().is_some_and(|s| !s.is_empty())
            || self.project_id.as_deref().is_some_and(|s| !s.is_empty())
    }

    pub fn matches_zonemap(&self, zm: &SegmentZoneMap) -> bool {
        if !zm.may_match_time_range(self.min_start_ns, self.max_start_ns) {
            return false;
        }
        if let Some(ref m) = self.model
            && !m.is_empty()
            && !zm.may_match_model(m)
        {
            return false;
        }
        if let Some(ref p) = self.provider
            && !p.is_empty()
            && !zm.providers.contains(p)
        {
            return false;
        }
        if let Some(ref a) = self.agent_name
            && !a.is_empty()
            && !zm.agents.contains(a)
        {
            return false;
        }
        if let Some(ref t) = self.tool_name
            && !t.is_empty()
            && !zm.may_match_tool(t)
        {
            return false;
        }
        if let Some(ref e) = self.experiment_id
            && !e.is_empty()
            && !zm.may_match_experiment(e)
        {
            return false;
        }
        if let Some(ref tid) = self.trace_id
            && !zm.may_match_trace(tid)
        {
            return false;
        }
        if let Some(ref uid) = self.user_id
            && !uid.is_empty()
            && !zm.may_match_user(uid)
        {
            return false;
        }
        if let Some(ref pid) = self.project_id
            && !pid.is_empty()
            && !zm.may_match_project(pid)
        {
            return false;
        }
        true
    }

    pub fn matches_span(&self, s: &Span) -> bool {
        if let Some(lo) = self.min_start_ns
            && s.start_ns < lo
        {
            return false;
        }
        if let Some(hi) = self.max_start_ns
            && s.start_ns > hi
        {
            return false;
        }
        if let Some(ref m) = self.model
            && &s.model != m
        {
            return false;
        }
        if let Some(ref p) = self.provider
            && &s.provider != p
        {
            return false;
        }
        if let Some(ref a) = self.agent_name
            && &s.agent_name != a
        {
            return false;
        }
        if let Some(ref t) = self.tool_name
            && &s.tool_name != t
        {
            return false;
        }
        if let Some(ref e) = self.experiment_id
            && &s.experiment_id != e
        {
            return false;
        }
        if let Some(ref tid) = self.trace_id
            && &s.trace_id != tid
        {
            return false;
        }
        if let Some(ref uid) = self.user_id
            && &s.user_id != uid
        {
            return false;
        }
        if let Some(ref pid) = self.project_id {
            let proj = s
                .attributes
                .get("project_id")
                .or_else(|| s.attributes.get("org_id"))
                .or_else(|| s.attributes.get("workspace_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if proj != pid {
                return false;
            }
        }
        true
    }
}

/// Result of progressive backward-in-time scanning on [`StatelessS3Reader`].
#[derive(Debug, Clone)]
pub struct ProgressiveScanResult {
    pub manifest_version: u64,
    pub segments_total: usize,
    pub segments_pruned_zonemap: usize,
    pub segments_scanned: usize,
    pub segments_skipped_early_stop: usize,
    pub spans: Vec<Span>,
}

/// Telemetry for the bounded CLOCK-LRU local NVMe/tmpfs read-through cache on [`StatelessS3Reader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatelessCacheStats {
    pub current_bytes: usize,
    pub max_bytes: usize,
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub bypassed_oversized: u64,
}

struct ClockSlot {
    object_key: String,
    local_path: PathBuf,
    size_bytes: usize,
    referenced: bool,
    pinned: usize,
}

struct ClockCacheInner {
    slots: Vec<ClockSlot>,
    index: HashMap<String, usize>,
    hand: usize,
    current_bytes: usize,
}

struct ClockDiskCache {
    cache_dir: PathBuf,
    max_bytes: usize,
    inner: Mutex<ClockCacheInner>,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
    bypassed_oversized: AtomicU64,
}

struct CachedFileLease {
    cache: Arc<ClockDiskCache>,
    object_key: Option<String>,
    path: PathBuf,
    unlink_on_drop: bool,
}

impl Drop for CachedFileLease {
    fn drop(&mut self) {
        if self.unlink_on_drop {
            let _ = fs::remove_file(&self.path);
            return;
        }
        if let Some(ref key) = self.object_key
            && let Ok(mut g) = self.cache.inner.lock()
            && let Some(&idx) = g.index.get(key)
        {
            g.slots[idx].pinned = g.slots[idx].pinned.saturating_sub(1);
        }
    }
}

impl ClockDiskCache {
    fn new(cache_dir: PathBuf, max_bytes: usize) -> Result<Self> {
        Ok(Self {
            cache_dir,
            max_bytes,
            inner: Mutex::new(ClockCacheInner {
                slots: Vec::new(),
                index: HashMap::new(),
                hand: 0,
                current_bytes: 0,
            }),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            bypassed_oversized: AtomicU64::new(0),
        })
    }

    fn contains(&self, object_key: &str) -> bool {
        self.inner
            .lock()
            .ok()
            .is_some_and(|g| g.index.contains_key(object_key))
    }

    fn cache_path_for_key(&self, segment_id: u64, object_key: &str) -> PathBuf {
        let digest = hex_encode(&crate::crypto::blake3::hash(object_key.as_bytes()));
        self.cache_dir
            .join(format!("seg_{segment_id}_{}.tseg", &digest[..24]))
    }

    fn ephemeral_path_for_key(&self, segment_id: u64, object_key: &str) -> PathBuf {
        let digest = hex_encode(&crate::crypto::blake3::hash(object_key.as_bytes()));
        self.cache_dir.join(format!(
            "seg_{segment_id}_ephemeral_{}_{}.tseg",
            &digest[..12],
            SpanId::new_random().to_hex()
        ))
    }

    fn write_atomic(target: &Path, bytes: &[u8]) -> Result<()> {
        let tmp = target.with_extension(format!("tmp.{}", SpanId::new_random().to_hex()));
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(bytes)?;
        }
        fs::rename(&tmp, target)?;
        Ok(())
    }

    fn get_or_fetch(
        self: &Arc<Self>,
        store: &dyn ObjectStore,
        segment_id: u64,
        object_key: &str,
    ) -> Result<CachedFileLease> {
        fs::create_dir_all(&self.cache_dir)?;
        // Fast path: CLOCK-LRU cache hit!
        {
            let mut g = self
                .inner
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if let Some(&idx) = g.index.get(object_key) {
                let p = g.slots[idx].local_path.clone();
                if p.exists() {
                    g.slots[idx].referenced = true;
                    g.slots[idx].pinned += 1;
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(CachedFileLease {
                        cache: Arc::clone(self),
                        object_key: Some(object_key.to_string()),
                        path: p,
                        unlink_on_drop: false,
                    });
                }
                // File vanished externally from tmpfs; evict stale slot cleanly.
                let removed = g.slots.swap_remove(idx);
                g.index.remove(object_key);
                g.current_bytes = g.current_bytes.saturating_sub(removed.size_bytes);
                if idx < g.slots.len() {
                    let moved_key = g.slots[idx].object_key.clone();
                    g.index.insert(moved_key, idx);
                }
                if g.slots.is_empty() {
                    g.hand = 0;
                } else {
                    g.hand %= g.slots.len();
                }
            }
        }

        // Cache miss: fetch from ObjectStore without holding the cache lock!
        self.misses.fetch_add(1, Ordering::Relaxed);
        let bytes = store.get(object_key)?;
        let size = bytes.len();

        // Oversized single segment exceeding entire cache budget: stream via ephemeral unlinked file.
        if self.max_bytes == 0 || size > self.max_bytes {
            self.bypassed_oversized.fetch_add(1, Ordering::Relaxed);
            let ep = self.ephemeral_path_for_key(segment_id, object_key);
            Self::write_atomic(&ep, &bytes)?;
            return Ok(CachedFileLease {
                cache: Arc::clone(self),
                object_key: None,
                path: ep,
                unlink_on_drop: true,
            });
        }

        // Materialize to a staging temp file before taking the lock to keep critical section tiny.
        let target = self.cache_path_for_key(segment_id, object_key);
        let staging = target.with_extension(format!("stage.{}", SpanId::new_random().to_hex()));
        {
            let mut f = fs::File::create(&staging)?;
            f.write_all(&bytes)?;
        }

        let mut g = self
            .inner
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        // Another concurrent reader may have already populated this key while we fetched.
        if let Some(&idx) = g.index.get(object_key)
            && g.slots[idx].local_path.exists()
        {
            let _ = fs::remove_file(&staging);
            g.slots[idx].referenced = true;
            g.slots[idx].pinned += 1;
            return Ok(CachedFileLease {
                cache: Arc::clone(self),
                object_key: Some(object_key.to_string()),
                path: g.slots[idx].local_path.clone(),
                unlink_on_drop: false,
            });
        }

        // CLOCK-LRU eviction sweep until `current_bytes + size <= max_bytes`.
        let mut evicted_paths: Vec<PathBuf> = Vec::new();
        while g.current_bytes.saturating_add(size) > self.max_bytes && !g.slots.is_empty() {
            let max_steps = g.slots.len().saturating_mul(2).saturating_add(1);
            let mut evicted_one = false;
            for _ in 0..max_steps {
                if g.slots.is_empty() {
                    break;
                }
                let idx = g.hand % g.slots.len();
                if g.slots[idx].pinned > 0 {
                    g.hand = (idx + 1) % g.slots.len();
                    continue;
                }
                if g.slots[idx].referenced {
                    g.slots[idx].referenced = false;
                    g.hand = (idx + 1) % g.slots.len();
                    continue;
                }
                // Second-chance bit is 0 and unpinned -> EVICT!
                let removed = g.slots.swap_remove(idx);
                g.index.remove(&removed.object_key);
                g.current_bytes = g.current_bytes.saturating_sub(removed.size_bytes);
                if idx < g.slots.len() {
                    let moved_key = g.slots[idx].object_key.clone();
                    g.index.insert(moved_key, idx);
                }
                if g.slots.is_empty() {
                    g.hand = 0;
                } else {
                    g.hand = idx % g.slots.len();
                }
                evicted_paths.push(removed.local_path);
                self.evictions.fetch_add(1, Ordering::Relaxed);
                evicted_one = true;
                break;
            }
            if !evicted_one {
                // Every cached entry is actively pinned by concurrent readers: serve via ephemeral
                // unlinked file so `current_bytes` never violates `max_bytes`!
                drop(g);
                for p in evicted_paths {
                    let _ = fs::remove_file(p);
                }
                self.bypassed_oversized.fetch_add(1, Ordering::Relaxed);
                return Ok(CachedFileLease {
                    cache: Arc::clone(self),
                    object_key: None,
                    path: staging,
                    unlink_on_drop: true,
                });
            }
        }

        if let Err(e) = fs::rename(&staging, &target) {
            let _ = fs::remove_file(&staging);
            drop(g);
            for p in evicted_paths {
                let _ = fs::remove_file(p);
            }
            return Err(e.into());
        }

        let new_idx = g.slots.len();
        g.slots.push(ClockSlot {
            object_key: object_key.to_string(),
            local_path: target.clone(),
            size_bytes: size,
            referenced: true,
            pinned: 1,
        });
        g.index.insert(object_key.to_string(), new_idx);
        g.current_bytes = g.current_bytes.saturating_add(size);
        drop(g);

        for p in evicted_paths {
            let _ = fs::remove_file(p);
        }

        Ok(CachedFileLease {
            cache: Arc::clone(self),
            object_key: Some(object_key.to_string()),
            path: target,
            unlink_on_drop: false,
        })
    }

    fn stats(&self) -> StatelessCacheStats {
        let (current_bytes, entries) = self
            .inner
            .lock()
            .map(|g| (g.current_bytes, g.slots.len()))
            .unwrap_or((0, 0));
        StatelessCacheStats {
            current_bytes,
            max_bytes: self.max_bytes,
            entries,
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            bypassed_oversized: self.bypassed_oversized.load(Ordering::Relaxed),
        }
    }
}

struct RamRangeSlot {
    object_key: String,
    offset: u64,
    data: Vec<u8>,
    referenced: bool,
}

impl RamRangeSlot {
    #[inline]
    fn end_inclusive(&self) -> u64 {
        self.offset
            .saturating_add(self.data.len().saturating_sub(1) as u64)
    }

    #[inline]
    fn covers(&self, start: u64, end_inclusive: u64) -> bool {
        !self.data.is_empty() && self.offset <= start && end_inclusive <= self.end_inclusive()
    }
}

struct RamRangeCacheInner {
    slots: Vec<RamRangeSlot>,
    by_key: HashMap<String, Vec<usize>>,
    hand: usize,
    current_bytes: usize,
}

impl RamRangeCacheInner {
    fn new() -> Self {
        Self {
            slots: Vec::new(),
            by_key: HashMap::new(),
            hand: 0,
            current_bytes: 0,
        }
    }

    fn remove_slot(&mut self, idx: usize) {
        let last_idx = self.slots.len() - 1;
        let removed = self.slots.swap_remove(idx);
        self.current_bytes = self.current_bytes.saturating_sub(removed.data.len());

        if let Some(list) = self.by_key.get_mut(&removed.object_key) {
            list.retain(|&i| i != idx);
            if list.is_empty() {
                self.by_key.remove(&removed.object_key);
            }
        }

        if idx < self.slots.len() {
            let moved_key = self.slots[idx].object_key.clone();
            if let Some(list) = self.by_key.get_mut(&moved_key) {
                for slot_i in list.iter_mut() {
                    if *slot_i == last_idx {
                        *slot_i = idx;
                    }
                }
            }
        }

        if self.slots.is_empty() {
            self.hand = 0;
        } else {
            self.hand %= self.slots.len();
        }
    }
}

/// Strictly bounded in-RAM CLOCK-LRU cache wrapping `ObjectStore` byte-range GETs so stateless
/// query pods serve `.tseg` and `.tidx` range reads with ZERO local disk segment files.
struct RamRangeCacheStore {
    inner: Arc<dyn ObjectStore>,
    max_bytes: usize,
    cache: Mutex<RamRangeCacheInner>,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
    bypassed_oversized: AtomicU64,
}

impl RamRangeCacheStore {
    fn new(inner: Arc<dyn ObjectStore>, max_bytes: usize) -> Self {
        Self {
            inner,
            max_bytes,
            cache: Mutex::new(RamRangeCacheInner::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            bypassed_oversized: AtomicU64::new(0),
        }
    }

    fn lookup_slice(&self, key: &str, start: u64, end_inclusive: u64) -> Option<Vec<u8>> {
        let mut g = self.cache.lock().ok()?;
        let indices = g.by_key.get(key)?.clone();
        for idx in indices {
            if let Some(slot) = g.slots.get_mut(idx)
                && slot.covers(start, end_inclusive)
            {
                slot.referenced = true;
                let rel_start = (start - slot.offset) as usize;
                let rel_end = (end_inclusive - slot.offset) as usize + 1;
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Some(slot.data[rel_start..rel_end].to_vec());
            }
        }
        None
    }

    fn insert_block(&self, key: &str, offset: u64, data: Vec<u8>) {
        let size = data.len();
        if size == 0 {
            return;
        }
        if self.max_bytes == 0 || size > self.max_bytes {
            self.bypassed_oversized.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Ok(mut g) = self.cache.lock() else {
            return;
        };
        let end_inc = offset.saturating_add((size - 1) as u64);
        if let Some(indices) = g.by_key.get(key) {
            for &idx in indices {
                if g.slots.get(idx).is_some_and(|s| s.covers(offset, end_inc)) {
                    return;
                }
            }
        }
        while g.current_bytes.saturating_add(size) > self.max_bytes && !g.slots.is_empty() {
            let max_steps = g.slots.len().saturating_mul(2).saturating_add(1);
            let mut evicted = false;
            for _ in 0..max_steps {
                if g.slots.is_empty() {
                    break;
                }
                let idx = g.hand % g.slots.len();
                if g.slots[idx].referenced {
                    g.slots[idx].referenced = false;
                    g.hand = (idx + 1) % g.slots.len();
                    continue;
                }
                g.remove_slot(idx);
                self.evictions.fetch_add(1, Ordering::Relaxed);
                evicted = true;
                break;
            }
            if !evicted {
                break;
            }
        }
        if g.current_bytes.saturating_add(size) > self.max_bytes {
            self.bypassed_oversized.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let new_idx = g.slots.len();
        g.slots.push(RamRangeSlot {
            object_key: key.to_string(),
            offset,
            data,
            referenced: true,
        });
        g.by_key.entry(key.to_string()).or_default().push(new_idx);
        g.current_bytes = g.current_bytes.saturating_add(size);
    }

    /// Prefetch one or more byte ranges into the RAM CLOCK-LRU cache using coalesced range GETs.
    fn prefetch_coalesced(&self, key: &str, ranges: &[ByteRange]) -> Result<CoalescedGetStats> {
        let mut uncached = Vec::new();
        for &r in ranges {
            if r.len == 0 {
                continue;
            }
            let end_inc = r
                .offset
                .checked_add(r.len - 1)
                .ok_or_else(|| DbError::InvalidArgument("prefetch byte range overflow".into()))?;
            if self.lookup_slice(key, r.offset, end_inc).is_none() {
                uncached.push(r);
            }
        }
        if uncached.is_empty() {
            return Ok(CoalescedGetStats::default());
        }
        let plans = plan_coalesced_ranges(
            &uncached,
            DEFAULT_COALESCE_MAX_GAP_BYTES,
            DEFAULT_COALESCE_MAX_MERGED_BYTES,
        )?;
        let requested_bytes: u64 = uncached.iter().map(|r| r.len).sum();
        let mut coalesced_get_calls = 0usize;
        let mut fetched_bytes = 0u64;
        for plan in plans {
            if plan.len == 0 {
                continue;
            }
            let end_inc = plan
                .offset
                .checked_add(plan.len - 1)
                .ok_or_else(|| DbError::InvalidArgument("coalesced range overflow".into()))?;
            self.misses.fetch_add(1, Ordering::Relaxed);
            let data = self.inner.get_range(key, plan.offset, end_inc)?;
            coalesced_get_calls += 1;
            fetched_bytes = fetched_bytes.saturating_add(data.len() as u64);
            self.insert_block(key, plan.offset, data);
        }
        Ok(CoalescedGetStats {
            original_range_requests: uncached.len(),
            coalesced_get_calls,
            requested_bytes,
            fetched_bytes,
        })
    }

    fn stats(&self) -> StatelessCacheStats {
        let (current_bytes, entries) = self
            .cache
            .lock()
            .map(|g| (g.current_bytes, g.slots.len()))
            .unwrap_or((0, 0));
        StatelessCacheStats {
            current_bytes,
            max_bytes: self.max_bytes,
            entries,
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            bypassed_oversized: self.bypassed_oversized.load(Ordering::Relaxed),
        }
    }
}

impl ObjectStore for RamRangeCacheStore {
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
        if let Some(hit) = self.lookup_slice(key, start, end_inclusive) {
            return Ok(hit);
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        let data = self.inner.get_range(key, start, end_inclusive)?;
        self.insert_block(key, start, data.clone());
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
        let mut miss_indices = Vec::new();
        let mut miss_ranges = Vec::new();
        for (idx, &r) in ranges.iter().enumerate() {
            if r.len == 0 {
                continue;
            }
            let end_inc = r
                .offset
                .checked_add(r.len - 1)
                .ok_or_else(|| DbError::InvalidArgument("byte range overflow".into()))?;
            if let Some(hit) = self.lookup_slice(key, r.offset, end_inc) {
                results[idx] = hit;
            } else {
                miss_indices.push(idx);
                miss_ranges.push(r);
            }
        }
        if miss_ranges.is_empty() {
            return Ok((
                results,
                CoalescedGetStats {
                    original_range_requests: ranges.len(),
                    coalesced_get_calls: 0,
                    requested_bytes: ranges.iter().map(|r| r.len).sum(),
                    fetched_bytes: 0,
                },
            ));
        }

        let plans = plan_coalesced_ranges(&miss_ranges, max_gap_bytes, max_merged_bytes)?;
        let mut coalesced_get_calls = 0usize;
        let mut fetched_bytes = 0u64;
        for plan in plans {
            if plan.len == 0 {
                continue;
            }
            let end_inc = plan
                .offset
                .checked_add(plan.len - 1)
                .ok_or_else(|| DbError::InvalidArgument("coalesced byte range overflow".into()))?;
            self.misses.fetch_add(1, Ordering::Relaxed);
            let buf = self.inner.get_range(key, plan.offset, end_inc)?;
            coalesced_get_calls += 1;
            fetched_bytes = fetched_bytes.saturating_add(buf.len() as u64);

            for local_i in plan.member_indices {
                let r = miss_ranges[local_i];
                let orig_idx = miss_indices[local_i];
                let rel_start = (r.offset.saturating_sub(plan.offset)) as usize;
                let r_len = r.len as usize;
                if rel_start < buf.len() {
                    let rel_end = rel_start.saturating_add(r_len).min(buf.len());
                    results[orig_idx] = buf[rel_start..rel_end].to_vec();
                }
            }
            self.insert_block(key, plan.offset, buf);
        }

        Ok((
            results,
            CoalescedGetStats {
                original_range_requests: ranges.len(),
                coalesced_get_calls,
                requested_bytes: ranges.iter().map(|r| r.len).sum(),
                fetched_bytes,
            },
        ))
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

fn intersect_sorted_u32(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

/// Stateless Elastic Query Pod reader mounting an S3 bucket prefix with ZERO local stateful disk,
/// incremental delta manifest hydration, KMS-encrypted `.tseg` + `.tidx` (`TIXE`) support,
/// bounded RAM CLOCK-LRU range cache + optional local NVMe/tmpfs read-through cache, and
/// progressive backward-in-time (`max_ts DESC`) early-stop scanning!
pub struct StatelessS3Reader {
    store: Arc<dyn ObjectStore>,
    ram_store: Arc<RamRangeCacheStore>,
    config: StatelessS3Config,
    key_ring: Option<Arc<KeyRing>>,
    manifest_state: RwLock<Option<ResolvedManifestState>>,
    last_poll: Mutex<Option<Instant>>,
    cache: Arc<ClockDiskCache>,
    remote_segments: Mutex<HashMap<String, Arc<ColumnarSegment>>>,
    remote_tidx: Mutex<HashMap<String, Option<Arc<SegmentFstIndex>>>>,
}

impl StatelessS3Reader {
    pub fn new(store: Arc<dyn ObjectStore>, config: StatelessS3Config) -> Result<Self> {
        let cache = Arc::new(ClockDiskCache::new(
            config.local_cache_dir.clone(),
            config.max_cache_bytes,
        )?);
        let ram_store = Arc::new(RamRangeCacheStore::new(
            Arc::clone(&store),
            config.max_cache_bytes,
        ));
        Ok(Self {
            store,
            ram_store,
            config,
            key_ring: None,
            manifest_state: RwLock::new(None),
            last_poll: Mutex::new(None),
            cache,
            remote_segments: Mutex::new(HashMap::new()),
            remote_tidx: Mutex::new(HashMap::new()),
        })
    }

    pub fn with_key_ring(mut self, key_ring: Option<Arc<KeyRing>>) -> Self {
        self.key_ring = key_ring;
        self
    }

    pub fn key_ring(&self) -> Option<&Arc<KeyRing>> {
        self.key_ring.as_ref()
    }

    pub fn config(&self) -> &StatelessS3Config {
        &self.config
    }

    /// Refresh the local in-memory manifest snapshot from S3 incrementally (reusing the cached
    /// resolved state so only newly committed delta file(s) are fetched!).
    pub fn refresh_manifest(&self) -> Result<Option<StatelessManifest>> {
        let cached = self
            .manifest_state
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .clone();
        let known_min = cached.as_ref().map(|c| c.manifest.version).unwrap_or(0);
        let latest = load_latest_stateless_manifest_incremental(
            self.store.as_ref(),
            &self.config.prefix,
            cached.as_ref(),
            known_min,
        )?;
        if let Some(ref resolved) = latest {
            let mut w = self
                .manifest_state
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if w.as_ref()
                .is_none_or(|cur| resolved.manifest.version >= cur.manifest.version)
            {
                *w = Some(resolved.clone());
            }
        }
        if let Ok(mut poll) = self.last_poll.lock() {
            *poll = Some(Instant::now());
        }
        Ok(latest.map(|r| r.manifest))
    }

    /// Refresh the manifest from S3 if the configured `manifest_poll_ttl_ms` has expired (or if
    /// no manifest is cached yet).
    pub fn refresh_manifest_if_stale(&self) -> Result<Option<StatelessManifest>> {
        if self.config.manifest_poll_ttl_ms > 0
            && let Some(cached) = self.current_manifest()
            && let Ok(poll) = self.last_poll.lock()
            && poll.is_some_and(|t| {
                t.elapsed() < Duration::from_millis(self.config.manifest_poll_ttl_ms)
            })
        {
            return Ok(Some(cached));
        }
        self.refresh_manifest()
    }

    /// Force the next `refresh_manifest_if_stale` call to poll S3 immediately.
    pub fn invalidate_poll_ttl(&self) {
        if let Ok(mut poll) = self.last_poll.lock() {
            *poll = None;
        }
    }

    pub fn current_manifest(&self) -> Option<StatelessManifest> {
        self.manifest_state
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.manifest.clone()))
    }

    pub fn current_manifest_version(&self) -> u64 {
        self.manifest_state
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.manifest.version))
            .unwrap_or(0)
    }

    pub fn last_full_snapshot_version(&self) -> u64 {
        self.manifest_state
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.last_full_version))
            .unwrap_or(0)
    }

    pub fn cache_stats(&self) -> StatelessCacheStats {
        self.cache.stats()
    }

    pub fn ram_cache_stats(&self) -> StatelessCacheStats {
        self.ram_store.stats()
    }

    fn ensure_manifest(&self) -> Result<Option<StatelessManifest>> {
        if let Some(m) = self.current_manifest() {
            return Ok(Some(m));
        }
        self.refresh_manifest()
    }

    /// Open (or reuse cached) remote `ColumnarSegment` handle backed strictly by coalesced S3
    /// range GETs + RAM CLOCK-LRU cache (ZERO local disk files!).
    fn open_remote_segment(&self, seg_meta: &StatelessSegmentMeta) -> Result<Arc<ColumnarSegment>> {
        if let Ok(g) = self.remote_segments.lock()
            && let Some(existing) = g.get(&seg_meta.object_key)
        {
            return Ok(Arc::clone(existing));
        }
        let remote_store: Arc<dyn ObjectStore> = self.ram_store.clone();
        // Placeholder filename carries decimal `segment_id` so `ColumnarSegment`'s AEAD AAD
        // (`tseg:{segment_id}:zonemap`) matches during cold remote header/zonemap decryption
        // while never touching local disk!
        let placeholder = PathBuf::from(format!("s3-remote://seg_{}.tseg", seg_meta.segment_id));
        let seg = Arc::new(ColumnarSegment::open_remote_with_keyring(
            placeholder,
            seg_meta.object_key.clone(),
            seg_meta.file_size_bytes,
            remote_store,
            self.key_ring.as_deref().cloned(),
        )?);
        if let Ok(mut g) = self.remote_segments.lock() {
            if g.len() >= MAX_REMOTE_HANDLE_CACHE_ENTRIES {
                g.clear();
            }
            g.insert(seg_meta.object_key.clone(), Arc::clone(&seg));
        }
        Ok(seg)
    }

    /// Open (or reuse cached) remote `.tidx` FST inverted index backed by S3 range GETs + RAM LRU
    /// cache (supporting both plaintext `TIX1` and KMS-encrypted `TIXE` with downgrade protection!).
    fn open_remote_tidx(
        &self,
        seg_meta: &StatelessSegmentMeta,
    ) -> Result<Option<Arc<SegmentFstIndex>>> {
        let tidx_key = seg_meta
            .tidx_object_key
            .clone()
            .unwrap_or_else(|| tidx_key_for_segment_key(&seg_meta.object_key));
        if let Ok(g) = self.remote_tidx.lock()
            && let Some(existing) = g.get(&tidx_key)
        {
            return Ok(existing.clone());
        }
        let remote_store: Arc<dyn ObjectStore> = self.ram_store.clone();
        let opened = SegmentFstIndex::open_remote_optional_with_keyring(
            tidx_key.clone(),
            remote_store,
            self.key_ring.as_deref(),
        )?
        .map(Arc::new);
        if let Ok(mut g) = self.remote_tidx.lock() {
            if g.len() >= MAX_REMOTE_HANDLE_CACHE_ENTRIES {
                g.clear();
            }
            g.insert(tidx_key, opened.clone());
        }
        Ok(opened)
    }

    /// Search active S3 micro-segments using `.tidx` FST range GETs (never downloading `.tseg`!)
    /// and return `(StatelessSegmentMeta, matching_row_ids)` pairs with ZERO false negatives.
    pub fn search_text_candidates(
        &self,
        terms: &[&str],
    ) -> Result<Vec<(StatelessSegmentMeta, Vec<u32>)>> {
        let active_terms: Vec<&str> = terms
            .iter()
            .copied()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .collect();
        if active_terms.is_empty() {
            return Ok(Vec::new());
        }
        let Some(manifest) = self.refresh_manifest_if_stale()? else {
            return Ok(Vec::new());
        };
        let mut results = Vec::new();
        for seg_meta in manifest.segments {
            let Some(fst) = self.open_remote_tidx(&seg_meta)? else {
                // Legacy segment without `.tidx` sidecar: sound fallback to all row IDs.
                let all_rows: Vec<u32> = (0..seg_meta.row_count as u32).collect();
                if !all_rows.is_empty() {
                    results.push((seg_meta, all_rows));
                }
                continue;
            };

            let mut acc: Option<Vec<u32>> = None;
            for &term in &active_terms {
                let cands_opt = if is_unicode_fold_queryable(term) {
                    fst.search_substring_rows(term, FstQueryScope::AllText)?
                } else if term.len() >= 2 {
                    Some(fst.search_word_tokens(&[term], FstQueryScope::AllText)?)
                } else {
                    None
                };
                if let Some(cands) = cands_opt {
                    acc = Some(match acc {
                        None => cands,
                        Some(prev) => intersect_sorted_u32(&prev, &cands),
                    });
                    if acc.as_ref().is_some_and(|v| v.is_empty()) {
                        break;
                    }
                }
            }

            let matched_rows = match acc {
                Some(rows) => rows,
                None => (0..seg_meta.row_count as u32).collect(),
            };
            if !matched_rows.is_empty() {
                results.push((seg_meta, matched_rows));
            }
        }
        Ok(results)
    }

    /// Read spans from a single remote S3 micro-segment via coalesced range GETs + in-RAM LRU
    /// cache (ZERO local disk segment files!). When `row_ids` is `Some`, decodes ONLY those
    /// matching physical row IDs and touches only the containing row group(s).
    pub fn read_spans_remote(
        &self,
        seg_meta: &StatelessSegmentMeta,
        row_ids: Option<&[u32]>,
    ) -> Result<Vec<Span>> {
        if let Some(ids) = row_ids
            && ids.is_empty()
        {
            return Ok(Vec::new());
        }
        if row_ids.is_none()
            && seg_meta.file_size_bytes > 0
            && seg_meta.file_size_bytes
                <= COALESCE_FULL_SEGMENT_THRESHOLD_BYTES.min(self.config.max_cache_bytes as u64)
        {
            let _ = self.ram_store.prefetch_coalesced(
                &seg_meta.object_key,
                &[ByteRange::new(0, seg_meta.file_size_bytes)],
            )?;
        }
        let remote_seg = self.open_remote_segment(seg_meta)?;
        match row_ids {
            Some(ids) => {
                let mut sorted = ids.to_vec();
                sorted.sort_unstable();
                sorted.dedup();
                remote_seg.read_spans_at_rows(&sorted)
            }
            None => remote_seg.read_all_spans(),
        }
    }

    /// Single-trace lookup across active S3 micro-segments using each segment's inline TraceId
    /// Bloom filter in `StatelessSegmentMeta` to skip non-matching segments in RAM (ZERO S3 GETs
    /// for skipped segments!), then reading only the matching trace's row group via `read_trace_spans`
    /// and applying cross-segment `SpanLwwKey` LWW deduplication + tombstone suppression!
    pub fn read_trace_spans_remote(&self, trace_id: TraceId) -> Result<Vec<Span>> {
        let Some(manifest) = self.refresh_manifest_if_stale()? else {
            return Ok(Vec::new());
        };
        let mut seen_keys = HashSet::with_capacity(manifest.segments.len());
        let mut ranked: Vec<(usize, Span)> = Vec::new();
        let mut next_rank = 0usize;

        for seg_meta in &manifest.segments {
            if !seen_keys.insert(seg_meta.object_key.as_str()) {
                continue;
            }
            // In-RAM inline TraceId Bloom filter check (0 S3 GETs on non-matching segments!).
            if !seg_meta.may_contain_trace(&trace_id) {
                continue;
            }
            let remote_seg = self.open_remote_segment(seg_meta)?;
            let spans = remote_seg.read_trace_spans(&trace_id)?;
            for sp in spans {
                ranked.push((next_rank, sp));
                next_rank = next_rank.saturating_add(1);
            }
        }

        let (mut live, _) = dedup_lww_spans(ranked, false);
        live.sort_by(|a, b| {
            a.start_ns
                .cmp(&b.start_ns)
                .then_with(|| a.span_id.0.cmp(&b.span_id.0))
        });
        Ok(live)
    }

    /// Zone-map pruned span read directly across active S3 micro-segments using coalesced range
    /// GETs + RAM LRU cache (ZERO local disk segment files!), with full cross-segment `SpanLwwKey`
    /// LWW deduplication and winning-tombstone suppression (even when a tombstone lives in a
    /// different time window than the original span!).
    pub fn read_all_spans_remote(
        &self,
        time_min_ns: Option<i64>,
        time_max_ns: Option<i64>,
    ) -> Result<Vec<Span>> {
        if let Some(hi) = time_max_ns
            && hi < 0
        {
            return Ok(Vec::new());
        }
        let min_u64 = time_min_ns.map(|v| if v <= 0 { 0u64 } else { v as u64 });
        let max_u64 = time_max_ns.map(|v| v as u64);
        if let (Some(lo), Some(hi)) = (min_u64, max_u64)
            && lo > hi
        {
            return Ok(Vec::new());
        }

        let Some(manifest) = self.refresh_manifest_if_stale()? else {
            return Ok(Vec::new());
        };
        let mut seen_keys = HashSet::with_capacity(manifest.segments.len());
        let mut ranked: Vec<(usize, Span)> = Vec::new();
        let mut next_rank = 0usize;

        for seg_meta in &manifest.segments {
            if !seen_keys.insert(seg_meta.object_key.as_str()) {
                continue;
            }
            let overlaps_time = min_u64.is_none_or(|lo| seg_meta.max_ts >= lo)
                && max_u64.is_none_or(|hi| seg_meta.min_ts <= hi);
            let needs_lww_scan = seg_meta.has_tombstones || seg_meta.has_lww;
            // Manifest-level zone-map pruning (ZERO S3 GETs for non-overlapping segments unless
            // the segment carries LWW updates/tombstones that may supersede or delete spans in our
            // requested time window!).
            if !overlaps_time && !needs_lww_scan {
                continue;
            }
            if seg_meta.file_size_bytes > 0
                && seg_meta.file_size_bytes
                    <= COALESCE_FULL_SEGMENT_THRESHOLD_BYTES.min(self.config.max_cache_bytes as u64)
            {
                let _ = self.ram_store.prefetch_coalesced(
                    &seg_meta.object_key,
                    &[ByteRange::new(0, seg_meta.file_size_bytes)],
                )?;
            }
            let remote_seg = self.open_remote_segment(seg_meta)?;
            if overlaps_time && !needs_lww_scan {
                remote_seg.for_each_row_group(min_u64, max_u64, |batch| {
                    for span in batch {
                        let in_window = min_u64.is_none_or(|lo| span.start_ns >= lo)
                            && max_u64.is_none_or(|hi| span.start_ns <= hi);
                        if in_window || span.has_lww_attrs() {
                            ranked.push((next_rank, span));
                            next_rank = next_rank.saturating_add(1);
                        }
                    }
                    Ok(true)
                })?;
            } else {
                // Segment carries LWW updates/tombstones: include LWW rows across time windows so
                // shifted-timestamp updates and tombstones participate accurately in LWW resolution!
                for span in remote_seg.read_all_spans()? {
                    let in_window = min_u64.is_none_or(|lo| span.start_ns >= lo)
                        && max_u64.is_none_or(|hi| span.start_ns <= hi);
                    if in_window || span.has_lww_attrs() {
                        ranked.push((next_rank, span));
                        next_rank = next_rank.saturating_add(1);
                    }
                }
            }
        }

        let (mut live, _) = dedup_lww_spans(ranked, false);
        // Apply final time-window filter to live winners (tombstones already removed!).
        live.retain(|span| {
            min_u64.is_none_or(|lo| span.start_ns >= lo)
                && max_u64.is_none_or(|hi| span.start_ns <= hi)
        });
        Ok(live)
    }

    /// Bounded, zone-map pruned span query returning at most `max_rows` live spans (newest-first
    /// segment priority with cross-segment LWW dedup + tombstone suppression, stopping early once
    /// `max_rows` live spans are collected!).
    pub fn read_spans_bounded_remote(
        &self,
        time_min_ns: Option<i64>,
        time_max_ns: Option<i64>,
        max_rows: usize,
    ) -> Result<Vec<Span>> {
        if max_rows == 0 {
            return Ok(Vec::new());
        }
        if let Some(hi) = time_max_ns
            && hi < 0
        {
            return Ok(Vec::new());
        }
        let min_u64 = time_min_ns.map(|v| if v <= 0 { 0u64 } else { v as u64 });
        let max_u64 = time_max_ns.map(|v| v as u64);
        if let (Some(lo), Some(hi)) = (min_u64, max_u64)
            && lo > hi
        {
            return Ok(Vec::new());
        }

        let Some(manifest) = self.refresh_manifest_if_stale()? else {
            return Ok(Vec::new());
        };

        // Pre-seed LWW winners with any tombstone-bearing segments so deletes in newer segments
        // suppress older live spans before we count toward `max_rows`!
        let mut winners: HashMap<SpanLwwKey, (u64, bool, usize, Option<Span>)> = HashMap::new();
        let mut live_count = 0usize;
        let mut seen_keys = HashSet::with_capacity(manifest.segments.len());

        // Assign each segment a strictly monotonic commit-order rank base (`seg_idx * 1_000_000`).
        let mut indexed_segs: Vec<(usize, &StatelessSegmentMeta)> = manifest
            .segments
            .iter()
            .enumerate()
            .filter(|(_, s)| seen_keys.insert(s.object_key.as_str()))
            .collect();

        for &(seg_idx, seg_meta) in &indexed_segs {
            if !seg_meta.has_tombstones {
                continue;
            }
            let remote_seg = self.open_remote_segment(seg_meta)?;
            let base_rank = seg_idx.saturating_mul(1_000_000);
            for (row_i, span) in remote_seg.read_all_spans()?.into_iter().enumerate() {
                if !span.is_lww_deleted() {
                    continue;
                }
                let key = span.lww_key();
                let ver = span.lww_version();
                let rank = base_rank.saturating_add(row_i);
                match winners.get_mut(&key) {
                    Some(existing) => {
                        if lww_winner_replaces(
                            existing.0, existing.1, existing.2, ver, true, rank,
                        ) {
                            *existing = (ver, true, rank, None);
                        }
                    }
                    None => {
                        winners.insert(key, (ver, true, rank, None));
                    }
                }
            }
        }

        // Scan overlapping segments newest-first (`max_ts DESC`) and early-stop once we hold
        // `max_rows` unique live spans!
        indexed_segs.sort_by(|a, b| {
            b.1.max_ts
                .cmp(&a.1.max_ts)
                .then_with(|| b.0.cmp(&a.0))
        });

        for (seg_idx, seg_meta) in indexed_segs {
            if live_count >= max_rows {
                break;
            }
            let overlaps_time = min_u64.is_none_or(|lo| seg_meta.max_ts >= lo)
                && max_u64.is_none_or(|hi| seg_meta.min_ts <= hi);
            if !overlaps_time {
                continue;
            }
            if seg_meta.file_size_bytes > 0
                && seg_meta.file_size_bytes
                    <= COALESCE_FULL_SEGMENT_THRESHOLD_BYTES.min(self.config.max_cache_bytes as u64)
            {
                let _ = self.ram_store.prefetch_coalesced(
                    &seg_meta.object_key,
                    &[ByteRange::new(0, seg_meta.file_size_bytes)],
                )?;
            }
            let remote_seg = self.open_remote_segment(seg_meta)?;
            let base_rank = seg_idx.saturating_mul(1_000_000);
            let mut row_i = 0usize;
            remote_seg.for_each_row_group(min_u64, max_u64, |batch| {
                for span in batch {
                    let rank = base_rank.saturating_add(row_i);
                    row_i = row_i.saturating_add(1);
                    let in_window = min_u64.is_none_or(|lo| span.start_ns >= lo)
                        && max_u64.is_none_or(|hi| span.start_ns <= hi);
                    let del = span.is_lww_deleted();
                    if !in_window && !del {
                        continue;
                    }
                    let key = span.lww_key();
                    let ver = span.lww_version();
                    match winners.get_mut(&key) {
                        Some(existing) => {
                            if lww_winner_replaces(
                                existing.0, existing.1, existing.2, ver, del, rank,
                            ) {
                                let was_live = !existing.1 && existing.3.is_some();
                                let now_live = !del && in_window;
                                if was_live && !now_live {
                                    live_count = live_count.saturating_sub(1);
                                } else if !was_live && now_live {
                                    live_count += 1;
                                }
                                *existing = (ver, del, rank, if now_live { Some(span) } else { None });
                            }
                        }
                        None => {
                            let now_live = !del && in_window;
                            if now_live {
                                live_count += 1;
                            }
                            winners.insert(
                                key,
                                (ver, del, rank, if now_live { Some(span) } else { None }),
                            );
                        }
                    }
                }
                Ok(live_count < max_rows)
            })?;
        }

        let mut out: Vec<Span> = winners
            .into_values()
            .filter_map(|(_, del, _, sp)| if del { None } else { sp })
            .collect();
        out.sort_by(|a, b| {
            Reverse(a.start_ns)
                .cmp(&Reverse(b.start_ns))
                .then_with(|| a.span_id.0.cmp(&b.span_id.0))
        });
        if out.len() > max_rows {
            out.truncate(max_rows);
        }
        Ok(out)
    }

    /// Progressive backward-in-time scan (`max_ts DESC` newest -> oldest):
    /// fetches ONLY the newest segments needed until `limit` globally newest matching spans are
    /// guaranteed, and terminates immediately without touching older S3 segments!
    pub fn scan_progressive_newest_first(
        &self,
        limit: usize,
        predicate: impl Fn(&Span) -> bool,
    ) -> Result<ProgressiveScanResult> {
        self.scan_progressive_newest_first_filtered(limit, &StatelessScanFilter::default(), predicate)
    }

    /// Progressive backward-in-time scan with structured zonemap + Bloom filter pushdown prior to
    /// full segment download.
    pub fn scan_progressive_newest_first_filtered(
        &self,
        limit: usize,
        filter: &StatelessScanFilter,
        predicate: impl Fn(&Span) -> bool,
    ) -> Result<ProgressiveScanResult> {
        let Some(manifest) = self.ensure_manifest()? else {
            return Ok(ProgressiveScanResult {
                manifest_version: 0,
                segments_total: 0,
                segments_pruned_zonemap: 0,
                segments_scanned: 0,
                segments_skipped_early_stop: 0,
                spans: Vec::new(),
            });
        };

        let mut segments = manifest.segments;
        let segments_total = segments.len();
        if limit == 0 || segments_total == 0 {
            return Ok(ProgressiveScanResult {
                manifest_version: manifest.version,
                segments_total,
                segments_pruned_zonemap: 0,
                segments_scanned: 0,
                segments_skipped_early_stop: segments_total,
                spans: Vec::new(),
            });
        }

        // Strict newest-first ordering by `max_ts DESC` so early-stop cutoffs are exact.
        segments.sort_by(|a, b| {
            b.max_ts
                .cmp(&a.max_ts)
                .then_with(|| b.min_ts.cmp(&a.min_ts))
                .then_with(|| b.created_ns.cmp(&a.created_ns))
                .then_with(|| b.object_key.cmp(&a.object_key))
        });

        let mut segments_pruned_zonemap = 0usize;
        let mut segments_scanned = 0usize;
        let mut segments_skipped_early_stop = 0usize;
        let mut collected: Vec<Span> = Vec::with_capacity(limit.min(1024));

        for (idx, seg_meta) in segments.iter().enumerate() {
            // Exact early-stop: because `segments` is sorted by `max_ts DESC`, once we hold
            // `limit` spans whose oldest timestamp is `>= seg_meta.max_ts`, neither `seg_meta`
            // nor ANY subsequent older segment can displace our top `limit` newest spans!
            if collected.len() >= limit {
                let cutoff_ts = collected[limit - 1].start_ns;
                if seg_meta.max_ts <= cutoff_ts {
                    segments_skipped_early_stop = segments_total - idx;
                    break;
                }
            }

            // Tier-1 pruning: inline manifest zonemap check (ZERO S3 GETs!).
            if !filter.matches_manifest_segment(seg_meta) {
                segments_pruned_zonemap += 1;
                continue;
            }

            // Tier-2 pruning: for Bloom filters on uncached segments, inspect footer + zonemap via
            // range GETs before downloading the full segment into the CLOCK-LRU cache!
            if filter.needs_bloom_check() && !self.cache.contains(&seg_meta.object_key) {
                let placeholder =
                    PathBuf::from(format!("s3-remote://seg_{}.tseg", seg_meta.segment_id));
                let remote_seg = ColumnarSegment::open_remote_with_keyring(
                    placeholder,
                    seg_meta.object_key.clone(),
                    seg_meta.file_size_bytes,
                    Arc::clone(&self.store),
                    self.key_ring.as_deref().cloned(),
                )?;
                if !filter.matches_zonemap(&remote_seg.zonemap) {
                    segments_pruned_zonemap += 1;
                    continue;
                }
            }

            // Read through bounded CLOCK-LRU local cache.
            let lease = self.cache.get_or_fetch(
                self.store.as_ref(),
                seg_meta.segment_id,
                &seg_meta.object_key,
            )?;
            let seg = ColumnarSegment::open_with_keyring(
                &lease.path,
                self.key_ring.as_deref().cloned(),
            )?;
            if !filter.matches_zonemap(&seg.zonemap) {
                drop(seg);
                segments_pruned_zonemap += 1;
                continue;
            }

            segments_scanned += 1;
            seg.for_each_row_group(filter.min_start_ns, filter.max_start_ns, |batch| {
                for span in batch {
                    if filter.matches_span(&span) && predicate(&span) {
                        collected.push(span);
                    }
                }
                Ok(true)
            })?;
            // Explicitly drop mmap'd `ColumnarSegment` before releasing the cache lease!
            drop(seg);

            // Keep `collected` sorted newest-first and bounded to `limit`.
            collected.sort_by(|a, b| {
                Reverse(a.start_ns)
                    .cmp(&Reverse(b.start_ns))
                    .then_with(|| a.span_id.0.cmp(&b.span_id.0))
            });
            if collected.len() > limit {
                collected.truncate(limit);
            }
        }

        Ok(ProgressiveScanResult {
            manifest_version: manifest.version,
            segments_total,
            segments_pruned_zonemap,
            segments_scanned,
            segments_skipped_early_stop,
            spans: collected,
        })
    }

    /// Scan all live spans across every segment in the current manifest (refreshing if empty),
    /// applying cross-segment `SpanLwwKey` LWW deduplication and winning-tombstone suppression.
    pub fn scan_all(&self) -> Result<Vec<Span>> {
        let Some(manifest) = self.ensure_manifest()? else {
            return Ok(Vec::new());
        };
        let mut seen_keys = HashSet::with_capacity(manifest.segments.len());
        let mut ranked = Vec::new();
        let mut next_rank = 0usize;
        for seg_meta in &manifest.segments {
            if !seen_keys.insert(seg_meta.object_key.as_str()) {
                continue;
            }
            let lease = self.cache.get_or_fetch(
                self.store.as_ref(),
                seg_meta.segment_id,
                &seg_meta.object_key,
            )?;
            let seg = ColumnarSegment::open_with_keyring(
                &lease.path,
                self.key_ring.as_deref().cloned(),
            )?;
            let spans = seg.read_all_spans()?;
            drop(seg);
            for sp in spans {
                ranked.push((next_rank, sp));
                next_rank = next_rank.saturating_add(1);
            }
        }
        let (live, _) = dedup_lww_spans(ranked, false);
        Ok(live)
    }
}

/// Combined operational telemetry snapshot for [`StatelessS3ServerEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatelessEngineStats {
    pub durability: StatelessDurability,
    pub snapshot_every: usize,
    pub manifest_poll_ttl_ms: u64,
    pub kms_enabled: bool,
    pub active_manifest_version: u64,
    pub last_full_snapshot_version: u64,
    pub active_segments: usize,
    pub ingest: StatelessIngestStats,
    pub disk_cache: StatelessCacheStats,
    pub ram_cache: StatelessCacheStats,
    pub gc_runs: u64,
    pub gc_orphans_deleted_total: u64,
}

/// Production server-ready Stateless S3 Engine facade bundling [`StatelessS3Ingestor`],
/// [`StatelessS3Reader`], and [`ObjectStore`] for `trajectdb serve --stateless-s3`.
///
/// Guarantees:
/// - Sync-by-default durable ingest (`StatelessDurability::Sync`) that never false-ACKs before
///   S3 `.tseg`/`.tidx` PUT + optimistic-CAS manifest commit.
/// - Compact incremental delta manifests with automatic full-snapshot compaction.
/// - End-to-end KMS encryption for both `.tseg` and `.tidx` (`TIXE`) when `key_ring` is set.
/// - Zero local disk segment files on query pods via `.tidx` FST range GETs + coalesced S3 range
///   GETs backed by a strictly bounded in-RAM CLOCK-LRU cache.
/// - Safe grace-period orphan segment garbage collection.
pub struct StatelessS3ServerEngine {
    store: Arc<dyn ObjectStore>,
    config: StatelessS3Config,
    key_ring: Option<Arc<KeyRing>>,
    ingestor: StatelessS3Ingestor,
    reader: StatelessS3Reader,
    gc_runs: AtomicU64,
    gc_orphans_deleted_total: AtomicU64,
}

impl StatelessS3ServerEngine {
    pub fn new(
        store: Arc<dyn ObjectStore>,
        config: StatelessS3Config,
        key_ring: Option<Arc<KeyRing>>,
    ) -> Result<Self> {
        let ingestor = StatelessS3Ingestor::new(Arc::clone(&store), config.clone())
            .with_key_ring(key_ring.clone());
        let reader = StatelessS3Reader::new(Arc::clone(&store), config.clone())?
            .with_key_ring(key_ring.clone());
        Ok(Self {
            store,
            config,
            key_ring,
            ingestor,
            reader,
            gc_runs: AtomicU64::new(0),
            gc_orphans_deleted_total: AtomicU64::new(0),
        })
    }

    /// Ingest spans honoring `config.durability` (`Sync` [default] awaits durable S3 + CAS commit;
    /// `Async` buffers within bounded `max_retry_bytes`). Returns the number of accepted spans.
    pub fn ingest(&self, spans: Vec<Span>) -> Result<usize> {
        let receipt = self.ingestor.ingest_spans(spans)?;
        if receipt.flushed {
            self.reader.invalidate_poll_ttl();
        }
        Ok(receipt.spans_accepted)
    }

    /// Explicit durable synchronous ingest returning the full [`StatelessCommitReceipt`].
    pub fn ingest_sync(&self, spans: Vec<Span>) -> Result<StatelessCommitReceipt> {
        let receipt = self.ingestor.ingest_spans_sync(spans)?;
        if receipt.flushed {
            self.reader.invalidate_poll_ttl();
        }
        Ok(receipt)
    }

    /// Flush any currently buffered `Async`-mode spans to S3 immediately.
    pub fn flush(&self) -> Result<Option<StatelessFlushReceipt>> {
        let receipt = self.ingestor.flush_now()?;
        if receipt.as_ref().is_some_and(|r| r.flushed) {
            self.reader.invalidate_poll_ttl();
        }
        Ok(receipt)
    }

    /// Return all active segments from the manifest, polling/refreshing from S3 according to
    /// `config.manifest_poll_ttl_ms` (reusing cached manifest state to fetch only new deltas!).
    pub fn list_active_segments(&self) -> Result<Vec<StatelessSegmentMeta>> {
        Ok(self
            .reader
            .refresh_manifest_if_stale()?
            .map(|m| m.segments)
            .unwrap_or_default())
    }

    /// Force an immediate manifest refresh from S3 regardless of `manifest_poll_ttl_ms`.
    pub fn refresh_manifest(&self) -> Result<Option<StatelessManifest>> {
        self.reader.refresh_manifest()
    }

    /// Search active S3 micro-segments using `.tidx` FST range GETs (supporting KMS `TIXE`)
    /// without downloading `.tseg` payloads, returning `(StatelessSegmentMeta, candidate_row_ids)`.
    pub fn search_text_candidates(
        &self,
        terms: &[&str],
    ) -> Result<Vec<(StatelessSegmentMeta, Vec<u32>)>> {
        self.reader.search_text_candidates(terms)
    }

    /// Read spans from `seg` via coalesced S3 range GETs + in-RAM CLOCK-LRU cache (ZERO local
    /// disk segment files!). Pass `row_ids = Some(ids)` to decode only matching candidate rows.
    pub fn read_spans(
        &self,
        seg: &StatelessSegmentMeta,
        row_ids: Option<&[u32]>,
    ) -> Result<Vec<Span>> {
        self.reader.read_spans_remote(seg, row_ids)
    }

    /// Persist a named control-plane/catalog state blob durably in S3 under
    /// `<prefix>/stateless_state/{name}` (e.g. KMS `envelopes.json`, roles/RLS, scores, MVs,
    /// dictionaries, and custom-table metadata shared across stateless pods).
    pub fn put_state_object(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let key = stateless_state_key(&self.config.prefix, name)?;
        self.store.put(&key, bytes)
    }

    /// Load a named control-plane/catalog state blob from `<prefix>/stateless_state/{name}`,
    /// returning `Ok(None)` cleanly if the object does not yet exist.
    pub fn get_state_object(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let key = stateless_state_key(&self.config.prefix, name)?;
        match self.store.get(&key) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(DbError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Delete a named state blob under `<prefix>/stateless_state/{name}` (idempotent on 404).
    pub fn delete_state_object(&self, name: &str) -> Result<()> {
        let key = stateless_state_key(&self.config.prefix, name)?;
        match self.store.delete(&key) {
            Ok(()) | Err(DbError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// List state blob names under `<prefix>/stateless_state/{sub_prefix}`.
    pub fn list_state_objects(&self, sub_prefix: &str) -> Result<Vec<String>> {
        let base = join_prefix(&self.config.prefix, "stateless_state/");
        let search_prefix = if sub_prefix.trim().is_empty() {
            base.clone()
        } else {
            let trimmed = sub_prefix.trim().trim_start_matches('/');
            if trimmed.contains("..") || trimmed.contains('\\') || trimmed.contains('\0') {
                return Err(DbError::InvalidArgument(format!(
                    "invalid stateless state sub-prefix '{sub_prefix}'"
                )));
            }
            format!("{base}{trimmed}")
        };
        let keys = self.store.list(&search_prefix)?;
        Ok(keys
            .into_iter()
            .filter_map(|k| k.strip_prefix(&base).map(str::to_string))
            .collect())
    }

    /// Single-trace lookup skipping non-matching S3 segments in RAM via per-segment inline
    /// TraceId Bloom filters (`StatelessSegmentMeta::trace_bloom_b64`) and applying cross-segment
    /// `SpanLwwKey` LWW deduplication + tombstone suppression (ZERO full S3 scan!).
    pub fn read_trace_spans(&self, trace_id: TraceId) -> Result<Vec<Span>> {
        self.reader.read_trace_spans_remote(trace_id)
    }

    /// Bounded, zone-map pruned span query returning at most `max_rows` live spans directly across
    /// active S3 micro-segments with ZERO local disk files and tombstone-safe LWW deduplication.
    pub fn read_spans_bounded(
        &self,
        time_min_ns: Option<i64>,
        time_max_ns: Option<i64>,
        max_rows: usize,
    ) -> Result<Vec<Span>> {
        self.reader
            .read_spans_bounded_remote(time_min_ns, time_max_ns, max_rows)
    }

    /// Zone-map pruned span query across active S3 micro-segments with ZERO local disk files and
    /// full cross-segment LWW deduplication + tombstone suppression.
    pub fn read_all_spans(
        &self,
        time_min_ns: Option<i64>,
        time_max_ns: Option<i64>,
    ) -> Result<Vec<Span>> {
        self.reader.read_all_spans_remote(time_min_ns, time_max_ns)
    }

    /// Merge old micro-segments into a single compacted `.tseg` + `.tidx` (applying LWW dedup +
    /// tombstone compaction) and commit atomically via optimistic CAS (`ManifestFormat::Full`),
    /// bounding manifest growth and allowing grace-period orphan GC to reap retired segments.
    pub fn compact_segments(&self, min_segments: usize) -> Result<Option<StatelessCompactStats>> {
        let res = self.ingestor.compact_segments(min_segments)?;
        if res.is_some() {
            self.reader.invalidate_poll_ttl();
        }
        Ok(res)
    }

    /// Convenience helper compacting whenever at least 2 active micro-segments exist.
    pub fn compact_all_segments(&self) -> Result<Option<StatelessCompactStats>> {
        self.compact_segments(2)
    }

    /// Run safe grace-period orphan segment garbage collection over `<prefix>/stateless_segments/`.
    pub fn gc_orphans(&self, grace_period_secs: u64) -> Result<GcStats> {
        let stats = self.ingestor.gc_orphan_segments(grace_period_secs)?;
        self.gc_runs.fetch_add(1, Ordering::Relaxed);
        self.gc_orphans_deleted_total
            .fetch_add(stats.orphans_deleted as u64, Ordering::Relaxed);
        Ok(stats)
    }

    /// Run safe grace-period orphan segment GC preferring authoritative server-side `LastModified`.
    pub fn gc_orphans_with_last_modified<F>(
        &self,
        grace_period_secs: u64,
        now_secs: u64,
        last_modified_secs: F,
    ) -> Result<GcStats>
    where
        F: Fn(&str) -> Option<u64>,
    {
        let stats = self.ingestor.gc_orphan_segments_with_last_modified(
            grace_period_secs,
            now_secs,
            last_modified_secs,
        )?;
        self.gc_runs.fetch_add(1, Ordering::Relaxed);
        self.gc_orphans_deleted_total
            .fetch_add(stats.orphans_deleted as u64, Ordering::Relaxed);
        Ok(stats)
    }

    /// Snapshot combined ingest, manifest, cache, and GC telemetry.
    pub fn stats(&self) -> StatelessEngineStats {
        let ingest = self.ingestor.stats();
        let reader_ver = self.reader.current_manifest_version();
        let active_segments = self
            .reader
            .current_manifest()
            .map(|m| m.segments.len())
            .unwrap_or(0);
        StatelessEngineStats {
            durability: self.config.durability,
            snapshot_every: self.config.snapshot_every,
            manifest_poll_ttl_ms: self.config.manifest_poll_ttl_ms,
            kms_enabled: self.key_ring.is_some(),
            active_manifest_version: reader_ver.max(ingest.last_manifest_version),
            last_full_snapshot_version: self.reader.last_full_snapshot_version(),
            active_segments,
            ingest,
            disk_cache: self.reader.cache_stats(),
            ram_cache: self.reader.ram_cache_stats(),
            gc_runs: self.gc_runs.load(Ordering::Relaxed),
            gc_orphans_deleted_total: self.gc_orphans_deleted_total.load(Ordering::Relaxed),
        }
    }

    pub fn ingestor(&self) -> &StatelessS3Ingestor {
        &self.ingestor
    }

    pub fn reader(&self) -> &StatelessS3Reader {
        &self.reader
    }

    pub fn store(&self) -> &Arc<dyn ObjectStore> {
        &self.store
    }

    pub fn config(&self) -> &StatelessS3Config {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::object_store::InMemoryObjectStore;

    fn make_span(ts: u64, model: &str) -> Span {
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("span_{ts}"),
            model: model.into(),
            start_ns: ts,
            end_ns: ts + 1_000_000,
            ..Span::default()
        }
    }

    #[test]
    fn test_manifest_json_roundtrip_and_large_ids() {
        let m = StatelessManifest {
            version: 7,
            parent_version: 6,
            created_ns: 1_700_000_000_000_000_000,
            writer_pod_id: "pod-alpha".into(),
            commit_nonce: "deadbeef01020304".into(),
            segments: vec![StatelessManifestSegment {
                segment_id: 0x7FFF_FFFF_0000_1234,
                object_key: "p/segments/seg_7fffffff00001234.tseg".into(),
                tidx_object_key: Some("p/segments/seg_7fffffff00001234.tidx".into()),
                file_size_bytes: 12_345,
                row_count: 50,
                min_ts: 100,
                max_ts: 200,
                pod_id: "pod-alpha".into(),
                created_ns: 1_700_000_000_000_000_000,
                models: vec!["gpt-4o".into()],
                providers: vec!["openai".into()],
                agents: vec!["planner".into()],
                tools: vec!["search".into()],
                experiments: vec![],
                min_duration_ns: 10,
                max_duration_ns: 1000,
                trace_bloom_b64: None,
                has_tombstones: false,
                has_lww: false,
            }],
        };
        let bytes = m.to_json_bytes();
        let decoded = StatelessManifest::from_json_bytes(&bytes).unwrap();
        assert_eq!(decoded, m);

        // Delta entry roundtrip + retired_segment_ids.
        let delta = StatelessManifestEntry {
            version: 8,
            parent_version: 7,
            created_ns: 1_700_000_000_100_000_000,
            writer_pod_id: "pod-beta".into(),
            commit_nonce: "cafebabe01020304".into(),
            format: ManifestFormat::Delta {
                base_version: 4,
                added_segments: m.segments.clone(),
                retired_segment_ids: vec![42, 99],
            },
        };
        let d_bytes = delta.to_json_bytes();
        let d_decoded = StatelessManifestEntry::from_json_bytes(&d_bytes).unwrap();
        assert_eq!(d_decoded, delta);
    }

    #[test]
    fn test_segment_timestamp_key_parsing() {
        let k = stateless_segment_key_with_ts("prod", 1_700_000_123, 0x00ab_cdef_1234_5678);
        assert_eq!(
            parse_stateless_segment_timestamp_secs(&k),
            Some(1_700_000_123)
        );
        let tk = stateless_tidx_key_with_ts("prod", 1_700_000_123, 0x00ab_cdef_1234_5678);
        assert_eq!(
            parse_stateless_segment_timestamp_secs(&tk),
            Some(1_700_000_123)
        );
        assert_eq!(
            tidx_key_for_segment_key(&k),
            tk,
            "tidx_key_for_segment_key must match stateless_tidx_key_with_ts"
        );
        let legacy = stateless_segment_key("prod", 0x1234);
        assert_eq!(parse_stateless_segment_timestamp_secs(&legacy), None);
    }

    #[test]
    fn test_stateless_ingestor_buffer_and_flush_now() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let cache_dir = std::env::temp_dir().join(format!(
            "tdb_stateless_unit_{}",
            SpanId::new_random().to_hex()
        ));
        let cfg = StatelessS3Config {
            max_batch_spans: 10,
            max_batch_bytes: 1024 * 1024,
            max_retry_bytes: 4 * 1024 * 1024,
            flush_interval_ms: 60_000,
            local_cache_dir: cache_dir.clone(),
            max_cache_bytes: 1024 * 1024,
            prefix: "unit-test".into(),
            durability: StatelessDurability::Async,
            ..StatelessS3Config::default()
        };
        let ingestor = StatelessS3Ingestor::new(Arc::clone(&store), cfg.clone());

        // Under threshold in Async mode: buffered only.
        let r1 = ingestor
            .ingest_spans(vec![make_span(1000, "gpt-4o"), make_span(2000, "gpt-4o")])
            .unwrap();
        assert!(!r1.flushed);
        assert_eq!(r1.spans_accepted, 2);
        assert_eq!(ingestor.stats().spans_buffered, 2);

        // Explicit flush_now commits v1 to S3!
        let r2 = ingestor.flush_now().unwrap().expect("should flush");
        assert!(r2.flushed);
        assert_eq!(r2.manifest_version, 1);
        assert_eq!(r2.spans_flushed, 2);
        assert_eq!(ingestor.current_manifest_version().unwrap(), 1);
        assert!(ingestor.flush_now().unwrap().is_none());

        let reader = StatelessS3Reader::new(Arc::clone(&store), cfg).unwrap();
        let all = reader.scan_all().unwrap();
        assert_eq!(all.len(), 2);

        let _ = fs::remove_dir_all(&cache_dir);
    }
}
