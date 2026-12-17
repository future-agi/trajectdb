//! Multi-Raft Per-Shard Quorum Replication, Monotonic Fencing Tokens & Automatic Leader Failover.
//!
//! Architecture (TiKV / CockroachDB Multi-Raft pattern):
//! - **Per-Shard Independent Consensus Groups (`ShardRaftGroup` / `MultiRaftGroup`):**
//!   Each shard `shard_id: u32` runs its own independent `RaftNode` persisted under
//!   `<data_dir>/multi_raft/shard_<shard_id>/` with durable term, vote, CRC32C-verified log,
//!   crash-atomic snapshots, persisted `last_applied_index`, and monotonic `FencingToken`.
//! - **Split-Brain Fencing Guard (`FencingGuard`):**
//!   Persists the highest observed `(term, leader_id, commit_index)` per shard atomically on disk
//!   and hard-rejects ANY write, segment flush, or S3 manifest commit carrying a stale
//!   `fencing_term < highest_observed_term` (`"stale leader fencing token rejected"`).
//! - **Multiplexed TCP/HTTP + Optional mTLS Transport (`MultiRaftTransport` + `MultiRaftClusterNode`):**
//!   Multiplexes all hosted shard groups over ONE listening socket per node via:
//!   - `POST /raft/group/{shard_id}/request_vote`
//!   - `POST /raft/group/{shard_id}/append_entries`
//!   - `POST /raft/group/{shard_id}/install_snapshot`
//!   - `POST /raft/group/{shard_id}/propose`
//!   - `GET  /raft/group/{shard_id}/status`
//!   - `GET  /raft/status`
//! - **Automatic Failover Router (`ShardLeaderTracker` + `ShardLeaderRouter`):**
//!   Caches the current leader per shard, follows `NotLeader { leader_hint, current_term }` redirects,
//!   detects dead/partitioned leaders on connect/RPC failure, probes replicas during re-election,
//!   and retries idempotently (stable `(trace_id, span_id)` deduplication) until quorum commit succeeds!

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

pub use crate::cluster::raft::MAX_RAFT_TERM;
use crate::cluster::raft::{
    encode_lossless_u64_json, estimate_append_entry_encoded_bytes, raft_snapshot_aad,
    AppendEntriesReq, AppendEntriesResp,
    InstallSnapshotReq, InstallSnapshotResp, RaftLogEntry, RaftNode, RaftRole, RequestVoteReq,
    RequestVoteResp, APPEND_ENTRIES_ENVELOPE_OVERHEAD_BYTES, MAX_APPEND_ENTRIES_ENCODED_BYTES,
};
use crate::codec::base64::{base64_decode, base64_encode};
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{KeyRing, is_aead_envelope};
use crate::crypto::tls::{MaybeTlsStream, TlsClientConfig, TlsServerConfig};
use crate::engine::{ReplicatedApplyGuard, TrajectDb};
use crate::error::{DbError, Result};
use crate::model::eval::EvalScore;
use crate::model::ids::{SpanId, TraceId, now_unix_nanos};
use crate::model::span::{Span, SpanLwwKey};
use crate::server::http::{
    read_bounded_line, read_http_request_from_reader_raw, write_http_response, HttpRequest,
    HttpResponse,
};

const SNAPSHOT_FORMAT_TAG: &str = "trajectdb_multi_raft_snap_v1";
const SNAPSHOT_STREAM_MANIFEST_TAG: &str = "trajectdb_multi_raft_snap_stream_manifest_v2";
const SNAPSHOT_STREAM_CHUNK_TAG: &str = "trajectdb_multi_raft_snap_stream_chunk_v2";
const SNAPSHOT_LZ4_MAGIC: &[u8; 6] = b"TRLZ4\x01";
const SNAPSHOT_ZSTD_MAGIC: &[u8; 6] = b"TRZST\x01";
const MAX_RPC_BODY_BYTES: usize = 96 * 1024 * 1024;
const MAX_STREAM_CHUNK_UNCOMPRESSED_BYTES: usize = 96 * 1024 * 1024;
const MAX_UNCOMPRESSED_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024;
const MAX_ASSEMBLED_SNAPSHOT_BYTES: usize = 512 * 1024 * 1024;
/// Estimated JSON budget for a v2 span or score batch (`2 MiB`). One record can exceed it.
const SNAPSHOT_STREAM_TARGET_RAW_BYTES: usize = 2 * 1024 * 1024;
/// Legacy snapshot payload per RPC before base64 encoding. V2 sends one chunk file per request.
pub const DEFAULT_SNAPSHOT_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const UNHEALTHY_COOLDOWN: Duration = Duration::from_millis(500);
const STALE_FENCING_MSG: &str = "stale leader fencing token rejected";
/// Maximum integer accepted on non-term Raft RPC wire fields (`i64::MAX`), ensuring JSON integer
/// encoding and decoding agree losslessly with zero sign-wrap (`TRA-65`).
const MAX_RAFT_WIRE_U64: u64 = i64::MAX as u64;

fn parse_strict_raft_u64(v: &JsonValue, field: &str, ctx: &str) -> Result<u64> {
    match v {
        JsonValue::Int(i) if *i >= 0 => Ok(*i as u64),
        _ => Err(DbError::InvalidArgument(format!(
            "{ctx} invalid {field}: must be a JSON integer in 0..={MAX_RAFT_WIRE_U64}"
        ))),
    }
}

fn parse_strict_raft_term(v: &JsonValue, field: &str, ctx: &str) -> Result<u64> {
    match v {
        JsonValue::Int(i) if *i >= 0 && (*i as u64) <= MAX_RAFT_TERM => Ok(*i as u64),
        _ => Err(DbError::InvalidArgument(format!(
            "{ctx} invalid {field}: must be a JSON integer in 0..={MAX_RAFT_TERM}"
        ))),
    }
}

fn parse_required_strict_raft_term(obj: &JsonValue, field: &str, ctx: &str) -> Result<u64> {
    let val = obj
        .get(field)
        .ok_or_else(|| DbError::InvalidArgument(format!("{ctx} missing {field}")))?;
    parse_strict_raft_term(val, field, ctx)
}

fn parse_optional_strict_raft_term(obj: &JsonValue, field: &str, ctx: &str) -> Result<u64> {
    match obj.get(field) {
        None | Some(JsonValue::Null) => Ok(0),
        Some(val) => parse_strict_raft_term(val, field, ctx),
    }
}

fn encode_checked_raft_term(term: u64, field: &str, ctx: &str) -> Result<JsonValue> {
    if term > MAX_RAFT_TERM {
        return Err(DbError::InvalidArgument(format!(
            "{ctx} {field}={term} exceeds MAX_RAFT_TERM ({MAX_RAFT_TERM})"
        )));
    }
    Ok(JsonValue::Int(term as i64))
}

fn encode_checked_raft_u64(v: u64, field: &str, ctx: &str) -> Result<JsonValue> {
    if v > MAX_RAFT_WIRE_U64 {
        return Err(DbError::InvalidArgument(format!(
            "{ctx} {field}={v} exceeds MAX_RAFT_WIRE_U64 ({MAX_RAFT_WIRE_U64})"
        )));
    }
    Ok(JsonValue::Int(v as i64))
}

fn parse_required_strict_raft_u64(obj: &JsonValue, field: &str, ctx: &str) -> Result<u64> {
    let val = obj
        .get(field)
        .ok_or_else(|| DbError::InvalidArgument(format!("{ctx} missing {field}")))?;
    parse_strict_raft_u64(val, field, ctx)
}

fn parse_optional_strict_raft_u64(obj: &JsonValue, field: &str, ctx: &str) -> Result<u64> {
    match obj.get(field) {
        None | Some(JsonValue::Null) => Ok(0),
        Some(val) => parse_strict_raft_u64(val, field, ctx),
    }
}

fn decode_lossless_u64_json(v: &JsonValue, field: &str, ctx: &str) -> Result<u64> {
    match v {
        JsonValue::Int(i) if *i >= 0 => Ok(*i as u64),
        JsonValue::String(s) => s.parse::<u64>().map_err(|_| {
            DbError::InvalidArgument(format!("{ctx} invalid {field} string '{s}'"))
        }),
        _ => Err(DbError::InvalidArgument(format!(
            "{ctx} invalid {field}: expected non-negative integer or u64 string"
        ))),
    }
}

/// Global monotonic counter of Multi-Raft state-machine apply errors (both halted divergence/transient
/// errors and deterministic leader-side entry errors), exported via `/metrics` as
/// `trajectdb_multi_raft_apply_errors_total` (`TRA-62`).
static MULTI_RAFT_APPLY_ERRORS_TOTAL: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Return the cumulative count of Multi-Raft state-machine apply errors observed by this process.
pub fn multi_raft_apply_errors_total() -> u64 {
    MULTI_RAFT_APPLY_ERRORS_TOTAL.load(Ordering::Relaxed)
}

const RAFT_APPLY_STATEMENT_STRIDE: u32 = 1024;

std::thread_local! {
    static CURRENT_RAFT_APPLY_ENTRY: std::cell::Cell<Option<(u32, u64)>> =
        const { std::cell::Cell::new(None) };
    static CURRENT_RAFT_APPLY_STEP: std::cell::Cell<u32> =
        const { std::cell::Cell::new(0) };
    static CURRENT_RAFT_APPLY_STMT_INDEX: std::cell::Cell<u32> =
        const { std::cell::Cell::new(0) };
    static CURRENT_RAFT_APPLY_ACTION_INDEX: std::cell::Cell<u32> =
        const { std::cell::Cell::new(1) };
    static IN_RAFT_APPLY_STATEMENT: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    static CURRENT_RAFT_APPLY_STRICT_DATASET: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Process-wide tracker of halted shard groups per `TrajectDb` pointer so a clean apply pass on
/// shard B NEVER clears `is_multi_raft_apply_halted()` while shard A on the same DB is halted.
static HALTED_SHARD_GROUPS_BY_DB: std::sync::LazyLock<Mutex<HashMap<usize, HashSet<u32>>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

fn set_db_shard_apply_halted(db: &Arc<TrajectDb>, shard_id: u32, halted: bool) {
    let key = Arc::as_ptr(db) as usize;
    let any_halted = if let Ok(mut map) = HALTED_SHARD_GROUPS_BY_DB.lock() {
        if halted {
            map.entry(key).or_default().insert(shard_id);
            true
        } else if let Some(set) = map.get_mut(&key) {
            set.remove(&shard_id);
            if set.is_empty() {
                map.remove(&key);
                false
            } else {
                true
            }
        } else {
            false
        }
    } else {
        halted
    };
    db.set_multi_raft_apply_halted(any_halted);
}

/// Return the `(shard_id, raft_index)` currently being applied on this thread by
/// `ShardRaftGroup::apply_committed`, if any.
pub(crate) fn current_raft_apply_entry() -> Option<(u32, u64)> {
    CURRENT_RAFT_APPLY_ENTRY.with(|c| c.get())
}

/// Record whether the current Multi-Raft dataset payload carries the upgraded leader's strict
/// version-conflict marker (`_tdb_raft_strict_version: true`).
pub(crate) fn set_current_raft_apply_strict_dataset(strict: bool) {
    CURRENT_RAFT_APPLY_STRICT_DATASET.with(|c| c.set(strict));
}

/// Consume and return whether the current Multi-Raft dataset payload requires strict apply-time
/// duplicate-version conflict enforcement.
pub(crate) fn take_current_raft_apply_strict_dataset() -> bool {
    CURRENT_RAFT_APPLY_STRICT_DATASET.with(|c| c.replace(false))
}

/// RAII scope marking one top-level SQL statement inside a Raft apply entry.
///
/// Advances the statement-position index unconditionally at statement entry so that
/// branch-dependent early returns (for example `TRUNCATE TABLE IF EXISTS` on a missing
/// table or an `INSERT ... SELECT` producing zero rows) never shift step ordinals of
/// later statements during crash-recovery replay.
pub(crate) struct ScopedRaftApplyStatement {
    entered: bool,
    prev_action: u32,
}

impl ScopedRaftApplyStatement {
    pub(crate) fn enter() -> Self {
        let active = CURRENT_RAFT_APPLY_ENTRY.with(|c| c.get().is_some());
        if !active {
            return Self {
                entered: false,
                prev_action: 1,
            };
        }
        let already_in = IN_RAFT_APPLY_STATEMENT.with(|f| f.replace(true));
        if already_in {
            return Self {
                entered: false,
                prev_action: 1,
            };
        }
        let stmt_idx = CURRENT_RAFT_APPLY_STMT_INDEX.with(|s| {
            let next = s.get().saturating_add(1);
            s.set(next);
            next
        });
        let prev_action = CURRENT_RAFT_APPLY_ACTION_INDEX.with(|a| a.replace(1));
        let step = stmt_idx
            .saturating_mul(RAFT_APPLY_STATEMENT_STRIDE)
            .saturating_add(1);
        CURRENT_RAFT_APPLY_STEP.with(|st| st.set(step));
        Self {
            entered: true,
            prev_action,
        }
    }
}

impl Drop for ScopedRaftApplyStatement {
    fn drop(&mut self) {
        if self.entered {
            CURRENT_RAFT_APPLY_ACTION_INDEX.with(|a| a.set(self.prev_action));
            IN_RAFT_APPLY_STATEMENT.with(|f| f.set(false));
        }
    }
}

/// Set the deterministic 1-based sub-action ordinal inside a multi-action statement
/// (such as `ALTER TABLE t action1, action2`).
pub(crate) fn set_raft_apply_action_index(action_idx: u32) {
    if !IN_RAFT_APPLY_STATEMENT.with(|f| f.get()) {
        return;
    }
    let clamped = action_idx.clamp(1, RAFT_APPLY_STATEMENT_STRIDE - 1);
    CURRENT_RAFT_APPLY_ACTION_INDEX.with(|a| a.set(clamped));
    let stmt_idx = CURRENT_RAFT_APPLY_STMT_INDEX.with(|s| s.get()).max(1);
    let step = stmt_idx
        .saturating_mul(RAFT_APPLY_STATEMENT_STRIDE)
        .saturating_add(clamped);
    CURRENT_RAFT_APPLY_STEP.with(|st| st.set(step));
}

/// Return the deterministic per-statement cursor `(shard_id, raft_index, step_ordinal)`
/// (`step_ordinal >= 1`) for the Raft log entry currently being applied on this thread.
///
/// Inside a [`ScopedRaftApplyStatement`], the ordinal is determined strictly by
/// `(statement_position, action_position)` rather than whether earlier statements performed
/// a physical table write. Outside a statement scope (e.g. direct `InsertCustomRows`), each
/// call advances to the next statement slot.
pub(crate) fn next_raft_apply_step() -> Option<(u32, u64, u32)> {
    CURRENT_RAFT_APPLY_ENTRY.with(|c| {
        c.get().map(|(shard_id, raft_index)| {
            if IN_RAFT_APPLY_STATEMENT.with(|f| f.get()) {
                let stmt_idx = CURRENT_RAFT_APPLY_STMT_INDEX.with(|s| s.get()).max(1);
                let action_idx = CURRENT_RAFT_APPLY_ACTION_INDEX
                    .with(|a| a.get())
                    .clamp(1, RAFT_APPLY_STATEMENT_STRIDE - 1);
                let step = stmt_idx
                    .saturating_mul(RAFT_APPLY_STATEMENT_STRIDE)
                    .saturating_add(action_idx);
                CURRENT_RAFT_APPLY_STEP.with(|st| st.set(step));
                (shard_id, raft_index, step)
            } else {
                let stmt_idx = CURRENT_RAFT_APPLY_STMT_INDEX.with(|s| {
                    let next = s.get().saturating_add(1);
                    s.set(next);
                    next
                });
                let step = stmt_idx
                    .saturating_mul(RAFT_APPLY_STATEMENT_STRIDE)
                    .saturating_add(1);
                CURRENT_RAFT_APPLY_STEP.with(|st| st.set(step));
                (shard_id, raft_index, step)
            }
        })
    })
}

/// Return the current statement cursor `(shard_id, raft_index, step_ordinal)` without advancing
/// it (defaulting to `step_ordinal = 1` if no preceding step incremented the counter). Used by
/// downstream incremental MV feeds so they share the exact step ordinal of the base-table insert.
pub(crate) fn current_raft_apply_step() -> Option<(u32, u64, u32)> {
    CURRENT_RAFT_APPLY_ENTRY.with(|c| {
        c.get().map(|(shard_id, raft_index)| {
            let step = CURRENT_RAFT_APPLY_STEP.with(|s| s.get()).max(1);
            (shard_id, raft_index, step)
        })
    })
}

struct ScopedRaftApplyEntry {
    prev_entry: Option<(u32, u64)>,
    prev_step: u32,
    prev_stmt_index: u32,
    prev_action_index: u32,
    prev_in_stmt: bool,
    prev_strict_dataset: bool,
}

impl ScopedRaftApplyEntry {
    fn enter(shard_id: u32, raft_index: u64) -> Self {
        let prev_entry = CURRENT_RAFT_APPLY_ENTRY.with(|c| c.replace(Some((shard_id, raft_index))));
        let prev_step = CURRENT_RAFT_APPLY_STEP.with(|s| s.replace(0));
        let prev_stmt_index = CURRENT_RAFT_APPLY_STMT_INDEX.with(|s| s.replace(0));
        let prev_action_index = CURRENT_RAFT_APPLY_ACTION_INDEX.with(|a| a.replace(1));
        let prev_in_stmt = IN_RAFT_APPLY_STATEMENT.with(|f| f.replace(false));
        let prev_strict_dataset = CURRENT_RAFT_APPLY_STRICT_DATASET.with(|d| d.replace(false));
        Self {
            prev_entry,
            prev_step,
            prev_stmt_index,
            prev_action_index,
            prev_in_stmt,
            prev_strict_dataset,
        }
    }
}

impl Drop for ScopedRaftApplyEntry {
    fn drop(&mut self) {
        CURRENT_RAFT_APPLY_ENTRY.with(|c| c.set(self.prev_entry));
        CURRENT_RAFT_APPLY_STEP.with(|s| s.set(self.prev_step));
        CURRENT_RAFT_APPLY_STMT_INDEX.with(|s| s.set(self.prev_stmt_index));
        CURRENT_RAFT_APPLY_ACTION_INDEX.with(|a| a.set(self.prev_action_index));
        IN_RAFT_APPLY_STATEMENT.with(|f| f.set(self.prev_in_stmt));
        CURRENT_RAFT_APPLY_STRICT_DATASET.with(|d| d.set(self.prev_strict_dataset));
    }
}

/// Run `f` on this thread as if Raft log entry `(shard_id, raft_index)` were being applied, so
/// storage-level tests outside this module can drive the per-entry step cursors.
#[cfg(test)]
pub(crate) fn with_raft_apply_entry_for_test<R>(
    shard_id: u32,
    raft_index: u64,
    f: impl FnOnce() -> R,
) -> R {
    let _scope = ScopedRaftApplyEntry::enter(shard_id, raft_index);
    f()
}

// ── Core Types & Fencing Tokens ───────────────────────────────────────────────────────────────────

/// Monotonic fencing token issued by a shard's Raft leader: `(term, leader_id, commit_index)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct FencingToken {
    pub term: u64,
    pub leader_id: u64,
    pub commit_index: u64,
}

impl FencingToken {
    pub const fn new(term: u64, leader_id: u64, commit_index: u64) -> Self {
        Self {
            term,
            leader_id,
            commit_index,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("term".into(), encode_lossless_u64_json(self.term));
        m.insert("leader_id".into(), encode_lossless_u64_json(self.leader_id));
        m.insert(
            "commit_index".into(),
            encode_lossless_u64_json(self.commit_index),
        );
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let term_val = v
            .get("term")
            .ok_or_else(|| DbError::InvalidArgument("fencing_token missing term".into()))?;
        let term = decode_lossless_u64_json(term_val, "term", "fencing_token")?;
        let leader_id = match v.get("leader_id") {
            None | Some(JsonValue::Null) => 0,
            Some(val) => decode_lossless_u64_json(val, "leader_id", "fencing_token")?,
        };
        let commit_index = match v.get("commit_index") {
            None | Some(JsonValue::Null) => 0,
            Some(val) => decode_lossless_u64_json(val, "commit_index", "fencing_token")?,
        };
        Ok(Self {
            term,
            leader_id,
            commit_index,
        })
    }
}

/// Network endpoint metadata for a single replica of a shard's Raft group.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ShardReplicaEndpoint {
    pub node_id: u64,
    pub shard_id: u32,
    pub http_addr: String,
    pub raft_addr: String,
}

impl ShardReplicaEndpoint {
    pub fn new(
        node_id: u64,
        shard_id: u32,
        http_addr: impl Into<String>,
        raft_addr: impl Into<String>,
    ) -> Self {
        Self {
            node_id,
            shard_id,
            http_addr: http_addr.into(),
            raft_addr: raft_addr.into(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("node_id".into(), JsonValue::Int(self.node_id as i64));
        m.insert("shard_id".into(), JsonValue::Int(self.shard_id as i64));
        m.insert(
            "http_addr".into(),
            JsonValue::String(self.http_addr.clone()),
        );
        m.insert(
            "raft_addr".into(),
            JsonValue::String(self.raft_addr.clone()),
        );
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let node_id = v
            .get("node_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::InvalidArgument("endpoint missing node_id".into()))?;
        let shard_id = v
            .get("shard_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::InvalidArgument("endpoint missing shard_id".into()))?
            as u32;
        let http_addr = v
            .get("http_addr")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let raft_addr = v
            .get("raft_addr")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("endpoint missing raft_addr".into()))?
            .to_string();
        Ok(Self {
            node_id,
            shard_id,
            http_addr,
            raft_addr,
        })
    }
}

/// Structured leader redirect returned when a write targets a non-leader replica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotLeader {
    pub shard_id: u32,
    pub leader_id: Option<u64>,
    pub leader_hint: Option<String>,
    pub current_term: u64,
}

impl NotLeader {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("committed".into(), JsonValue::Bool(false));
        m.insert("not_leader".into(), JsonValue::Bool(true));
        m.insert("shard_id".into(), JsonValue::Int(self.shard_id as i64));
        if let Some(lid) = self.leader_id {
            m.insert("leader_id".into(), JsonValue::Int(lid as i64));
        }
        if let Some(ref hint) = self.leader_hint {
            m.insert("leader_hint".into(), JsonValue::String(hint.clone()));
        }
        m.insert(
            "current_term".into(),
            JsonValue::Int(self.current_term as i64),
        );
        m.insert("error".into(), JsonValue::String("not leader".into()));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue, fallback_shard_id: u32) -> Self {
        Self {
            shard_id: v
                .get("shard_id")
                .and_then(|x| x.as_u64())
                .map(|s| s as u32)
                .unwrap_or(fallback_shard_id),
            leader_id: v.get("leader_id").and_then(|x| x.as_u64()),
            leader_hint: v
                .get("leader_hint")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            current_term: v.get("current_term").and_then(|x| x.as_u64()).unwrap_or(0),
        }
    }
}

/// Quorum commit receipt returned by a shard's Raft leader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposeReceipt {
    pub shard_id: u32,
    pub index: u64,
    pub term: u64,
    pub leader_id: u64,
    pub fencing_token: FencingToken,
    pub applied_spans: usize,
    /// Optional HTTP status code returned by `MultiRaftCmd::ApplyLocalHttpWrite`.
    pub http_status: Option<u16>,
    /// Optional base64-encoded HTTP response body returned by `MultiRaftCmd::ApplyLocalHttpWrite`.
    pub http_body_b64: Option<String>,
    /// True when an idempotent operation (`InsertCustomRows` with `op_id`) was already applied.
    pub idempotency_replayed: bool,
}

impl ProposeReceipt {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("committed".into(), JsonValue::Bool(true));
        m.insert("shard_id".into(), JsonValue::Int(self.shard_id as i64));
        m.insert("index".into(), JsonValue::Int(self.index as i64));
        m.insert("term".into(), JsonValue::Int(self.term as i64));
        m.insert("leader_id".into(), JsonValue::Int(self.leader_id as i64));
        m.insert("fencing_token".into(), self.fencing_token.to_json());
        m.insert(
            "applied_spans".into(),
            JsonValue::Int(self.applied_spans as i64),
        );
        if let Some(st) = self.http_status {
            m.insert("http_status".into(), JsonValue::Int(st as i64));
        }
        if let Some(ref body_b64) = self.http_body_b64 {
            m.insert("http_body_b64".into(), JsonValue::String(body_b64.clone()));
        }
        if self.idempotency_replayed {
            m.insert("idempotency_replayed".into(), JsonValue::Bool(true));
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let shard_id = v
            .get("shard_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::InvalidArgument("receipt missing shard_id".into()))?
            as u32;
        let index = v
            .get("index")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::InvalidArgument("receipt missing index".into()))?;
        let term = v
            .get("term")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::InvalidArgument("receipt missing term".into()))?;
        let leader_id = v.get("leader_id").and_then(|x| x.as_u64()).unwrap_or(0);
        let fencing_token = match v.get("fencing_token") {
            Some(ft) => FencingToken::from_json(ft)?,
            None => FencingToken::new(term, leader_id, index),
        };
        let applied_spans = v
            .get("applied_spans")
            .and_then(|x| x.as_u64())
            .unwrap_or(0) as usize;
        let http_status = v
            .get("http_status")
            .and_then(|x| x.as_u64())
            .and_then(|u| u16::try_from(u).ok());
        let http_body_b64 = v
            .get("http_body_b64")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let idempotency_replayed = v
            .get("idempotency_replayed")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        Ok(Self {
            shard_id,
            index,
            term,
            leader_id,
            fencing_token,
            applied_spans,
            http_status,
            http_body_b64,
            idempotency_replayed,
        })
    }
}

/// Outcome of a single proposal RPC against one replica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposeOutcome {
    Committed(ProposeReceipt),
    NotLeader(NotLeader),
}

/// Live status snapshot for a single shard Raft group hosted on a node.
#[derive(Debug, Clone)]
pub struct ShardGroupStatus {
    pub shard_id: u32,
    pub node_id: u64,
    pub role: RaftRole,
    pub current_term: u64,
    pub leader_id: Option<u64>,
    pub leader_addr: Option<String>,
    pub commit_index: u64,
    pub last_applied: u64,
    pub snapshot_index: u64,
    pub log_len: usize,
    pub fencing_term: u64,
    pub highest_observed_term: u64,
    pub fencing_token: FencingToken,
    pub total_spans: usize,
    /// Cumulative number of state-machine apply errors observed by this shard group (`TRA-62`).
    pub apply_error_count: u64,
    /// Most recent halted apply error (e.g. missing local table, locked KMS KeyRing, read-only
    /// replica, or RBAC divergence) preventing `last_applied` from advancing; cleared on recovery.
    pub last_apply_error: Option<String>,
    /// Multi-Raft protocol version advertised by this replica (`1` = legacy/unadvertised, `2` = current).
    pub protocol_version: u32,
    /// Explicit list of `MultiRaftCmd` op names this replica can decode and apply.
    /// Empty on legacy replicas that advertise nothing.
    pub supported_ops: Vec<String>,
}

impl ShardGroupStatus {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("shard_id".into(), JsonValue::Int(self.shard_id as i64));
        m.insert("node_id".into(), JsonValue::Int(self.node_id as i64));
        m.insert("role".into(), JsonValue::String(self.role.as_str().into()));
        m.insert(
            "current_term".into(),
            JsonValue::Int(self.current_term as i64),
        );
        if let Some(lid) = self.leader_id {
            m.insert("leader_id".into(), JsonValue::Int(lid as i64));
        }
        if let Some(ref la) = self.leader_addr {
            m.insert("leader_addr".into(), JsonValue::String(la.clone()));
        }
        m.insert(
            "commit_index".into(),
            JsonValue::Int(self.commit_index as i64),
        );
        m.insert(
            "last_applied".into(),
            JsonValue::Int(self.last_applied as i64),
        );
        m.insert(
            "snapshot_index".into(),
            JsonValue::Int(self.snapshot_index as i64),
        );
        m.insert("log_len".into(), JsonValue::Int(self.log_len as i64));
        m.insert(
            "fencing_term".into(),
            JsonValue::Int(self.fencing_term as i64),
        );
        m.insert(
            "highest_observed_term".into(),
            JsonValue::Int(self.highest_observed_term as i64),
        );
        m.insert("fencing_token".into(), self.fencing_token.to_json());
        m.insert("total_spans".into(), JsonValue::Int(self.total_spans as i64));
        m.insert(
            "apply_error_count".into(),
            JsonValue::Int(self.apply_error_count as i64),
        );
        if let Some(ref err) = self.last_apply_error {
            m.insert("last_apply_error".into(), JsonValue::String(err.clone()));
        }
        m.insert(
            "protocol_version".into(),
            JsonValue::Int(self.protocol_version as i64),
        );
        m.insert(
            "supported_ops".into(),
            JsonValue::Array(
                self.supported_ops
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let shard_id = v
            .get("shard_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::InvalidArgument("status missing shard_id".into()))?
            as u32;
        let node_id = v
            .get("node_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::InvalidArgument("status missing node_id".into()))?;
        let role = match v.get("role").and_then(|x| x.as_str()).unwrap_or("FOLLOWER") {
            "LEADER" => RaftRole::Leader,
            "CANDIDATE" => RaftRole::Candidate,
            _ => RaftRole::Follower,
        };
        let current_term = v.get("current_term").and_then(|x| x.as_u64()).unwrap_or(0);
        let leader_id = v.get("leader_id").and_then(|x| x.as_u64());
        let leader_addr = v
            .get("leader_addr")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let commit_index = v.get("commit_index").and_then(|x| x.as_u64()).unwrap_or(0);
        let last_applied = v.get("last_applied").and_then(|x| x.as_u64()).unwrap_or(0);
        let snapshot_index = v
            .get("snapshot_index")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let log_len = v.get("log_len").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
        let fencing_term = v
            .get("fencing_term")
            .and_then(|x| x.as_u64())
            .unwrap_or(current_term);
        let highest_observed_term = v
            .get("highest_observed_term")
            .and_then(|x| x.as_u64())
            .unwrap_or(fencing_term);
        let fencing_token = match v.get("fencing_token") {
            Some(ft) => FencingToken::from_json(ft)?,
            None => FencingToken::new(fencing_term, leader_id.unwrap_or(0), commit_index),
        };
        let total_spans = v.get("total_spans").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
        let apply_error_count = v
            .get("apply_error_count")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let last_apply_error = v
            .get("last_apply_error")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let protocol_version = v
            .get("protocol_version")
            .and_then(|x| x.as_u64())
            .unwrap_or(1) as u32;
        let supported_ops = parse_supported_ops_from_json(v).unwrap_or_default();
        Ok(Self {
            shard_id,
            node_id,
            role,
            current_term,
            leader_id,
            leader_addr,
            commit_index,
            last_applied,
            snapshot_index,
            log_len,
            fencing_term,
            highest_observed_term,
            fencing_token,
            total_spans,
            apply_error_count,
            last_apply_error,
            protocol_version,
            supported_ops,
        })
    }

    /// Return `true` when this replica supports `op`.
    /// Legacy replicas that advertise no `supported_ops` only support `LEGACY_MULTI_RAFT_OPS`.
    pub fn supports_op(&self, op: &str) -> bool {
        if self.supported_ops.is_empty() {
            LEGACY_MULTI_RAFT_OPS.contains(&op)
        } else {
            self.supported_ops.iter().any(|s| s == op)
        }
    }
}

// ── Replicated Shard Commands ─────────────────────────────────────────────────────────────────────

/// Assign concrete non-zero `trace_id`, `span_id`, and `start_ns`/`end_ns` BEFORE entering the
/// Raft log so EVERY replica applies byte-identical spans and retries are 100% idempotent!
pub fn normalize_spans_for_replication(spans: Vec<Span>) -> Vec<Span> {
    let mut out = Vec::with_capacity(spans.len());
    for mut sp in spans {
        if sp.trace_id.is_zero() {
            sp.trace_id = TraceId::new_random();
        }
        if sp.span_id.is_zero() {
            sp.span_id = SpanId::new_random();
        }
        if sp.start_ns == 0 {
            sp.start_ns = now_unix_nanos();
        }
        if sp.end_ns < sp.start_ns {
            sp.end_ns = sp.start_ns;
        }
        out.push(sp);
    }
    out
}

/// Assign concrete non-empty `score_id`, `created_ns`, and `version_ns` BEFORE entering the
/// Raft log so EVERY replica applies byte-identical `EvalScore`s and retries are 100% idempotent!
pub fn normalize_scores_for_replication(scores: Vec<EvalScore>) -> Vec<EvalScore> {
    normalize_scores_lww_for_replication(scores.into_iter().map(|s| (s, false)).collect())
        .into_iter()
        .map(|(s, _)| s)
        .collect()
}

/// Assign concrete non-empty `score_id`, `created_ns`, and `version_ns` BEFORE entering the
/// Raft log while preserving per-row `is_deleted` tombstones!
pub fn normalize_scores_lww_for_replication(items: Vec<(EvalScore, bool)>) -> Vec<(EvalScore, bool)> {
    let now = now_unix_nanos();
    let mut out = Vec::with_capacity(items.len());
    for (mut sc, is_del) in items {
        if sc.score_id.trim().is_empty() {
            sc.score_id = format!("sc_{}", SpanId::new_random().to_hex());
        }
        if sc.created_ns == 0 {
            sc.created_ns = now;
        }
        if sc.version_ns == 0 {
            sc.version_ns = sc.created_ns;
        }
        out.push((sc, is_del));
    }
    out
}

/// Serializable snapshot of a leader-authenticated [`crate::engine::AuthenticatedPrincipal`]
/// stored inside committed `MultiRaftCmd::ApplyLocalHttpWrite` Raft log entries (`TRA-15`).
/// Keeps raw API keys and expiring OIDC JWTs completely out of Raft logs while preserving
/// exact RBAC, admin/superuser, and tenant-scope enforcement across followers & restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicatedPrincipal {
    pub actor: String,
    pub resolved_role: Option<String>,
    pub is_admin: bool,
    pub is_superuser: bool,
    pub can_write: bool,
    pub tenant_scopes: Vec<String>,
    pub unscoped_single_tenant: bool,
    pub auth_method: String,
}

impl ReplicatedPrincipal {
    pub fn from_principal(p: &crate::engine::AuthenticatedPrincipal) -> Self {
        Self {
            actor: p.actor.clone(),
            resolved_role: p.resolved_role.clone(),
            is_admin: p.is_admin,
            is_superuser: p.is_superuser,
            can_write: p.can_write,
            tenant_scopes: p.tenant_scopes.clone(),
            unscoped_single_tenant: p.unscoped_single_tenant,
            auth_method: p.auth_method.to_string(),
        }
    }

    pub fn into_principal(self) -> crate::engine::AuthenticatedPrincipal {
        let auth_method: &'static str = match self.auth_method.as_str() {
            "api_key" => "api_key",
            "oidc_jwt" => "oidc_jwt",
            "open_dev" => "open_dev",
            "anonymous" => "anonymous",
            "rbac_role" => "rbac_role",
            _ => "replicated",
        };
        crate::engine::AuthenticatedPrincipal {
            actor: self.actor,
            resolved_role: self.resolved_role,
            is_admin: self.is_admin,
            is_superuser: self.is_superuser,
            can_write: self.can_write,
            tenant_scopes: self.tenant_scopes,
            unscoped_single_tenant: self.unscoped_single_tenant,
            auth_method,
            forwarding_credential: None,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("actor".into(), JsonValue::String(self.actor.clone()));
        if let Some(ref r) = self.resolved_role {
            m.insert("resolved_role".into(), JsonValue::String(r.clone()));
        }
        m.insert("is_admin".into(), JsonValue::Bool(self.is_admin));
        m.insert("is_superuser".into(), JsonValue::Bool(self.is_superuser));
        m.insert("can_write".into(), JsonValue::Bool(self.can_write));
        m.insert(
            "tenant_scopes".into(),
            JsonValue::Array(
                self.tenant_scopes
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "unscoped_single_tenant".into(),
            JsonValue::Bool(self.unscoped_single_tenant),
        );
        m.insert(
            "auth_method".into(),
            JsonValue::String(self.auth_method.clone()),
        );
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let actor = v
            .get("actor")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("principal missing actor".into()))?
            .to_string();
        let resolved_role = v
            .get("resolved_role")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let is_admin = v.get("is_admin").and_then(|x| x.as_bool()).unwrap_or(false);
        let is_superuser = v
            .get("is_superuser")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let can_write = v
            .get("can_write")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let tenant_scopes = v
            .get("tenant_scopes")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| e.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let unscoped_single_tenant = v
            .get("unscoped_single_tenant")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let auth_method = v
            .get("auth_method")
            .and_then(|x| x.as_str())
            .unwrap_or("replicated")
            .to_string();
        Ok(Self {
            actor,
            resolved_role,
            is_admin,
            is_superuser,
            can_write,
            tenant_scopes,
            unscoped_single_tenant,
            auth_method,
        })
    }
}

/// Current Multi-Raft command protocol version.
pub const MULTI_RAFT_PROTOCOL_VERSION: u32 = 2;

/// Baseline `MultiRaftCmd` ops understood by legacy replicas that advertise no capabilities.
///
/// `apply_local_http_write` is intentionally not listed. The leader gate
/// (`ShardRaftGroup::check_all_peers_support_op_locked`) and the router gate
/// (`ShardLeaderTracker::check_op_support`) therefore refuse it while any replica with recorded
/// capabilities omits it, which includes a reachable legacy replica.
///
/// The gate does not cover every replica. A replica with no recorded capabilities does not block
/// the write once a quorum, counting the leader, has confirmed support, so a down minority replica
/// does not stop writes. The leader keeps capabilities in memory only, records them only from
/// successful PreVote, RequestVote and AppendEntries replies, and does not use them to filter
/// replication. A replica that was down or not yet heard from when the write was gated still
/// receives the committed entry when it rejoins and applies it under its own build's rules, so an
/// older build can skip or diverge on it. `docs/operations/upgrades.md` therefore requires such a
/// replica to be upgraded before it rejoins.
pub const LEGACY_MULTI_RAFT_OPS: &[&str] = &[
    "ingest_span_batch",
    "ingest_score_batch",
    "execute_ddl",
    "insert_custom_rows",
    "delete_by_filter",
    "epoch_fence",
    "noop",
];

/// Complete set of `MultiRaftCmd` ops supported by this build.
pub const MULTI_RAFT_SUPPORTED_OPS: &[&str] = &[
    "ingest_span_batch",
    "ingest_score_batch",
    "execute_ddl",
    "insert_custom_rows",
    "delete_by_filter",
    "apply_local_http_write",
    "epoch_fence",
    "noop",
];

fn parse_supported_ops_from_json(v: &JsonValue) -> Option<Vec<String>> {
    let arr = v.get("supported_ops")?.as_array()?;
    let ops: Vec<String> = arr
        .iter()
        .filter_map(|item| item.as_str().map(|s| s.to_string()))
        .collect();
    Some(ops)
}

/// Deterministic command replicated through a shard's Raft consensus log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultiRaftCmd {
    /// Atomically replicate and ingest a JSON-encoded batch of spans stamped with `fencing_term`.
    IngestSpanBatch {
        fencing_term: u64,
        spans_json: String,
    },
    /// Atomically replicate and upsert a JSON-encoded batch of eval scores/annotations stamped with `fencing_term`,
    /// carrying optional caller `caller_role` & `tenant_scope` so followers enforce tenant isolation!
    IngestScoreBatch {
        fencing_term: u64,
        scores_json: String,
        caller_role: Option<String>,
        tenant_scope: Option<String>,
    },
    /// Replicate ClickHouse/SQL DDL (`CREATE/DROP TABLE|VIEW|DICTIONARY`, `SYSTEM RELOAD DICTIONARY`, `ALTER TABLE DELETE`).
    ExecuteDdl {
        fencing_term: u64,
        sql: String,
        caller_role: Option<String>,
    },
    /// Replicate custom user-defined table row inserts (`ReplacingMergeTree` / `MergeTree`).
    InsertCustomRows {
        fencing_term: u64,
        table: String,
        rows_json: String,
        caller_role: Option<String>,
        op_id: Option<String>,
    },
    /// Replicate a deletion by `trace_id` and/or `user_id` across all shard replicas.
    DeleteByFilter {
        fencing_term: u64,
        trace_id: Option<String>,
        user_id: Option<String>,
    },
    /// Replicate any deterministic local HTTP write (keyed writes, OIDC-authenticated DDL/INSERT/OTLP,
    /// trace deletes, migrations, rebalance imports/prunes) across all replicas via Raft (`TRA-15`).
    /// The leader authenticates transient `auth_token` before appending, strips `auth_token`, and
    /// persists only the resolved `principal` snapshot in the Raft log!
    ApplyLocalHttpWrite {
        fencing_term: u64,
        method: String,
        path: String,
        query: String,
        body_b64: String,
        headers: BTreeMap<String, String>,
        auth_token: Option<String>,
        principal: Option<ReplicatedPrincipal>,
    },
    /// Advance the shard's monotonic epoch fence across all replicas.
    EpochFence { new_term: u64 },
    /// Internal Raft §5.4.2 leader election no-op barrier.
    Noop,
}

impl MultiRaftCmd {
    /// Wire op name for this command variant.
    pub fn op_name(&self) -> &'static str {
        match self {
            Self::IngestSpanBatch { .. } => "ingest_span_batch",
            Self::IngestScoreBatch { .. } => "ingest_score_batch",
            Self::ExecuteDdl { .. } => "execute_ddl",
            Self::InsertCustomRows { .. } => "insert_custom_rows",
            Self::DeleteByFilter { .. } => "delete_by_filter",
            Self::ApplyLocalHttpWrite { .. } => "apply_local_http_write",
            Self::EpochFence { .. } => "epoch_fence",
            Self::Noop => "noop",
        }
    }

    /// Return `true` if `op` is part of the baseline v1 op set understood by all legacy replicas.
    pub fn is_legacy_op(op: &str) -> bool {
        LEGACY_MULTI_RAFT_OPS.contains(&op)
    }

    /// Build an `IngestSpanBatch` command from a normalized slice of `Span`s.
    pub fn from_spans(fencing_term: u64, spans: &[Span]) -> Self {
        let arr = JsonValue::Array(spans.iter().map(|s| s.to_internal_json()).collect());
        Self::IngestSpanBatch {
            fencing_term,
            spans_json: arr.to_canonical_string(),
        }
    }

    /// Build an `IngestScoreBatch` command from a normalized slice of `EvalScore`s.
    pub fn from_scores(fencing_term: u64, scores: &[EvalScore]) -> Self {
        Self::from_scores_scoped(fencing_term, scores, None, None)
    }

    /// Build a tenant-scoped `IngestScoreBatch` command carrying caller `caller_role` & `tenant_scope`.
    pub fn from_scores_scoped(
        fencing_term: u64,
        scores: &[EvalScore],
        caller_role: Option<String>,
        tenant_scope: Option<String>,
    ) -> Self {
        let items: Vec<(EvalScore, bool)> = scores
            .iter()
            .map(|s| (s.clone(), crate::engine::eval_score_is_deleted(s)))
            .collect();
        Self::from_scores_lww_scoped(fencing_term, &items, caller_role, tenant_scope)
    }

    /// Build a tenant-scoped `IngestScoreBatch` command carrying explicit per-row `is_deleted` tombstones.
    pub fn from_scores_lww_scoped(
        fencing_term: u64,
        items: &[(EvalScore, bool)],
        caller_role: Option<String>,
        tenant_scope: Option<String>,
    ) -> Self {
        let arr = JsonValue::Array(
            items
                .iter()
                .map(|(s, is_del)| {
                    // Lossless rationale so replicas keep the score's tenant scope/key (`TRA-309`).
                    let mut j = s.to_replication_json();
                    if *is_del
                        && let JsonValue::Object(ref mut m) = j
                    {
                        m.insert("is_deleted".into(), JsonValue::Bool(true));
                    }
                    j
                })
                .collect(),
        );
        Self::IngestScoreBatch {
            fencing_term,
            scores_json: arr.to_canonical_string(),
            caller_role,
            tenant_scope,
        }
    }

    /// Build an `ExecuteDdl` command to replicate DDL across shard replicas.
    pub fn execute_ddl(fencing_term: u64, sql: String, caller_role: Option<String>) -> Self {
        Self::ExecuteDdl {
            fencing_term,
            sql,
            caller_role,
        }
    }

    /// Build an `InsertCustomRows` command to replicate custom-table rows across shard replicas.
    pub fn insert_custom_rows(
        fencing_term: u64,
        table: String,
        rows_json: String,
        caller_role: Option<String>,
    ) -> Self {
        Self::InsertCustomRows {
            fencing_term,
            table,
            rows_json,
            caller_role,
            op_id: None,
        }
    }

    /// Build an `InsertCustomRows` command carrying an explicit idempotent operation ID.
    pub fn insert_custom_rows_with_op_id(
        fencing_term: u64,
        table: String,
        rows_json: String,
        caller_role: Option<String>,
        op_id: Option<String>,
    ) -> Self {
        Self::InsertCustomRows {
            fencing_term,
            table,
            rows_json,
            caller_role,
            op_id,
        }
    }

    pub fn parse_spans_json(spans_json: &str) -> Result<Vec<Span>> {
        let v = json::parse(spans_json)?;
        let arr = v.as_array().ok_or_else(|| {
            DbError::InvalidArgument("spans_json must be a JSON array of spans".into())
        })?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(Span::from_internal_json(item)?);
        }
        Ok(out)
    }

    pub fn parse_scores_json(scores_json: &str) -> Result<Vec<EvalScore>> {
        let v = json::parse(scores_json)?;
        let arr = v.as_array().ok_or_else(|| {
            DbError::InvalidArgument("scores_json must be a JSON array of scores".into())
        })?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(EvalScore::from_json(item)?);
        }
        Ok(out)
    }

    pub fn parse_scores_lww_json(scores_json: &str) -> Result<Vec<(EvalScore, bool)>> {
        let v = json::parse(scores_json)?;
        let arr = v.as_array().ok_or_else(|| {
            DbError::InvalidArgument("scores_json must be a JSON array of scores".into())
        })?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let sc = EvalScore::from_json(item)?;
            let is_del = crate::model::eval::is_deleted_score_json(item)
                || crate::engine::eval_score_is_deleted(&sc);
            out.push((sc, is_del));
        }
        Ok(out)
    }

    pub fn fencing_term(&self) -> Option<u64> {
        match self {
            Self::IngestSpanBatch { fencing_term, .. }
            | Self::IngestScoreBatch { fencing_term, .. }
            | Self::ExecuteDdl { fencing_term, .. }
            | Self::InsertCustomRows { fencing_term, .. }
            | Self::DeleteByFilter { fencing_term, .. }
            | Self::ApplyLocalHttpWrite { fencing_term, .. } => Some(*fencing_term),
            Self::EpochFence { new_term } => Some(*new_term),
            Self::Noop => None,
        }
    }

    pub fn span_count_hint(&self) -> usize {
        match self {
            Self::IngestSpanBatch { spans_json, .. } => json::parse(spans_json)
                .ok()
                .and_then(|v| v.as_array().map(|a| a.len()))
                .unwrap_or(0),
            Self::IngestScoreBatch { scores_json, .. } => json::parse(scores_json)
                .ok()
                .and_then(|v| v.as_array().map(|a| a.len()))
                .unwrap_or(0),
            Self::InsertCustomRows { rows_json, .. } => json::parse(rows_json)
                .ok()
                .and_then(|v| v.as_array().map(|a| a.len()))
                .unwrap_or(0),
            _ => 0,
        }
    }

    pub fn with_fencing_term(self, term: u64) -> Self {
        match self {
            Self::IngestSpanBatch { spans_json, .. } => Self::IngestSpanBatch {
                fencing_term: term,
                spans_json,
            },
            Self::IngestScoreBatch {
                scores_json,
                caller_role,
                tenant_scope,
                ..
            } => Self::IngestScoreBatch {
                fencing_term: term,
                scores_json,
                caller_role,
                tenant_scope,
            },
            Self::ExecuteDdl {
                sql, caller_role, ..
            } => Self::ExecuteDdl {
                fencing_term: term,
                sql,
                caller_role,
            },
            Self::InsertCustomRows {
                table,
                rows_json,
                caller_role,
                op_id,
                ..
            } => Self::InsertCustomRows {
                fencing_term: term,
                table,
                rows_json,
                caller_role,
                op_id,
            },
            Self::DeleteByFilter {
                trace_id, user_id, ..
            } => Self::DeleteByFilter {
                fencing_term: term,
                trace_id,
                user_id,
            },
            Self::ApplyLocalHttpWrite {
                method,
                path,
                query,
                body_b64,
                headers,
                auth_token,
                principal,
                ..
            } => Self::ApplyLocalHttpWrite {
                fencing_term: term,
                method,
                path,
                query,
                body_b64,
                headers,
                auth_token,
                principal,
            },
            Self::EpochFence { new_term } => Self::EpochFence {
                new_term: new_term.max(term),
            },
            Self::Noop => Self::Noop,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        match self {
            Self::IngestSpanBatch {
                fencing_term,
                spans_json,
            } => {
                m.insert("op".into(), JsonValue::String("ingest_span_batch".into()));
                m.insert("fencing_term".into(), JsonValue::Int(*fencing_term as i64));
                m.insert("spans_json".into(), JsonValue::String(spans_json.clone()));
            }
            Self::IngestScoreBatch {
                fencing_term,
                scores_json,
                caller_role,
                tenant_scope,
            } => {
                m.insert("op".into(), JsonValue::String("ingest_score_batch".into()));
                m.insert("fencing_term".into(), JsonValue::Int(*fencing_term as i64));
                m.insert("scores_json".into(), JsonValue::String(scores_json.clone()));
                if let Some(r) = caller_role {
                    m.insert("caller_role".into(), JsonValue::String(r.clone()));
                }
                if let Some(t) = tenant_scope {
                    m.insert("tenant_scope".into(), JsonValue::String(t.clone()));
                }
            }
            Self::ExecuteDdl {
                fencing_term,
                sql,
                caller_role,
            } => {
                m.insert("op".into(), JsonValue::String("execute_ddl".into()));
                m.insert("fencing_term".into(), JsonValue::Int(*fencing_term as i64));
                m.insert("sql".into(), JsonValue::String(sql.clone()));
                if let Some(r) = caller_role {
                    m.insert("caller_role".into(), JsonValue::String(r.clone()));
                }
            }
            Self::InsertCustomRows {
                fencing_term,
                table,
                rows_json,
                caller_role,
                op_id,
            } => {
                m.insert("op".into(), JsonValue::String("insert_custom_rows".into()));
                m.insert("fencing_term".into(), JsonValue::Int(*fencing_term as i64));
                m.insert("table".into(), JsonValue::String(table.clone()));
                m.insert("rows_json".into(), JsonValue::String(rows_json.clone()));
                if let Some(r) = caller_role {
                    m.insert("caller_role".into(), JsonValue::String(r.clone()));
                }
                if let Some(oid) = op_id {
                    m.insert("op_id".into(), JsonValue::String(oid.clone()));
                }
            }
            Self::DeleteByFilter {
                fencing_term,
                trace_id,
                user_id,
            } => {
                m.insert("op".into(), JsonValue::String("delete_by_filter".into()));
                m.insert("fencing_term".into(), JsonValue::Int(*fencing_term as i64));
                if let Some(tid) = trace_id {
                    m.insert("trace_id".into(), JsonValue::String(tid.clone()));
                }
                if let Some(uid) = user_id {
                    m.insert("user_id".into(), JsonValue::String(uid.clone()));
                }
            }
            Self::ApplyLocalHttpWrite {
                fencing_term,
                method,
                path,
                query,
                body_b64,
                headers,
                auth_token,
                principal,
            } => {
                m.insert(
                    "op".into(),
                    JsonValue::String("apply_local_http_write".into()),
                );
                m.insert("fencing_term".into(), JsonValue::Int(*fencing_term as i64));
                m.insert("method".into(), JsonValue::String(method.clone()));
                m.insert("path".into(), JsonValue::String(path.clone()));
                m.insert("query".into(), JsonValue::String(query.clone()));
                m.insert("body_b64".into(), JsonValue::String(body_b64.clone()));
                let mut hm = BTreeMap::new();
                for (k, v) in headers {
                    hm.insert(k.clone(), JsonValue::String(v.clone()));
                }
                m.insert("headers".into(), JsonValue::Object(hm));
                if let Some(tok) = auth_token {
                    m.insert("auth_token".into(), JsonValue::String(tok.clone()));
                }
                if let Some(p) = principal {
                    m.insert("principal".into(), p.to_json());
                }
            }
            Self::EpochFence { new_term } => {
                m.insert("op".into(), JsonValue::String("epoch_fence".into()));
                m.insert("new_term".into(), JsonValue::Int(*new_term as i64));
            }
            Self::Noop => {
                m.insert("op".into(), JsonValue::String("noop".into()));
            }
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let op = v
            .get("op")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("MultiRaftCmd missing op".into()))?;
        match op {
            "ingest_span_batch" => {
                let fencing_term = v.get("fencing_term").and_then(|x| x.as_u64()).unwrap_or(0);
                let spans_json = v
                    .get("spans_json")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| {
                        DbError::InvalidArgument("ingest_span_batch missing spans_json".into())
                    })?
                    .to_string();
                Ok(Self::IngestSpanBatch {
                    fencing_term,
                    spans_json,
                })
            }
            "ingest_score_batch" => {
                let fencing_term = v.get("fencing_term").and_then(|x| x.as_u64()).unwrap_or(0);
                let scores_json = v
                    .get("scores_json")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| {
                        DbError::InvalidArgument("ingest_score_batch missing scores_json".into())
                    })?
                    .to_string();
                let caller_role = v
                    .get("caller_role")
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string());
                let tenant_scope = v
                    .get("tenant_scope")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                Ok(Self::IngestScoreBatch {
                    fencing_term,
                    scores_json,
                    caller_role,
                    tenant_scope,
                })
            }
            "execute_ddl" => {
                let fencing_term = v.get("fencing_term").and_then(|x| x.as_u64()).unwrap_or(0);
                let sql = v
                    .get("sql")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::InvalidArgument("execute_ddl missing sql".into()))?
                    .to_string();
                let caller_role = v
                    .get("caller_role")
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string());
                Ok(Self::ExecuteDdl {
                    fencing_term,
                    sql,
                    caller_role,
                })
            }
            "insert_custom_rows" => {
                let fencing_term = v.get("fencing_term").and_then(|x| x.as_u64()).unwrap_or(0);
                let table = v
                    .get("table")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| {
                        DbError::InvalidArgument("insert_custom_rows missing table".into())
                    })?
                    .to_string();
                let rows_json = v
                    .get("rows_json")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| {
                        DbError::InvalidArgument("insert_custom_rows missing rows_json".into())
                    })?
                    .to_string();
                let caller_role = v
                    .get("caller_role")
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string());
                let op_id = v
                    .get("op_id")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                Ok(Self::InsertCustomRows {
                    fencing_term,
                    table,
                    rows_json,
                    caller_role,
                    op_id,
                })
            }
            "delete_by_filter" => {
                let fencing_term = v.get("fencing_term").and_then(|x| x.as_u64()).unwrap_or(0);
                let trace_id = v
                    .get("trace_id")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                let user_id = v
                    .get("user_id")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                Ok(Self::DeleteByFilter {
                    fencing_term,
                    trace_id,
                    user_id,
                })
            }
            "apply_local_http_write" => {
                let fencing_term = v.get("fencing_term").and_then(|x| x.as_u64()).unwrap_or(0);
                let method = v
                    .get("method")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| {
                        DbError::InvalidArgument("apply_local_http_write missing method".into())
                    })?
                    .to_string();
                let path = v
                    .get("path")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| {
                        DbError::InvalidArgument("apply_local_http_write missing path".into())
                    })?
                    .to_string();
                let query = v
                    .get("query")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let body_b64 = v
                    .get("body_b64")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let mut headers = BTreeMap::new();
                if let Some(JsonValue::Object(hm)) = v.get("headers") {
                    for (k, val) in hm {
                        if let Some(s) = val.as_str() {
                            headers.insert(k.to_ascii_lowercase(), s.to_string());
                        }
                    }
                }
                let auth_token = v
                    .get("auth_token")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                let principal = match v.get("principal") {
                    Some(pv) if !matches!(pv, JsonValue::Null) => {
                        Some(ReplicatedPrincipal::from_json(pv)?)
                    }
                    _ => None,
                };
                Ok(Self::ApplyLocalHttpWrite {
                    fencing_term,
                    method,
                    path,
                    query,
                    body_b64,
                    headers,
                    auth_token,
                    principal,
                })
            }
            "epoch_fence" => {
                let new_term = v.get("new_term").and_then(|x| x.as_u64()).ok_or_else(|| {
                    DbError::InvalidArgument("epoch_fence missing new_term".into())
                })?;
                Ok(Self::EpochFence { new_term })
            }
            "noop" => Ok(Self::Noop),
            other => Err(DbError::InvalidArgument(format!(
                "unknown MultiRaftCmd op '{other}'"
            ))),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    fn can_purge(&self) -> bool {
        matches!(self, Self::DeleteByFilter { .. } | Self::ExecuteDdl { .. } | Self::ApplyLocalHttpWrite { .. })
    }

    // Stamp only the leader's log envelope, not the client command. The same
    // floor must fence older writes on every replica, including during catch-up.
    fn to_log_bytes(&self) -> Vec<u8> {
        let mut value = self.to_json();
        if self.can_purge() && let JsonValue::Object(fields) = &mut value {
            fields.insert("purge_floor_ns".into(), JsonValue::Int(now_unix_nanos() as i64));
        }
        value.to_canonical_string().into_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::from_log_bytes(bytes).map(|(cmd, _)| cmd)
    }

    fn from_log_bytes(bytes: &[u8]) -> Result<(Self, Option<u64>)> {
        let s = std::str::from_utf8(bytes)
            .map_err(|_| DbError::InvalidArgument("non-utf8 MultiRaftCmd".into()))?;
        let v = json::parse(s)?;
        let cmd = Self::from_json(&v)?;
        let floor = cmd.can_purge().then(|| v.get("purge_floor_ns").and_then(JsonValue::as_u64).unwrap_or(0));
        Ok((cmd, floor))
    }
}

// ── Split-Brain Fencing Guard ─────────────────────────────────────────────────────────────────────

/// Crash-atomic monotonic per-shard split-brain fencing guard.
///
/// Tracks the highest observed `(term, leader_id, commit_index)` per shard and persists changes
/// atomically (`tmp -> sync_data -> rename -> dir sync_all`). Any write, segment flush, or
/// S3 manifest commit carrying a stale `fencing_term < highest_observed_term` is hard-rejected!
pub struct FencingGuard {
    persist_path: Option<PathBuf>,
    state: RwLock<BTreeMap<u32, FencingToken>>,
}

impl FencingGuard {
    /// Open (or initialize) a durable `FencingGuard` backed by `persist_path`.
    pub fn open(persist_path: Option<PathBuf>) -> Result<Self> {
        let mut map = BTreeMap::new();
        if let Some(ref p) = persist_path {
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent)?;
            }
            if p.exists() {
                let text = fs::read_to_string(p)?;
                if !text.trim().is_empty() {
                    let v = json::parse(&text)?;
                    if let Some(obj) = v.get("shards").and_then(|x| x.as_object()) {
                        for (k, val) in obj {
                            let sid = k.parse::<u32>().map_err(|_| {
                                DbError::Corruption(format!("corrupt fencing shard_id '{k}'"))
                            })?;
                            let tok = FencingToken::from_json(val)?;
                            map.insert(sid, tok);
                        }
                    }
                }
            }
        }
        Ok(Self {
            persist_path,
            state: RwLock::new(map),
        })
    }

    /// Create an in-memory `FencingGuard` (useful for unit tests or ephemeral guards).
    pub fn in_memory() -> Self {
        Self {
            persist_path: None,
            state: RwLock::new(BTreeMap::new()),
        }
    }

    /// Monotonically record an observed leader `(term, leader_id, commit_index)` for `shard_id`.
    /// Persists atomically BEFORE exposing the updated state in memory.
    pub fn observe_leader(
        &self,
        shard_id: u32,
        term: u64,
        leader_id: u64,
        commit_index: u64,
    ) -> Result<FencingToken> {
        if term == 0 {
            return Ok(self.highest_observed(shard_id).unwrap_or_default());
        }
        let mut g = self
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let cur = g.get(&shard_id).copied().unwrap_or_default();
        let next = if term > cur.term {
            FencingToken::new(term, leader_id, commit_index)
        } else if term == cur.term {
            let lid = if cur.leader_id != 0 {
                cur.leader_id
            } else {
                leader_id
            };
            let cidx = cur.commit_index.max(commit_index);
            if lid == cur.leader_id && cidx == cur.commit_index {
                return Ok(cur);
            }
            FencingToken::new(term, lid, cidx)
        } else {
            return Ok(cur);
        };

        let needs_persist = next.term > cur.term || next.leader_id != cur.leader_id;
        if needs_persist {
            // Persist-BEFORE-mutate for crash safety whenever term or leader changes!
            let mut candidate = g.clone();
            candidate.insert(shard_id, next);
            self.persist_map(&candidate)?;
            *g = candidate;
        } else {
            g.insert(shard_id, next);
        }
        Ok(next)
    }

    /// Return the highest observed `FencingToken` for `shard_id`, if any.
    pub fn highest_observed(&self, shard_id: u32) -> Option<FencingToken> {
        self.state.read().ok().and_then(|g| g.get(&shard_id).copied())
    }

    /// Return the highest observed Raft term for `shard_id` (0 if none observed yet).
    pub fn highest_term(&self, shard_id: u32) -> u64 {
        self.highest_observed(shard_id).map(|t| t.term).unwrap_or(0)
    }

    /// Hard-reject ANY write / flush / S3-manifest commit carrying a stale `fencing_term < highest_observed_term`
    /// (or a conflicting `leader_id` for the same term).
    pub fn validate_write(
        &self,
        shard_id: u32,
        fencing_term: u64,
        leader_id: Option<u64>,
    ) -> Result<()> {
        let g = self
            .state
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(cur) = g.get(&shard_id)
            && cur.term > 0
        {
            if fencing_term < cur.term {
                return Err(DbError::Storage(format!(
                    "{STALE_FENCING_MSG}: shard {shard_id} fencing_term={fencing_term} < highest_observed_term={} (leader_id={})",
                    cur.term, cur.leader_id
                )));
            }
            if fencing_term == cur.term
                && let Some(lid) = leader_id
                && lid != 0
                && cur.leader_id != 0
                && lid != cur.leader_id
            {
                return Err(DbError::Storage(format!(
                    "{STALE_FENCING_MSG}: shard {shard_id} conflicting leader_id={lid} != {} for term {fencing_term}",
                    cur.leader_id
                )));
            }
        }
        Ok(())
    }

    /// Validate a `FencingToken` against the highest observed term/leader for `shard_id`.
    pub fn validate_token(&self, shard_id: u32, token: &FencingToken) -> Result<()> {
        let lid = if token.leader_id == 0 {
            None
        } else {
            Some(token.leader_id)
        };
        self.validate_write(shard_id, token.term, lid)
    }

    /// Atomically validate `token` (rejecting stale tokens) AND advance the persisted guard
    /// if `token` is strictly newer — eliminates TOCTOU races on segment flush / S3 manifest commits!
    pub fn validate_and_advance(&self, shard_id: u32, token: FencingToken) -> Result<FencingToken> {
        let mut g = self
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let cur = g.get(&shard_id).copied().unwrap_or_default();
        if cur.term > 0 {
            if token.term < cur.term {
                return Err(DbError::Storage(format!(
                    "{STALE_FENCING_MSG}: shard {shard_id} fencing_term={} < highest_observed_term={} (leader_id={})",
                    token.term, cur.term, cur.leader_id
                )));
            }
            if token.term == cur.term
                && token.leader_id != 0
                && cur.leader_id != 0
                && token.leader_id != cur.leader_id
            {
                return Err(DbError::Storage(format!(
                    "{STALE_FENCING_MSG}: shard {shard_id} conflicting leader_id={} != {} for term {}",
                    token.leader_id, cur.leader_id, token.term
                )));
            }
        }
        let next = if token.term > cur.term {
            token
        } else {
            FencingToken::new(
                cur.term.max(token.term),
                if cur.leader_id != 0 {
                    cur.leader_id
                } else {
                    token.leader_id
                },
                cur.commit_index.max(token.commit_index),
            )
        };
        if next != cur {
            let mut candidate = g.clone();
            candidate.insert(shard_id, next);
            self.persist_map(&candidate)?;
            *g = candidate;
        }
        Ok(next)
    }

    /// Snapshot all tracked shard fencing tokens.
    pub fn snapshot_all(&self) -> BTreeMap<u32, FencingToken> {
        self.state
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Returns `true` if `err` represents a hard stale fencing token rejection.
    pub fn is_stale_fencing_error(err: &DbError) -> bool {
        err.to_string().contains(STALE_FENCING_MSG)
    }

    fn persist_map(&self, map: &BTreeMap<u32, FencingToken>) -> Result<()> {
        let Some(ref path) = self.persist_path else {
            return Ok(());
        };
        let mut shards_obj = BTreeMap::new();
        for (&sid, tok) in map {
            shards_obj.insert(sid.to_string(), tok.to_json());
        }
        let mut root = BTreeMap::new();
        root.insert("shards".into(), JsonValue::Object(shards_obj));
        let payload = JsonValue::Object(root).to_canonical_string();
        atomic_write_file(path, payload.as_bytes())
    }
}

// ── State Machine Snapshot Payload ────────────────────────────────────────────────────────────────

#[allow(dead_code)]
struct ShardSnapshotPayload {
    shard_id: u32,
    applied_index: u64,
    fencing_term: u64,
    fencing_leader_id: u64,
    spans: Vec<Span>,
    scores: Vec<EvalScore>,
    custom_tables_json: Option<String>,
    keyed_tables_json: Option<String>,
    builtin_schema_extensions_json: Option<String>,
    databases_json: Option<String>,
    mv_catalog_json: Option<String>,
    dictionaries_json: Option<String>,
}

#[allow(dead_code)]
impl ShardSnapshotPayload {
    fn to_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        m.insert(
            "format".into(),
            JsonValue::String(SNAPSHOT_FORMAT_TAG.into()),
        );
        m.insert("shard_id".into(), JsonValue::Int(self.shard_id as i64));
        m.insert(
            "applied_index".into(),
            JsonValue::Int(self.applied_index as i64),
        );
        m.insert(
            "fencing_term".into(),
            JsonValue::Int(self.fencing_term as i64),
        );
        m.insert(
            "fencing_leader_id".into(),
            JsonValue::Int(self.fencing_leader_id as i64),
        );
        m.insert(
            "spans".into(),
            JsonValue::Array(self.spans.iter().map(|s| s.to_internal_json()).collect()),
        );
        if !self.scores.is_empty() {
            m.insert(
                "scores".into(),
                JsonValue::Array(self.scores.iter().map(|s| s.to_replication_json()).collect()),
            );
        }
        if let Some(ref ct_json) = self.custom_tables_json {
            m.insert(
                "custom_tables_state".into(),
                JsonValue::String(ct_json.clone()),
            );
        }
        if let Some(ref kt_json) = self.keyed_tables_json {
            m.insert(
                "keyed_tables_state".into(),
                JsonValue::String(kt_json.clone()),
            );
        }
        if let Some(ref ext_json) = self.builtin_schema_extensions_json {
            m.insert(
                "builtin_schema_extensions_state".into(),
                JsonValue::String(ext_json.clone()),
            );
        }
        if let Some(ref db_json) = self.databases_json {
            m.insert(
                "databases_state".into(),
                JsonValue::String(db_json.clone()),
            );
        }
        if let Some(ref mv_json) = self.mv_catalog_json {
            m.insert(
                "mv_catalog_state".into(),
                JsonValue::String(mv_json.clone()),
            );
        }
        if let Some(ref dict_json) = self.dictionaries_json {
            m.insert(
                "dictionaries_state".into(),
                JsonValue::String(dict_json.clone()),
            );
        }
        let raw = JsonValue::Object(m).to_canonical_string().into_bytes();
        // LZ4-compress snapshot payloads (`TRLZ4\x01` + framed LZ4) to cut network & disk footprint
        // by ~3x-6x; fall back to raw JSON if uncompressed payload exceeds LZ4's 256 MiB block cap.
        if raw.len() <= MAX_UNCOMPRESSED_SNAPSHOT_BYTES {
            let compressed = crate::codec::lz4::compress(&raw);
            let mut framed = Vec::with_capacity(SNAPSHOT_LZ4_MAGIC.len() + compressed.len());
            framed.extend_from_slice(SNAPSHOT_LZ4_MAGIC);
            framed.extend_from_slice(&compressed);
            framed
        } else {
            raw
        }
    }

    fn from_bytes(bytes: &[u8], expected_shard_id: u32) -> Result<Self> {
        let decompressed: std::borrow::Cow<'_, [u8]> = if bytes.starts_with(SNAPSHOT_LZ4_MAGIC) {
            let raw = crate::codec::lz4::decompress_bounded(
                &bytes[SNAPSHOT_LZ4_MAGIC.len()..],
                MAX_UNCOMPRESSED_SNAPSHOT_BYTES,
            )?;
            std::borrow::Cow::Owned(raw)
        } else {
            std::borrow::Cow::Borrowed(bytes)
        };
        let s = std::str::from_utf8(decompressed.as_ref())
            .map_err(|_| DbError::Corruption("non-utf8 multi-raft snapshot".into()))?;
        let v = json::parse(s)?;
        let fmt = v
            .get("format")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("multi-raft snapshot missing format".into()))?;
        if fmt != SNAPSHOT_FORMAT_TAG {
            return Err(DbError::Corruption(format!(
                "unexpected multi-raft snapshot format '{fmt}'"
            )));
        }
        let shard_id = v
            .get("shard_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("multi-raft snapshot missing shard_id".into()))?
            as u32;
        if shard_id != expected_shard_id {
            return Err(DbError::Corruption(format!(
                "multi-raft snapshot shard_id mismatch: got {shard_id}, expected {expected_shard_id}"
            )));
        }
        let applied_index = v.get("applied_index").and_then(|x| x.as_u64()).unwrap_or(0);
        // Leaders write their own term here as a plain integer; anything else is refused like
        // any other malformed Raft term (`TRA-65`).
        let fencing_term =
            parse_optional_strict_raft_term(&v, "fencing_term", "multi-raft snapshot")?;
        let fencing_leader_id = v
            .get("fencing_leader_id")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let arr = v
            .get("spans")
            .and_then(|x| x.as_array())
            .ok_or_else(|| DbError::Corruption("multi-raft snapshot missing spans array".into()))?;
        let mut spans = Vec::with_capacity(arr.len());
        for item in arr {
            spans.push(Span::from_internal_json(item)?);
        }
        let mut scores = Vec::new();
        if let Some(s_arr) = v.get("scores").and_then(|x| x.as_array()) {
            scores.reserve(s_arr.len());
            for item in s_arr {
                scores.push(EvalScore::from_json(item)?);
            }
        }
        let custom_tables_json = v
            .get("custom_tables_state")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let keyed_tables_json = v
            .get("keyed_tables_state")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let builtin_schema_extensions_json = v
            .get("builtin_schema_extensions_state")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let databases_json = v
            .get("databases_state")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let mv_catalog_json = v
            .get("mv_catalog_state")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let dictionaries_json = v
            .get("dictionaries_state")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        Ok(Self {
            shard_id,
            applied_index,
            fencing_term,
            fencing_leader_id,
            spans,
            scores,
            custom_tables_json,
            keyed_tables_json,
            builtin_schema_extensions_json,
            databases_json,
            mv_catalog_json,
            dictionaries_json,
        })
    }
}

/// Manifest in `RaftNode::snapshot_data` referencing the v2 chunk files on disk.
#[derive(Debug, Clone)]
struct SnapshotStreamManifest {
    shard_id: u32,
    applied_index: u64,
    fencing_term: u64,
    fencing_leader_id: u64,
    chunk_count: usize,
    chunks_dir: String,
}

impl SnapshotStreamManifest {
    fn to_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        m.insert(
            "format".into(),
            JsonValue::String(SNAPSHOT_STREAM_MANIFEST_TAG.into()),
        );
        m.insert("shard_id".into(), JsonValue::Int(self.shard_id as i64));
        m.insert(
            "applied_index".into(),
            JsonValue::Int(self.applied_index as i64),
        );
        m.insert(
            "fencing_term".into(),
            JsonValue::Int(self.fencing_term as i64),
        );
        m.insert(
            "fencing_leader_id".into(),
            JsonValue::Int(self.fencing_leader_id as i64),
        );
        m.insert(
            "chunk_count".into(),
            JsonValue::Int(self.chunk_count as i64),
        );
        m.insert(
            "chunks_dir".into(),
            JsonValue::String(self.chunks_dir.clone()),
        );
        JsonValue::Object(m).to_canonical_string().into_bytes()
    }

    fn try_from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.starts_with(SNAPSHOT_LZ4_MAGIC)
            || bytes.starts_with(SNAPSHOT_ZSTD_MAGIC)
            || bytes.len() > 64 * 1024
        {
            return None;
        }
        let s = std::str::from_utf8(bytes).ok()?;
        let v = json::parse(s).ok()?;
        if v.get("format").and_then(|x| x.as_str()) != Some(SNAPSHOT_STREAM_MANIFEST_TAG) {
            return None;
        }
        Some(Self {
            shard_id: v.get("shard_id")?.as_u64()? as u32,
            applied_index: v.get("applied_index").and_then(|x| x.as_u64()).unwrap_or(0),
            fencing_term: v.get("fencing_term").and_then(|x| x.as_u64()).unwrap_or(0),
            fencing_leader_id: v
                .get("fencing_leader_id")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            chunk_count: v.get("chunk_count").and_then(|x| x.as_u64()).unwrap_or(0) as usize,
            chunks_dir: v
                .get("chunks_dir")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
        })
    }
}

/// One v2 batch. Decoded size and encoded HTTP body are each capped at 96 MiB.
struct SnapshotStreamChunk {
    /// Snapshot schema/format version: `2` carries full catalog + RBAC/policy/view keyed namespaces;
    /// `1` indicates an older leader chunk that omitted the version marker.
    snapshot_format_version: u32,
    shard_id: u32,
    chunk_seq: usize,
    total_chunks: usize,
    applied_index: u64,
    fencing_term: u64,
    fencing_leader_id: u64,
    spans: Vec<Span>,
    scores: Vec<EvalScore>,
    custom_tables_json: Option<String>,
    /// Incremental bounded custom-table snapshot chunk, either a schema-reset header
    /// or a bounded row batch (`<= 1 MiB` raw JSON) for one table.
    custom_tables_chunk_json: Option<String>,
    keyed_tables_json: Option<String>,
    builtin_schema_extensions_json: Option<String>,
    databases_json: Option<String>,
    mv_catalog_json: Option<String>,
    dictionaries_json: Option<String>,
}

impl SnapshotStreamChunk {
    /// Whether this chunk carries catalog state. A follower stages such chunks and applies
    /// them only once the whole stream has arrived (`TRA-199`).
    fn carries_catalog(&self) -> bool {
        self.custom_tables_json.is_some()
            || self.custom_tables_chunk_json.is_some()
            || self.builtin_schema_extensions_json.is_some()
            || self.databases_json.is_some()
            || self.mv_catalog_json.is_some()
            || self.dictionaries_json.is_some()
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        m.insert(
            "format".into(),
            JsonValue::String(SNAPSHOT_STREAM_CHUNK_TAG.into()),
        );
        m.insert(
            "snapshot_format_version".into(),
            JsonValue::Int(self.snapshot_format_version as i64),
        );
        m.insert("shard_id".into(), JsonValue::Int(self.shard_id as i64));
        m.insert("chunk_seq".into(), JsonValue::Int(self.chunk_seq as i64));
        m.insert(
            "total_chunks".into(),
            JsonValue::Int(self.total_chunks as i64),
        );
        m.insert(
            "applied_index".into(),
            JsonValue::Int(self.applied_index as i64),
        );
        m.insert(
            "fencing_term".into(),
            JsonValue::Int(self.fencing_term as i64),
        );
        m.insert(
            "fencing_leader_id".into(),
            JsonValue::Int(self.fencing_leader_id as i64),
        );
        m.insert(
            "spans".into(),
            JsonValue::Array(self.spans.iter().map(|s| s.to_internal_json()).collect()),
        );
        if !self.scores.is_empty() {
            m.insert(
                "scores".into(),
                JsonValue::Array(self.scores.iter().map(|s| s.to_replication_json()).collect()),
            );
        }
        if let Some(ref ct_json) = self.custom_tables_json {
            m.insert(
                "custom_tables_state".into(),
                JsonValue::String(ct_json.clone()),
            );
        }
        if let Some(ref ct_chunk) = self.custom_tables_chunk_json {
            m.insert(
                "custom_tables_chunk".into(),
                JsonValue::String(ct_chunk.clone()),
            );
        }
        if let Some(ref kt_json) = self.keyed_tables_json {
            m.insert(
                "keyed_tables_state".into(),
                JsonValue::String(kt_json.clone()),
            );
        }
        if let Some(ref ext_json) = self.builtin_schema_extensions_json {
            m.insert(
                "builtin_schema_extensions_state".into(),
                JsonValue::String(ext_json.clone()),
            );
        }
        if let Some(ref db_json) = self.databases_json {
            m.insert(
                "databases_state".into(),
                JsonValue::String(db_json.clone()),
            );
        }
        if let Some(ref mv_json) = self.mv_catalog_json {
            m.insert(
                "mv_catalog_state".into(),
                JsonValue::String(mv_json.clone()),
            );
        }
        if let Some(ref dict_json) = self.dictionaries_json {
            m.insert(
                "dictionaries_state".into(),
                JsonValue::String(dict_json.clone()),
            );
        }
        let raw = JsonValue::Object(m).to_canonical_string().into_bytes();
        if let Ok(compressed) = zstd::bulk::compress(&raw, 3) {
            let mut framed = Vec::with_capacity(SNAPSHOT_ZSTD_MAGIC.len() + 4 + compressed.len());
            framed.extend_from_slice(SNAPSHOT_ZSTD_MAGIC);
            framed.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            framed.extend_from_slice(&compressed);
            framed
        } else {
            let compressed = crate::codec::lz4::compress(&raw);
            let mut framed = Vec::with_capacity(SNAPSHOT_LZ4_MAGIC.len() + compressed.len());
            framed.extend_from_slice(SNAPSHOT_LZ4_MAGIC);
            framed.extend_from_slice(&compressed);
            framed
        }
    }

    fn try_from_bytes(bytes: &[u8], expected_shard_id: u32) -> Result<Option<Self>> {
        let decompressed: std::borrow::Cow<'_, [u8]> = if bytes.starts_with(SNAPSHOT_ZSTD_MAGIC) {
            let rest = &bytes[SNAPSHOT_ZSTD_MAGIC.len()..];
            if rest.len() < 4 {
                return Err(DbError::Corruption("truncated Zstd snapshot chunk".into()));
            }
            let raw_len = u32::from_le_bytes(rest[0..4].try_into().unwrap()) as usize;
            if raw_len > MAX_STREAM_CHUNK_UNCOMPRESSED_BYTES {
                return Err(DbError::PayloadTooLarge(format!(
                    "Zstd snapshot chunk raw_len {raw_len} exceeds safety cap {MAX_STREAM_CHUNK_UNCOMPRESSED_BYTES}"
                )));
            }
            let raw = zstd::bulk::decompress(&rest[4..], raw_len).map_err(|e| {
                DbError::Corruption(format!("Zstd snapshot chunk decompress failed: {e}"))
            })?;
            std::borrow::Cow::Owned(raw)
        } else if bytes.starts_with(SNAPSHOT_LZ4_MAGIC) {
            let raw = crate::codec::lz4::decompress_bounded(
                &bytes[SNAPSHOT_LZ4_MAGIC.len()..],
                MAX_STREAM_CHUNK_UNCOMPRESSED_BYTES,
            )?;
            std::borrow::Cow::Owned(raw)
        } else {
            std::borrow::Cow::Borrowed(bytes)
        };
        let Ok(s) = std::str::from_utf8(decompressed.as_ref()) else {
            return Ok(None);
        };
        let Ok(v) = json::parse(s) else {
            return Ok(None);
        };
        if v.get("format").and_then(|x| x.as_str()) != Some(SNAPSHOT_STREAM_CHUNK_TAG) {
            return Ok(None);
        }
        let snapshot_format_version = v
            .get("snapshot_format_version")
            .and_then(|x| x.as_u64())
            .unwrap_or(1) as u32;
        let shard_id = v
            .get("shard_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("stream snapshot chunk missing shard_id".into()))?
            as u32;
        if shard_id != expected_shard_id {
            return Err(DbError::Corruption(format!(
                "stream snapshot chunk shard_id mismatch: got {shard_id}, expected {expected_shard_id}"
            )));
        }
        let chunk_seq = v.get("chunk_seq").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
        let total_chunks = v
            .get("total_chunks")
            .and_then(|x| x.as_u64())
            .unwrap_or(1) as usize;
        let applied_index = v.get("applied_index").and_then(|x| x.as_u64()).unwrap_or(0);
        let fencing_term =
            parse_optional_strict_raft_term(&v, "fencing_term", "stream snapshot chunk")?;
        let fencing_leader_id = v
            .get("fencing_leader_id")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let mut spans = Vec::new();
        if let Some(arr) = v.get("spans").and_then(|x| x.as_array()) {
            spans.reserve(arr.len());
            for item in arr {
                spans.push(Span::from_internal_json(item)?);
            }
        }
        let mut scores = Vec::new();
        if let Some(s_arr) = v.get("scores").and_then(|x| x.as_array()) {
            scores.reserve(s_arr.len());
            for item in s_arr {
                scores.push(EvalScore::from_json(item)?);
            }
        }
        let custom_tables_json = v
            .get("custom_tables_state")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let custom_tables_chunk_json = v
            .get("custom_tables_chunk")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let keyed_tables_json = v
            .get("keyed_tables_state")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let builtin_schema_extensions_json = v
            .get("builtin_schema_extensions_state")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let databases_json = v
            .get("databases_state")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let mv_catalog_json = v
            .get("mv_catalog_state")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let dictionaries_json = v
            .get("dictionaries_state")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        Ok(Some(Self {
            snapshot_format_version,
            shard_id,
            chunk_seq,
            total_chunks,
            applied_index,
            fencing_term,
            fencing_leader_id,
            spans,
            scores,
            custom_tables_json,
            custom_tables_chunk_json,
            keyed_tables_json,
            builtin_schema_extensions_json,
            databases_json,
            mv_catalog_json,
            dictionaries_json,
        }))
    }
}

// ── Per-Shard Consensus Group (`ShardRaftGroup` / `MultiRaftGroup`) ───────────────────────────────

/// Configuration for a single shard's Raft consensus group hosted on a node.
#[derive(Clone)]
pub struct ShardRaftConfig {
    pub shard_id: u32,
    pub node_id: u64,
    pub self_raft_addr: String,
    /// Map of `peer_node_id -> peer_raft_addr` for all OTHER replicas in this shard's group.
    pub peers: HashMap<u64, String>,
    /// Node base data directory; group state is persisted under `<data_dir>/multi_raft/shard_<id>/`.
    pub data_dir: PathBuf,
    /// Local `TrajectDb` state machine for this shard replica.
    pub db: Arc<TrajectDb>,
    /// Heartbeat interval (default 40 ms).
    pub heartbeat_ms: u64,
    /// Base election timeout (default 300 ms + per-(node,shard) jitter).
    pub election_timeout_ms: u64,
    /// Auto-compact Raft log into a snapshot once uncompacted log reaches this entry count (0 disables).
    /// Default is `4_096` to avoid quadratic full-state snapshot I/O under high ingest throughput!
    pub snapshot_threshold: usize,
    /// Optional external/shared `FencingGuard` (e.g., S3 manifest / shared storage fencing barrier).
    pub external_fencing_guard: Option<Arc<FencingGuard>>,
    /// Optional KMS `KeyRing` for AES-256-GCM (`TAE2`) encryption-at-rest of Raft log, snapshot & chunks.
    pub key_ring: Option<KeyRing>,
}

impl ShardRaftConfig {
    pub fn new(
        shard_id: u32,
        node_id: u64,
        self_raft_addr: impl Into<String>,
        peers: HashMap<u64, String>,
        data_dir: impl Into<PathBuf>,
        db: Arc<TrajectDb>,
    ) -> Self {
        Self {
            shard_id,
            node_id,
            self_raft_addr: self_raft_addr.into(),
            peers,
            data_dir: data_dir.into(),
            db,
            heartbeat_ms: 40,
            election_timeout_ms: 300,
            snapshot_threshold: 4_096,
            external_fencing_guard: None,
            key_ring: None,
        }
    }

    /// Enable AES-256-GCM (`TAE2`) encryption-at-rest for this shard's Raft log, snapshot & chunks.
    pub fn with_key_ring(mut self, key_ring: KeyRing) -> Self {
        self.key_ring = Some(key_ring);
        self
    }

    /// Configure the Raft log auto-compaction interval (`snapshot_threshold` entries; 0 disables).
    pub fn with_snapshot_interval_entries(mut self, entries: usize) -> Self {
        self.snapshot_threshold = entries;
        self
    }

    /// Return the configured Raft log auto-compaction interval in log entries.
    pub fn snapshot_interval_entries(&self) -> usize {
        self.snapshot_threshold
    }
}

#[derive(Clone, Debug)]
enum AppliedEntryError {
    InvalidArgument(String),
    QueryParse(String),
    QueryExec(String),
    NotFound(String),
    PermissionDenied(String),
    PayloadTooLarge(String),
    Json(String),
    Codec(String),
}

impl AppliedEntryError {
    /// Return `true` when `err` reflects a transient local replica condition (locked KMS KeyRing
    /// or read-only replica mode) that must NEVER be skipped on any node (leader or follower).
    fn is_transient_local_state_error(err: &DbError) -> bool {
        let low = err.to_string().to_ascii_lowercase();
        low.contains("keyring is locked")
            || low.contains("key ring is locked")
            || low.contains("read-only replica")
    }

    /// Return `true` when `err` is a deterministic ownership or role-privilege denial
    /// Returns `true` for a strictly principal/input-intrinsic ownership or cross-tenant conflict
    /// that CANNOT depend on local RBAC catalog divergence (such as `CREATE TABLE` ownership-scope
    /// collision or cross-tenant scope violations derived from the replicated principal).
    /// Excludes local replica faults (locked KMS KeyRing, read-only replica, missing/diverged RBAC
    /// roles or grants) so a follower with diverged RBAC state NEVER silently skips a committed write.
    fn is_deterministic_ownership_or_privilege_conflict(err: &DbError) -> bool {
        if Self::is_transient_local_state_error(err) {
            return false;
        }
        let DbError::PermissionDenied(msg) = err else {
            return false;
        };
        let low = msg.to_ascii_lowercase();
        if low.contains("unknown role")
            || low.contains("unknown caller_role")
            || low.contains("does not exist")
        {
            return false;
        }
        low.contains(crate::storage::custom_tables::CREATE_OWNER_SCOPE_ERR_SUFFIX)
            || low.contains("cannot shadow materialized view")
            || low.contains("cross-tenant ")
            || low.contains("belongs to another tenant")
    }

    /// Return `true` when `err` can depend on local replica state (missing custom table/view/object,
    /// RBAC role/grant divergence, locked KMS KeyRing, or read-only replica). On a non-proposing
    /// replica (follower or restarted node), skipping such an error would silently drop a committed
    /// entry that the leader acknowledged.
    fn is_local_state_dependent_error(err: &DbError) -> bool {
        if Self::is_transient_local_state_error(err) {
            return true;
        }
        if Self::is_deterministic_ownership_or_privilege_conflict(err) {
            return false;
        }
        match err {
            DbError::NotFound(_) | DbError::PermissionDenied(_) => true,
            DbError::QueryExec(m) => {
                let low = m.to_ascii_lowercase();
                low.contains("not found")
                    || low.contains("does not exist")
                    || low.contains("unknown table")
                    || low.contains("permission denied")
            }
            _ => false,
        }
    }

    /// Classify whether `err` may be recorded as an `AppliedEntryError` (advancing `applied_index`)
    /// rather than halting apply.
    /// - Transient local conditions (locked KMS KeyRing, read-only replica) are NEVER deterministic.
    /// - Local-state-dependent errors (`NotFound`, `PermissionDenied`, missing-object `QueryExec`)
    ///   are ONLY allowed to advance `applied_index` on the proposing leader (which has NOT acked
    ///   the client and will return the error from `wait_for_commit`). Followers MUST halt apply
    ///   before advancing `applied_index` so acked writes are never silently dropped (`TRA-62`).
    fn from_apply_error(err: &DbError, is_locally_proposed: bool) -> Option<Self> {
        if Self::is_transient_local_state_error(err) {
            return None;
        }
        if !is_locally_proposed && Self::is_local_state_dependent_error(err) {
            return None;
        }
        match err {
            DbError::InvalidArgument(m) => Some(Self::InvalidArgument(m.clone())),
            DbError::QueryParse(m) => Some(Self::QueryParse(m.clone())),
            DbError::QueryExec(m) => Some(Self::QueryExec(m.clone())),
            DbError::NotFound(m) => Some(Self::NotFound(m.clone())),
            DbError::PermissionDenied(m) => Some(Self::PermissionDenied(m.clone())),
            DbError::PayloadTooLarge(m) => Some(Self::PayloadTooLarge(m.clone())),
            DbError::Json(m) => Some(Self::Json(m.clone())),
            DbError::Codec(m) => Some(Self::Codec(m.clone())),
            _ => None,
        }
    }

    fn into_db_error(self) -> DbError {
        match self {
            Self::InvalidArgument(m) => DbError::InvalidArgument(m),
            Self::QueryParse(m) => DbError::QueryParse(m),
            Self::QueryExec(m) => DbError::QueryExec(m),
            Self::NotFound(m) => DbError::NotFound(m),
            Self::PermissionDenied(m) => DbError::PermissionDenied(m),
            Self::PayloadTooLarge(m) => DbError::PayloadTooLarge(m),
            Self::Json(m) => DbError::Json(m),
            Self::Codec(m) => DbError::Codec(m),
        }
    }
}

struct ShardRaftRuntime {
    node: RaftNode,
    persisted_applied_index: u64,
    applied_terms: BTreeMap<u64, u64>,
    /// Deterministic application-level SQL/DDL errors recorded per applied Raft log index so
    /// proposers receive the exact error while `applied_index` ALWAYS advances without wedging!
    applied_errors: BTreeMap<u64, AppliedEntryError>,
    /// Optional HTTP response `(status, body)` captured per applied `ApplyLocalHttpWrite` index.
    applied_http_responses: BTreeMap<u64, (u16, Vec<u8>)>,
    /// `ApplyLocalHttpWrite` indices proposed on THIS node whose proposer has not yet read the
    /// applied outcome in `wait_for_commit`. Their applied history is never evicted until read,
    /// so a committed write is not reported without its outcome (`TRA-15`). Bounded by
    /// `MAX_PENDING_HTTP_READBACKS`.
    pending_http_readbacks: std::collections::BTreeSet<u64>,
    /// Recently proposed `InsertCustomRows` `op_id -> (raft_index, term)` still awaiting apply.
    in_flight_custom_ops: HashMap<String, (u64, u64)>,
    /// Whether an applied Raft log index was an idempotent replay (`InsertCustomRows` with `op_id`).
    applied_idemp_replays: BTreeMap<u64, bool>,
    /// Raft `(index -> term)` entries proposed locally by THIS node via `propose_cmd_local`.
    /// Used to distinguish leader-local poison-pill rejections (where the client receives the error)
    /// from follower-side local-state divergence (which MUST halt apply instead of dropping acked
    /// writes, `TRA-62`).
    locally_proposed_entries: BTreeMap<u64, u64>,
    /// Cumulative state-machine apply errors observed by this shard group.
    apply_error_count: u64,
    /// Last halted apply error (cleared once apply or snapshot install succeeds).
    last_apply_error: Option<String>,
    /// True while this shard group is halted on an unrecoverable/diverged state-machine apply error.
    apply_halted: bool,
    /// Raft log index at which apply is currently halted (deduplicates retry-loop counter/log spam).
    halted_at_index: Option<u64>,
    /// Timestamp of the last emitted halt log message for `halted_at_index`.
    halted_last_log: Option<Instant>,
    /// Durable applied index at which a fence or applied-watermark write last failed, with the
    /// time of its last log message (deduplicates retry-loop counter/log spam, `TRA-65`).
    metadata_error_at: Option<(u64, Instant)>,
    /// Per-peer supported `MultiRaftCmd` ops learned from Raft RPC responses (`TRA-325`).
    peer_supported_ops: HashMap<u64, Vec<String>>,
    /// Exact set of `TraceId`s owned by THIS shard group (persisted in `owned_traces.state`),
    /// preventing cross-shard snapshot leakage or purging when multiple shard groups share one `TrajectDb`!
    owned_traces: HashSet<TraceId>,
    peer_last_ack: HashMap<u64, Instant>,
    vote_sent_term: HashMap<u64, u64>,
    /// Raft §9.6 Pre-Vote state: prevents lagging/rejoining or partitioned nodes from bumping
    /// `current_term` and deposing a healthy leader before verifying quorum availability!
    pre_vote_active: bool,
    pre_vote_term: u64,
    pre_vote_round: u64,
    pre_vote_sent_round: HashMap<u64, u64>,
    pre_votes_granted: HashSet<u64>,
    /// Set true only after receiving a real valid leader `AppendEntries` or `InstallSnapshot` RPC.
    has_received_leader_rpc: bool,
    /// Brief CheckQuorum grace window granted after local snapshot compaction disk fsyncs so
    /// slow CI disks NEVER trigger false leader self-demotion right after `compact_log`!
    compaction_grace_until: Option<Instant>,
    leader_noop_index: u64,
    /// Timestamp of the most recently accepted Raft §3.10 `TimeoutNow` trigger (rate-limit guard).
    last_timeout_now_accepted: Option<Instant>,
    became_leader_at: Instant,
    last_leader_contact: Instant,
    election_deadline: Instant,
    jitter_nonce: u64,
}

impl ShardRaftRuntime {
    fn reset_election_deadline(&mut self, base_ms: u64, shard_id: u32) {
        self.jitter_nonce = self
            .jitter_nonce
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407 ^ self.node.node_id ^ ((shard_id as u64) << 17));
        let spread = base_ms.max(80);
        let jitter = (self.jitter_nonce >> 33) % spread;
        let now = Instant::now();
        self.election_deadline = now + Duration::from_millis(base_ms + jitter);
    }

    fn cancel_pre_vote(&mut self) {
        self.pre_vote_active = false;
        self.pre_votes_granted.clear();
        self.pre_vote_sent_round.clear();
    }

    fn start_pre_vote(&mut self, base_ms: u64, shard_id: u32) {
        self.reset_election_deadline(base_ms, shard_id);
        // With the term or log range exhausted there is no next election: give up the campaign
        // instead of asking peers to vote for a term this node can never use (`TRA-65`).
        let Ok(next_term) = self.node.next_election_term() else {
            self.node.retire_campaign();
            self.cancel_pre_vote();
            return;
        };
        self.pre_vote_active = true;
        self.pre_vote_term = next_term;
        self.pre_vote_round = self.pre_vote_round.wrapping_add(1).max(1);
        self.pre_vote_sent_round.clear();
        self.pre_votes_granted.clear();
        self.pre_votes_granted.insert(self.node.node_id);
    }

    fn record_leader_rpc(&mut self, base_ms: u64, shard_id: u32) {
        self.cancel_pre_vote();
        self.has_received_leader_rpc = true;
        self.last_leader_contact = Instant::now();
        self.reset_election_deadline(base_ms, shard_id);
    }

    fn on_became_leader(&mut self) -> Result<()> {
        self.cancel_pre_vote();
        self.became_leader_at = Instant::now();
        self.compaction_grace_until = None;
        self.peer_last_ack.clear();
        // Raft §5.4.2: immediately append a current-term no-op so prior-term entries commit cleanly!
        // A leader that cannot append it (disk error, log range exhausted) steps down instead of
        // leading without its barrier (`TRA-65`).
        self.leader_noop_index = self
            .node
            .propose(MultiRaftCmd::Noop.to_bytes())
            .inspect_err(|_| self.node.step_down_quorum_lost())?;
        Ok(())
    }

    /// CheckQuorum window (`2 * election_timeout_ms`): matches the upper bound of randomized
    /// follower election timeouts `[T, 2T]` so a partitioned leader still steps down promptly
    /// while 2-vCPU scheduling/fsync jitter on a single live peer never causes false demotion.
    fn check_quorum_window(election_timeout_ms: u64) -> Duration {
        let ms = election_timeout_ms.saturating_mul(2).max(400);
        Duration::from_millis(ms)
    }

    /// Active quorum lease check for rejecting disruptive `RequestVote` / `PreVote` RPCs on a
    /// healthy leader (requires real recent quorum peer ACKs — never bypassed by `init_grace`).
    fn has_active_quorum_lease(&self, election_timeout_ms: u64) -> bool {
        if self.node.role != RaftRole::Leader {
            return false;
        }
        if self.node.peers.is_empty() {
            return true;
        }
        let now = Instant::now();
        let window = Duration::from_millis((election_timeout_ms.saturating_mul(4) / 5).max(1));
        let recent_peers = self
            .peer_last_ack
            .values()
            .filter(|&&t| now.duration_since(t) <= window)
            .count();
        recent_peers + 1 >= self.node.quorum()
    }

    /// Raft §4.2.3 follower leader-contact check: returns `true` when this follower recently
    /// heard from its current leader (`< 0.75 * election_timeout_ms`), preventing disruptive
    /// votes from lagging/rejoining nodes while allowing immediate election on real leader death.
    fn has_recent_leader_contact(&self, election_timeout_ms: u64) -> bool {
        if self.node.role != RaftRole::Follower
            || !self.has_received_leader_rpc
            || self.node.leader_id.is_none()
        {
            return false;
        }
        let window = Duration::from_millis((election_timeout_ms.saturating_mul(3) / 4).max(50));
        Instant::now().duration_since(self.last_leader_contact) < window
    }

    fn leader_quorum_expired(&self, election_timeout_ms: u64) -> bool {
        if self.node.role != RaftRole::Leader || self.node.peers.is_empty() {
            return false;
        }
        let now = Instant::now();
        let init_grace = Duration::from_millis(election_timeout_ms.saturating_mul(2).max(200));
        if now.duration_since(self.became_leader_at) <= init_grace {
            return false;
        }
        if self.compaction_grace_until.is_some_and(|until| now <= until) {
            return false;
        }
        let window = Self::check_quorum_window(election_timeout_ms);
        let recent_peers = self
            .peer_last_ack
            .values()
            .filter(|&&t| now.duration_since(t) <= window)
            .count();
        recent_peers + 1 < self.node.quorum()
    }
}

/// Upper bound on `ShardRaftRuntime::pending_http_readbacks` (`TRA-15`). A proposer that never
/// reaches `wait_for_commit` cannot pin applied history forever: past this bound the oldest pin
/// is dropped and that entry falls back to the ordinary eviction order.
const MAX_PENDING_HTTP_READBACKS: usize = 8192;

/// Remove the oldest keys of `map` until it holds at most `cap` entries. Keys in `pinned` are
/// skipped, and eviction stops at key `stop_at` when given (that key and every later one stay).
/// Returns the removed keys in ascending order (`TRA-15`).
fn evict_oldest_unpinned<V>(
    map: &mut BTreeMap<u64, V>,
    cap: usize,
    pinned: &std::collections::BTreeSet<u64>,
    stop_at: Option<u64>,
) -> Vec<u64> {
    if map.len() <= cap {
        return Vec::new();
    }
    let excess = map.len() - cap;
    let victims: Vec<u64> = map
        .keys()
        .copied()
        .take_while(|&k| stop_at != Some(k))
        .filter(|k| !pinned.contains(k))
        .take(excess)
        .collect();
    for k in &victims {
        map.remove(k);
    }
    victims
}

struct ApplyEntryOutcome {
    applied_count: usize,
    fence_bump: Option<u64>,
    added_traces: Vec<TraceId>,
    removed_trace: Option<TraceId>,
    apply_error: Option<AppliedEntryError>,
    http_response: Option<(u16, Vec<u8>)>,
    idempotency_replayed: bool,
}

/// Classify an `ApplyLocalHttpWrite` response at Raft state-machine apply time.
///
/// Returns `Err(...)` (halting apply without advancing `applied_index`) for any server-side 5xx,
/// HTTP 429 (`ResourceExhausted`), node-local `X-TrajectDB-Error-Class` header, local replica
/// fault (locked KMS KeyRing / read-only replica), or non-deterministic follower 403/404.
/// Deterministic auth/ownership 403s and deterministic client 400/404s return `Ok(())` so
/// unauthorized or malformed committed entries cannot permanently wedge followers.
fn classify_local_http_write_response(
    method: &str,
    path: &str,
    resp: &HttpResponse,
    principal_flags: (bool, bool, bool),
    is_locally_proposed: bool,
) -> Result<()> {
    let (principal_can_write, principal_is_admin, principal_is_superuser) = principal_flags;
    let err_class = resp.extra_headers.iter().find_map(|(k, v)| {
        if k.eq_ignore_ascii_case("x-trajectdb-error-class") {
            Some(v.trim().to_ascii_lowercase())
        } else {
            None
        }
    });
    let body_str = if resp.status >= 400 {
        Some(String::from_utf8_lossy(&resp.body).into_owned())
    } else {
        None
    };
    let body_low = body_str.as_deref().map(str::to_ascii_lowercase);

    if resp.status >= 500 {
        return Err(DbError::Storage(format!(
            "Multi-Raft LocalHttpWrite {method} {path} failed with HTTP {}: {}",
            resp.status,
            body_str.as_deref().unwrap_or("")
        )));
    }
    if resp.status == 429 {
        return Err(DbError::ResourceExhausted(format!(
            "Multi-Raft LocalHttpWrite {method} {path} exhausted local replica resources (HTTP 429): {}",
            body_str.as_deref().unwrap_or("")
        )));
    }
    if let Some(ref cls) = err_class {
        match cls.as_str() {
            "deterministic_client" => {
                // Explicit deterministic client error header takes precedence over body substring
                // scanning so echoed user SQL tokens (e.g. `'storage error: x'`) never wedge apply.
                if let Some(ref low) = body_low
                    && (low.contains("keyring is locked")
                        || low.contains("key ring is locked")
                        || low.contains("read-only replica"))
                {
                    return Err(DbError::PermissionDenied(format!(
                        "Multi-Raft LocalHttpWrite {method} {path} blocked by local replica state (HTTP {}): {}",
                        resp.status,
                        body_str.as_deref().unwrap_or("")
                    )));
                }
                return Ok(());
            }
            "storage" | "io" | "corruption" | "lock_poisoned" | "upstream_http" | "internal"
            | "node_local" | "timeout" => {
                return Err(DbError::Storage(format!(
                    "Multi-Raft LocalHttpWrite {method} {path} failed with node-local error class '{cls}' (HTTP {}): {}",
                    resp.status,
                    body_str.as_deref().unwrap_or("")
                )));
            }
            "resource_exhausted" => {
                return Err(DbError::ResourceExhausted(format!(
                    "Multi-Raft LocalHttpWrite {method} {path} failed with error class 'resource_exhausted' (HTTP {}): {}",
                    resp.status,
                    body_str.as_deref().unwrap_or("")
                )));
            }
            "not_found" if !is_locally_proposed => {
                return Err(DbError::NotFound(format!(
                    "Multi-Raft follower LocalHttpWrite {method} {path} failed with error class 'not_found' (HTTP {}): {}",
                    resp.status,
                    body_str.as_deref().unwrap_or("")
                )));
            }
            _ => {}
        }
    }
    if resp.status == 400
        && let Some(ref low) = body_low
    {
        if low.contains("keyring is locked")
            || low.contains("key ring is locked")
            || low.contains("read-only replica")
        {
            return Err(DbError::PermissionDenied(format!(
                "Multi-Raft LocalHttpWrite {method} {path} blocked by local replica state (HTTP 400): {}",
                body_str.as_deref().unwrap_or("")
            )));
        }
        // Only substring-scan untagged 400 bodies when the response is NOT a SQL parse/syntax error
        // (parse errors echo arbitrary user tokens and could otherwise be used to wedge apply).
        let is_sql_parse_err = low.starts_with("code: 62.")
            || low.contains("query parse error:")
            || low.contains("parse error:")
            || low.contains("syntax error");
        if err_class.is_none() && !is_sql_parse_err {
            if low.contains("i/o error:")
                || low.contains("storage error:")
                || low.contains("data corruption:")
                || low.contains("lock poisoned:")
                || low.contains("timeout exceeded:")
            {
                return Err(DbError::Storage(format!(
                    "Multi-Raft LocalHttpWrite {method} {path} surfaced node-local error in HTTP 400: {}",
                    body_str.as_deref().unwrap_or("")
                )));
            }
            if low.contains("resource exhausted:") {
                return Err(DbError::ResourceExhausted(format!(
                    "Multi-Raft LocalHttpWrite {method} {path} surfaced ResourceExhausted in HTTP 400: {}",
                    body_str.as_deref().unwrap_or("")
                )));
            }
            if !is_locally_proposed && low.contains("not found:") {
                return Err(DbError::NotFound(format!(
                    "Multi-Raft follower LocalHttpWrite {method} {path} surfaced NotFound in HTTP 400: {}",
                    body_str.as_deref().unwrap_or("")
                )));
            }
        }
    }
    if resp.status == 403 || resp.status == 404 {
        let bs = body_str.as_deref().unwrap_or("");
        let low = body_low.as_deref().unwrap_or("");
        if low.contains("keyring is locked")
            || low.contains("key ring is locked")
            || low.contains("read-only replica")
        {
            return Err(DbError::PermissionDenied(format!(
                "Multi-Raft LocalHttpWrite {method} {path} blocked by local replica state (HTTP {}): {}",
                resp.status, bs
            )));
        }
        if !is_locally_proposed {
            // Only treat a follower 403 as deterministic when it follows directly from the
            // replicated principal flags (`can_write` / `is_admin` / `is_superuser` / read-only
            // request / cross-tenant scope). NEVER allowlist local RBAC role/grant denials: if a
            // leader-authorized write hits an RBAC 403 on a follower, the follower's RBAC catalog
            // diverged and apply MUST halt rather than silently skipping committed writes.
            let is_deterministic_403 = resp.status == 403
                && !low.contains("unknown role")
                && !low.contains("unknown caller_role")
                && (!principal_can_write
                    || (!principal_is_superuser && low.contains("superuser privilege required"))
                    || (!principal_is_admin
                        && (low.contains("admin/superuser privilege required")
                            || low.contains("admin role required")
                            || low.contains("requires admin")
                            || low.contains("only an admin")
                            || low.contains("tenant-scoped roles must query")))
                    || low.contains("read-only request: mutating http endpoints are not permitted")
                    || low.contains(crate::storage::custom_tables::CREATE_OWNER_SCOPE_ERR_SUFFIX)
                    || low.contains("cannot shadow materialized view")
                    || low.contains("cross-tenant ")
                    || low.contains("belongs to another tenant"));
            let is_deterministic_404 = resp.status == 404
                && (err_class.as_deref() == Some("deterministic_client")
                    || low.contains("route not found")
                    || low.contains("unknown endpoint"));
            if !is_deterministic_403 && !is_deterministic_404 {
                let msg = format!(
                    "Multi-Raft follower LocalHttpWrite {method} {path} failed with HTTP {}: {}",
                    resp.status, bs
                );
                return Err(if resp.status == 404 {
                    DbError::NotFound(msg)
                } else {
                    DbError::PermissionDenied(msg)
                });
            }
        }
    }
    Ok(())
}

/// Return `true` when a committed Raft `ExecuteDdl` entry failed strictly because its
/// schema-evolution post-condition was already applied locally (e.g. crash/restart replay
/// before `applied_index.state` was checkpointed, or follower log catch-up replay).
fn is_idempotent_ddl_replay_applied(db: &TrajectDb, sql: &str, err: &DbError) -> bool {
    use crate::query::ast::{AlterTableAction, Statement};
    let Ok(stmt) = crate::query::parser::parse_query(sql) else {
        return false;
    };
    let err_low = err.to_string().to_ascii_lowercase();
    match stmt {
        Statement::CreateTable { .. }
        | Statement::CreateCustomTable { .. }
        | Statement::CreateMaterializedView { .. }
        | Statement::CreateClickHouseMv { .. }
        | Statement::CreateDictionary { .. }
        | Statement::CreateDatabase { .. } => err_low.contains("already exists"),
        Statement::DropTable { name, .. } => {
            // A missing schema has no database to compare. Only absence in both
            // catalogs proves the post-condition; a different owner is not replay.
            matches!(err, DbError::NotFound(_))
                && db.custom_tables().sql_table_name(&name).is_none()
                && db.inner.read().is_ok_and(|guard| {
                    matches!(guard.eval_lsm.get_user_table(&name.to_ascii_lowercase()), Ok(None))
                })
        }
        Statement::DropMaterializedView { .. }
        | Statement::DropDictionary { .. }
        | Statement::DropDatabase { .. } => {
            matches!(err, DbError::NotFound(_))
                || err_low.contains("not found")
                || err_low.contains("does not exist")
        }
        Statement::RenameTable { old_database, old_name, new_database, new_name } => {
            let database = new_database.as_deref().unwrap_or("default");
            database.eq_ignore_ascii_case(old_database.as_deref().unwrap_or("default"))
                && db.custom_tables().check_table_database(&new_name, database).is_ok()
                && db.custom_tables().sql_table_name(&new_name).is_some()
                && db.custom_tables().sql_table_name(&old_name).is_none()
        }
        Statement::AlterTable { database, table, actions } => {
            let database = database.as_deref().unwrap_or("default");
            let table = table.as_str();
            if db.custom_tables().check_table_database(table, database).is_err() {
                return false;
            }
            let table_has_col = |col: &str| -> Option<bool> {
                if let Ok(schema) = db.custom_tables().describe_table(table) {
                    return Some(
                        schema
                            .columns
                            .iter()
                            .any(|c| c.name.eq_ignore_ascii_case(col)),
                    );
                }
                if matches!(
                    table.to_ascii_lowercase().as_str(),
                    "spans" | "scores" | "annotations"
                ) {
                    let exts = db.builtin_table_extensions(table);
                    return Some(exts.iter().any(|e| e.name.eq_ignore_ascii_case(col)));
                }
                None
            };
            !actions.is_empty()
                && actions.iter().all(|act| match act {
                    AlterTableAction::AddColumn { column, .. } => {
                        err_low.contains("already exists")
                            && table_has_col(&column.name) == Some(true)
                    }
                    AlterTableAction::DropColumn { name, .. } => {
                        (matches!(err, DbError::NotFound(_))
                            || err_low.contains("not found")
                            || err_low.contains("does not exist"))
                            && table_has_col(name) == Some(false)
                    }
                    AlterTableAction::RenameColumn {
                        old_name, new_name, ..
                    } => {
                        table_has_col(old_name) == Some(false)
                            && table_has_col(new_name) == Some(true)
                    }
                    AlterTableAction::AddIndex { .. } | AlterTableAction::AddProjection { .. } => {
                        err_low.contains("already exists")
                    }
                    AlterTableAction::DropIndex { .. } | AlterTableAction::DropProjection { .. } => {
                        matches!(err, DbError::NotFound(_))
                            || err_low.contains("not found")
                            || err_low.contains("does not exist")
                    }
                    AlterTableAction::RemoveTtl => true,
                    _ => false,
                })
        }
        _ => false,
    }
}

enum PeerGroupRpc {
    PreVote(RequestVoteReq, u64),
    Vote(RequestVoteReq),
    Append(AppendEntriesReq),
    Snapshot(InstallSnapshotReq),
}

struct PendingSnapshotAssembly {
    term: u64,
    leader_id: u64,
    last_included_index: u64,
    last_included_term: u64,
    total_len: usize,
    buf: Vec<u8>,
}

struct PendingStreamInstall {
    term: u64,
    leader_id: u64,
    last_included_index: u64,
    last_included_term: u64,
    total_chunks: usize,
    next_chunk_seq: usize,
    /// Sequence numbers of staged chunks that carry catalog state, replayed in this order
    /// once the last chunk has arrived (`TRA-199`).
    catalog_chunks: Vec<usize>,
    /// Sequence numbers of staged chunks that carry keyed-table state, replayed in this
    /// order once the last chunk has arrived (`TRA-15`).
    keyed_chunks: Vec<usize>,
    /// Sequence numbers of staged chunks that carry spans or scores, replayed in this order
    /// once the last chunk has arrived (`TRA-15`).
    data_chunks: Vec<usize>,
    fencing_term: u64,
    fencing_leader_id: u64,
    seen_traces: HashSet<TraceId>,
    seen_span_traces: HashSet<TraceId>,
    seen_span_keys: HashSet<SpanLwwKey>,
    seen_eval_keys: HashSet<String>,
}

fn snapshot_score_key(score: &EvalScore) -> String {
    let mut key = score.lsm_key();
    key.insert_str(0, crate::storage::eval_lsm::SCORE_NS_PREFIX);
    key
}

/// Candidate follower entry `(peer_node_id, raft_addr, match_index)` for Raft §3.10 leadership transfer.
pub type TransferCandidate = (u64, String, u64);

/// Current leader term paired with transfer candidates ranked healthiest/most-caught-up first.
pub type RankedTransferCandidates = (u64, Vec<TransferCandidate>);

/// Independent per-shard Raft consensus group backed by durable `RaftNode`, local `TrajectDb`,
/// and crash-atomic `FencingGuard`.
pub struct ShardRaftGroup {
    pub shard_id: u32,
    pub node_id: u64,
    pub self_raft_addr: String,
    pub persist_dir: PathBuf,
    peers: HashMap<u64, String>,
    db: Arc<TrajectDb>,
    fencing_guard: Arc<FencingGuard>,
    external_fencing_guard: Option<Arc<FencingGuard>>,
    /// Lock ordering invariant: ALWAYS acquire `apply_lock` BEFORE `runtime` lock!
    apply_lock: Arc<Mutex<()>>,
    /// Dedicated lock serializing snapshot file generation off-lock so Raft writes NEVER stall!
    snapshot_io_lock: Arc<Mutex<()>>,
    bg_snapshot_running: Arc<AtomicBool>,
    runtime: Arc<Mutex<ShardRaftRuntime>>,
    pending_snapshot: Mutex<Option<PendingSnapshotAssembly>>,
    pending_stream_snapshot: Mutex<Option<PendingStreamInstall>>,
    commit_cv: Arc<Condvar>,
    shutdown: Arc<AtomicBool>,
    election_timeout_ms: u64,
    snapshot_threshold: usize,
    key_ring: Option<KeyRing>,
}

/// Public alias matching TiKV/CockroachDB Multi-Raft terminology.
pub type MultiRaftGroup = ShardRaftGroup;

impl Drop for ShardRaftGroup {
    fn drop(&mut self) {
        set_db_shard_apply_halted(&self.db, self.shard_id, false);
    }
}

impl ShardRaftGroup {
    /// Open (or recover from disk) a shard Raft group under `<data_dir>/multi_raft/shard_<id>/`.
    pub fn open(cfg: ShardRaftConfig) -> Result<Arc<Self>> {
        let persist_dir = cfg
            .data_dir
            .join("multi_raft")
            .join(format!("shard_{}", cfg.shard_id));
        fs::create_dir_all(&persist_dir)?;

        let peer_ids: Vec<u64> = cfg.peers.keys().copied().collect();
        let mut raft_node = RaftNode::open_with_keyring_and_shard(
            cfg.node_id,
            cfg.shard_id,
            peer_ids,
            Some(persist_dir.clone()),
            cfg.key_ring.clone(),
        )?;

        let fencing_guard = Arc::new(FencingGuard::open(Some(
            persist_dir.join("fencing_guard.json"),
        ))?);

        // Load durable last_applied_index (idempotency high-water mark across restarts!)
        let persisted_raw = load_applied_index(&persist_dir.join("applied_index.state"))?;
        let max_known = raft_node.last_log_index().max(raft_node.snapshot_index);
        let persisted_applied = persisted_raw.min(max_known).max(raft_node.snapshot_index);
        raft_node.last_applied = raft_node.last_applied.max(persisted_applied);
        raft_node.commit_index = raft_node.commit_index.max(persisted_applied);

        // Seed applied_terms for any persisted entries <= persisted_applied
        let mut applied_terms = BTreeMap::new();
        if raft_node.snapshot_index > 0 {
            applied_terms.insert(raft_node.snapshot_index, raft_node.snapshot_term);
        }
        for e in &raft_node.log {
            if e.index <= persisted_applied {
                applied_terms.insert(e.index, e.term);
            }
        }

        // Load durable per-shard `owned_traces` set (or reconstruct from this group's own
        // snapshot + applied log entries on first upgrade from v0.7) so shared-DB shards
        // NEVER leak or purge each other's traces during snapshot compaction or install!
        let owned_traces = match load_owned_traces(
            &persist_dir.join("owned_traces.state"),
            cfg.shard_id,
            cfg.key_ring.as_ref(),
        )? {
            Some(set) => set,
            None => {
                let mut rebuilt = HashSet::new();
                if raft_node.snapshot_index > 0
                    && !raft_node.snapshot_data.is_empty()
                    && let Ok(snap) =
                        ShardSnapshotPayload::from_bytes(&raft_node.snapshot_data, cfg.shard_id)
                {
                    for sp in &snap.spans {
                        rebuilt.insert(sp.trace_id);
                    }
                    for sc in &snap.scores {
                        rebuilt.insert(sc.trace_id);
                    }
                }
                for e in &raft_node.log {
                    if e.index <= persisted_applied
                        && let Ok(cmd) = MultiRaftCmd::from_bytes(&e.command)
                    {
                        match cmd {
                            MultiRaftCmd::IngestSpanBatch { spans_json, .. } => {
                                if let Ok(spans) = MultiRaftCmd::parse_spans_json(&spans_json) {
                                    for sp in spans {
                                        rebuilt.insert(sp.trace_id);
                                    }
                                }
                            }
                            MultiRaftCmd::IngestScoreBatch { scores_json, .. } => {
                                if let Ok(scores) = MultiRaftCmd::parse_scores_json(&scores_json) {
                                    for sc in scores {
                                        rebuilt.insert(sc.trace_id);
                                    }
                                }
                            }
                            MultiRaftCmd::DeleteByFilter {
                                trace_id: Some(tid_s),
                                ..
                            } => {
                                if let Ok(tid) = TraceId::parse_flexible(&tid_s) {
                                    rebuilt.remove(&tid);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                rebuilt
            }
        };

        // Never regress FencingGuard below durable Raft term on restart!
        // IMPORTANT (Audit #5): Pass `leader_id = 0` (unknown leader) on restart — `voted_for`
        // may be a losing candidate (including self!) and MUST NOT poison `FencingGuard` as an
        // elected leader for `current_term`.
        if raft_node.current_term > 0 {
            let _ = fencing_guard.observe_leader(
                cfg.shard_id,
                raft_node.current_term,
                0,
                raft_node.commit_index,
            );
            if let Some(ref ext) = cfg.external_fencing_guard {
                let _ = ext.observe_leader(
                    cfg.shard_id,
                    raft_node.current_term,
                    0,
                    raft_node.commit_index,
                );
            }
        }

        let now = Instant::now();
        let seed = cfg
            .node_id
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add((cfg.shard_id as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9))
            .wrapping_add(now_unix_nanos() & 0xFFFF);
        let mut rt = ShardRaftRuntime {
            node: raft_node,
            persisted_applied_index: persisted_applied,
            applied_terms,
            applied_errors: BTreeMap::new(),
            applied_http_responses: BTreeMap::new(),
            pending_http_readbacks: std::collections::BTreeSet::new(),
            in_flight_custom_ops: HashMap::new(),
            applied_idemp_replays: BTreeMap::new(),
            locally_proposed_entries: BTreeMap::new(),
            apply_error_count: 0,
            last_apply_error: None,
            apply_halted: false,
            halted_at_index: None,
            halted_last_log: None,
            metadata_error_at: None,
            peer_supported_ops: HashMap::new(),
            owned_traces,
            peer_last_ack: HashMap::new(),
            vote_sent_term: HashMap::new(),
            pre_vote_active: false,
            pre_vote_term: 0,
            pre_vote_round: 0,
            pre_vote_sent_round: HashMap::new(),
            pre_votes_granted: HashSet::new(),
            has_received_leader_rpc: false,
            compaction_grace_until: None,
            leader_noop_index: 0,
            last_timeout_now_accepted: None,
            became_leader_at: now,
            last_leader_contact: now,
            election_deadline: now,
            jitter_nonce: seed,
        };
        rt.reset_election_deadline(cfg.election_timeout_ms, cfg.shard_id);
        let record_applied = cfg.db.prepare_raft_apply(cfg.shard_id)?;
        record_applied(persisted_applied);
        // A lagging peer learns about deletes only from the keyed snapshot, so local SST
        // compaction must keep the delete markers (`TRA-15`).
        cfg.db
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .eval_lsm
            .retain_raft_tombstones = true;

        Ok(Arc::new(Self {
            shard_id: cfg.shard_id,
            node_id: cfg.node_id,
            self_raft_addr: cfg.self_raft_addr,
            persist_dir,
            peers: cfg.peers,
            db: cfg.db,
            fencing_guard,
            external_fencing_guard: cfg.external_fencing_guard,
            apply_lock: Arc::new(Mutex::new(())),
            snapshot_io_lock: Arc::new(Mutex::new(())),
            bg_snapshot_running: Arc::new(AtomicBool::new(false)),
            runtime: Arc::new(Mutex::new(rt)),
            pending_snapshot: Mutex::new(None),
            pending_stream_snapshot: Mutex::new(None),
            commit_cv: Arc::new(Condvar::new()),
            shutdown: Arc::new(AtomicBool::new(false)),
            election_timeout_ms: cfg.election_timeout_ms,
            snapshot_threshold: cfg.snapshot_threshold,
            key_ring: cfg.key_ring,
        }))
    }

    pub fn key_ring(&self) -> Option<&KeyRing> {
        self.key_ring.as_ref()
    }

    pub fn shard_id(&self) -> u32 {
        self.shard_id
    }

    pub fn node_id(&self) -> u64 {
        self.node_id
    }

    pub fn db(&self) -> &Arc<TrajectDb> {
        &self.db
    }

    pub fn peers(&self) -> &HashMap<u64, String> {
        &self.peers
    }

    pub fn fencing_guard(&self) -> &Arc<FencingGuard> {
        &self.fencing_guard
    }

    /// Return a snapshot of all `TraceId`s currently tracked as owned by this shard group.
    pub fn owned_traces(&self) -> HashSet<TraceId> {
        self.runtime
            .lock()
            .map(|rt| rt.owned_traces.clone())
            .unwrap_or_default()
    }

    pub fn last_applied_index(&self) -> u64 {
        self.runtime
            .lock()
            .map(|rt| rt.persisted_applied_index.max(rt.node.last_applied))
            .unwrap_or(0)
    }

    pub fn commit_index(&self) -> u64 {
        self.runtime
            .lock()
            .map(|rt| rt.node.commit_index)
            .unwrap_or(0)
    }

    pub fn fencing_term(&self) -> u64 {
        let raft_term = self
            .runtime
            .lock()
            .map(|rt| rt.node.current_term)
            .unwrap_or(0);
        raft_term.max(self.fencing_guard.highest_term(self.shard_id))
    }

    pub fn fencing_token(&self) -> FencingToken {
        let (term, leader_id, commit_index) = self
            .runtime
            .lock()
            .map(|rt| {
                (
                    rt.node.current_term,
                    rt.node.leader_id.unwrap_or(0),
                    rt.node.commit_index,
                )
            })
            .unwrap_or((0, 0, 0));
        let guarded = self
            .fencing_guard
            .highest_observed(self.shard_id)
            .unwrap_or_default();
        if guarded.term > term {
            guarded
        } else {
            FencingToken::new(
                term,
                if leader_id != 0 {
                    leader_id
                } else {
                    guarded.leader_id
                },
                commit_index.max(guarded.commit_index),
            )
        }
    }

    pub fn leader_addr_hint(&self, leader_id: Option<u64>) -> Option<String> {
        let lid = leader_id?;
        if lid == self.node_id {
            Some(self.self_raft_addr.clone())
        } else {
            self.peers.get(&lid).cloned()
        }
    }

    pub fn not_leader_info(&self) -> NotLeader {
        let (leader_id, current_term) = self
            .runtime
            .lock()
            .map(|rt| (rt.node.leader_id, rt.node.current_term))
            .unwrap_or((None, 0));
        NotLeader {
            shard_id: self.shard_id,
            leader_id,
            leader_hint: self.leader_addr_hint(leader_id),
            current_term,
        }
    }

    pub fn status(&self) -> Result<ShardGroupStatus> {
        let (snap, fencing_term, apply_error_count, last_apply_error) = {
            let rt = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            (
                rt.node.snapshot(),
                rt.node.current_term,
                rt.apply_error_count,
                rt.last_apply_error.clone(),
            )
        };
        let highest_observed_term = self
            .fencing_guard
            .highest_term(self.shard_id)
            .max(fencing_term);
        let leader_addr = self.leader_addr_hint(snap.leader_id);
        let total_spans = self.db.stats().map(|s| s.total_spans).unwrap_or(0);
        let fencing_token =
            FencingToken::new(fencing_term, snap.leader_id.unwrap_or(0), snap.commit_index);
        Ok(ShardGroupStatus {
            shard_id: self.shard_id,
            node_id: self.node_id,
            role: snap.role,
            current_term: snap.current_term,
            leader_id: snap.leader_id,
            leader_addr,
            commit_index: snap.commit_index,
            last_applied: snap.last_applied,
            snapshot_index: snap.snapshot_index,
            log_len: snap.log_len,
            fencing_term,
            highest_observed_term,
            fencing_token,
            total_spans,
            apply_error_count,
            last_apply_error,
            protocol_version: MULTI_RAFT_PROTOCOL_VERSION,
            supported_ops: MULTI_RAFT_SUPPORTED_OPS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        })
    }

    /// Force this leader group to stream its latest snapshot to `peer_id` on the next
    /// replication round to repair a halted or diverged follower.
    pub fn force_peer_snapshot_repair(&self, peer_id: u64) -> bool {
        self.runtime
            .lock()
            .map(|mut rt| rt.node.reset_peer_for_snapshot_repair(peer_id))
            .unwrap_or(false)
    }

    /// Return `Some(NotLeader)` if this replica is not currently the shard leader.
    pub fn not_leader_hint_if_not_leader(&self) -> Option<NotLeader> {
        let rt = self.runtime.lock().ok()?;
        if rt.node.role != RaftRole::Leader {
            Some(NotLeader {
                shard_id: self.shard_id,
                leader_id: rt.node.leader_id,
                leader_hint: self.leader_addr_hint(rt.node.leader_id),
                current_term: rt.node.current_term,
            })
        } else {
            None
        }
    }

    fn record_peer_supported_ops(&self, peer_id: u64, ops: Option<Vec<String>>) {
        let resolved = ops.unwrap_or_else(|| {
            LEGACY_MULTI_RAFT_OPS
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        });
        if let Ok(mut rt) = self.runtime.lock() {
            rt.peer_supported_ops.insert(peer_id, resolved);
        }
    }

    fn check_all_peers_support_op_locked(
        rt: &ShardRaftRuntime,
        op: &str,
    ) -> std::result::Result<(), String> {
        if MultiRaftCmd::is_legacy_op(op) {
            return Ok(());
        }
        let quorum = rt.node.quorum();
        // The local leader itself supports `op`.
        let mut confirmed_nodes = 1usize;
        let mut unknown_peers = Vec::new();
        for &peer_id in &rt.node.peers {
            match rt.peer_supported_ops.get(&peer_id) {
                Some(ops) if !ops.iter().any(|s| s == op) => {
                    return Err(format!(
                        "peer {peer_id} does not support Multi-Raft op '{op}'"
                    ));
                }
                Some(_) => {
                    confirmed_nodes += 1;
                }
                None => {
                    unknown_peers.push(peer_id);
                }
            }
        }
        if confirmed_nodes < quorum {
            return Err(format!(
                "only {confirmed_nodes}/{quorum} quorum replicas confirmed support for Multi-Raft op '{op}' (unreached peers: {unknown_peers:?})"
            ));
        }
        Ok(())
    }

    /// Validate a leader's `fencing_term` against both local and optional external `FencingGuard`.
    pub fn validate_fencing_term(&self, fencing_term: u64, leader_id: Option<u64>) -> Result<()> {
        self.fencing_guard
            .validate_write(self.shard_id, fencing_term, leader_id)?;
        if let Some(ref ext) = self.external_fencing_guard {
            ext.validate_write(self.shard_id, fencing_term, leader_id)?;
        }
        Ok(())
    }

    fn record_observed_term(&self, term: u64, leader_id: u64, commit_index: u64) {
        if term > 0 {
            let _ = self
                .fencing_guard
                .observe_leader(self.shard_id, term, leader_id, commit_index);
            if let Some(ref ext) = self.external_fencing_guard {
                let _ = ext.observe_leader(self.shard_id, term, leader_id, commit_index);
            }
        }
    }

    /// Handle Raft §9.6 Pre-Vote RPC: checks leader lease and log freshness WITHOUT modifying
    /// `current_term`, `voted_for`, or stepping down a healthy leader.
    pub fn handle_pre_vote(&self, req: &RequestVoteReq) -> Result<RequestVoteResp> {
        let rt = self
            .runtime
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let cur_term = rt.node.current_term;
        if rt.has_active_quorum_lease(self.election_timeout_ms)
            || rt.has_recent_leader_contact(self.election_timeout_ms)
        {
            return Ok(RequestVoteResp {
                term: cur_term,
                vote_granted: false,
            });
        }
        if req.term < cur_term {
            return Ok(RequestVoteResp {
                term: cur_term,
                vote_granted: false,
            });
        }
        let log_ok = req.last_log_term > rt.node.last_log_term()
            || (req.last_log_term == rt.node.last_log_term()
                && req.last_log_index >= rt.node.last_log_index());
        Ok(RequestVoteResp {
            term: cur_term,
            vote_granted: log_ok,
        })
    }

    /// Handle incoming `RequestVote` RPC for this shard group (with Raft §4.2.3 leader-lease guard).
    pub fn handle_request_vote(&self, req: &RequestVoteReq) -> Result<RequestVoteResp> {
        let (resp, observed_term) = {
            let mut rt = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if rt.has_active_quorum_lease(self.election_timeout_ms)
                || rt.has_recent_leader_contact(self.election_timeout_ms)
            {
                return Ok(RequestVoteResp {
                    term: rt.node.current_term,
                    vote_granted: false,
                });
            }
            let resp = rt.node.handle_request_vote(req)?;
            if resp.vote_granted {
                rt.cancel_pre_vote();
                rt.reset_election_deadline(self.election_timeout_ms, self.shard_id);
            }
            (resp, rt.node.current_term)
        };
        if observed_term > 0 {
            let _ = self
                .fencing_guard
                .observe_leader(self.shard_id, observed_term, 0, 0);
        }
        Ok(resp)
    }

    /// Handle incoming `AppendEntries` RPC for this shard group and apply newly committed entries.
    pub fn handle_append_entries(&self, req: &AppendEntriesReq) -> Result<AppendEntriesResp> {
        let (resp, should_apply) = self.handle_append_entries_deferred(req)?;
        if should_apply {
            let _ = self.apply_committed();
        }
        Ok(resp)
    }

    /// Non-blocking `AppendEntries` handler used by live network workers: persists log entries and
    /// advances `commit_index` immediately, returning `should_apply` so the dedicated applier
    /// thread executes `TrajectDb` state-machine writes without EVER stalling Raft heartbeats!
    fn handle_append_entries_deferred(
        &self,
        req: &AppendEntriesReq,
    ) -> Result<(AppendEntriesResp, bool)> {
        let (resp, should_apply, obs_term, obs_leader, obs_commit) = {
            let mut rt = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let resp = rt.node.handle_append_entries(req)?;
            let valid_leader = req.term >= rt.node.current_term;
            if valid_leader {
                rt.record_leader_rpc(self.election_timeout_ms, self.shard_id);
            }
            let has_pending = rt.node.commit_index > rt.persisted_applied_index;
            (
                resp,
                valid_leader && has_pending,
                rt.node.current_term,
                req.leader_id,
                rt.node.commit_index,
            )
        };
        if resp.success && obs_term > 0 {
            self.record_observed_term(obs_term, obs_leader, obs_commit);
        }
        Ok((resp, should_apply))
    }

    /// Handle an incoming chunked `InstallSnapshot` RPC (`offset`, `total_len`, `done`).
    /// Single-shot legacy payloads (`offset == 0 && done`) bypass assembly with zero copy;
    /// multi-chunk streams (`<= 4 MiB` per HTTP request) assemble into `pending_snapshot` and
    /// atomically install once `done == true` and `buf.len() == total_len`!
    pub fn handle_install_snapshot_chunk(
        &self,
        req: &InstallSnapshotReq,
        offset: usize,
        total_len: usize,
        done: bool,
    ) -> Result<InstallSnapshotResp> {
        // Streaming v2 chunk: every chunk is staged on receipt and the whole payload applies
        // with the last chunk. A decode error (e.g. raw_len > 96 MiB) falls through to the
        // legacy path below and is answered success:false.
        if let Ok(Some(stream_chunk)) =
            SnapshotStreamChunk::try_from_bytes(&req.data, self.shard_id)
        {
            return self.handle_install_stream_snapshot_chunk(req, stream_chunk, total_len, done);
        }

        if offset == 0 && done && req.data.len() == total_len {
            return self.handle_install_snapshot(req);
        }
        // Fail fast on stale terms or oversized declarations BEFORE allocating assembly RAM!
        let (cur_term, term_ok) = {
            let mut rt = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            // Same single-RPC jump bound `RaftNode::handle_install_snapshot` applies, checked
            // before `observe_higher_term` or any other state change on this path (`TRA-65`).
            crate::cluster::raft::validate_peer_raft_term_jump(
                rt.node.current_term,
                req.term,
                "InstallSnapshot.term",
            )?;
            let floor = self.fencing_guard.highest_term(self.shard_id);
            let eff = rt.node.current_term.max(floor);
            let ok = req.term >= eff;
            if ok {
                // A term that cannot be persisted is not acknowledged: the node has already
                // stepped down, and the leader retries (`TRA-65`).
                if req.term > rt.node.current_term {
                    rt.node.observe_higher_term(req.term)?;
                } else if rt.node.role != RaftRole::Follower {
                    rt.node.role = RaftRole::Follower;
                }
                rt.node.leader_id = Some(req.leader_id);
                rt.record_leader_rpc(self.election_timeout_ms, self.shard_id);
            }
            (eff, ok)
        };
        if !term_ok {
            return Ok(InstallSnapshotResp {
                term: cur_term,
                success: false,
            });
        }
        if total_len > MAX_ASSEMBLED_SNAPSHOT_BYTES
            || offset > total_len
            || offset.saturating_add(req.data.len()) > total_len
        {
            return Ok(InstallSnapshotResp {
                term: cur_term,
                success: false,
            });
        }

        let assembled_opt = {
            let mut slot = self
                .pending_snapshot
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if offset == 0 {
                let mut buf = Vec::with_capacity(total_len.min(8 * 1024 * 1024));
                buf.extend_from_slice(&req.data);
                *slot = Some(PendingSnapshotAssembly {
                    term: req.term,
                    leader_id: req.leader_id,
                    last_included_index: req.last_included_index,
                    last_included_term: req.last_included_term,
                    total_len,
                    buf,
                });
            } else {
                let matches = slot.as_ref().is_some_and(|asm| {
                    asm.term == req.term
                        && asm.leader_id == req.leader_id
                        && asm.last_included_index == req.last_included_index
                        && asm.last_included_term == req.last_included_term
                        && asm.total_len == total_len
                        && asm.buf.len() == offset
                });
                if !matches {
                    *slot = None;
                    return Ok(InstallSnapshotResp {
                        term: cur_term,
                        success: false,
                    });
                }
                if let Some(ref mut asm) = *slot {
                    asm.buf.extend_from_slice(&req.data);
                }
            }
            if !done {
                None
            } else {
                let asm = slot.take().unwrap();
                if asm.buf.len() != asm.total_len {
                    return Ok(InstallSnapshotResp {
                        term: cur_term,
                        success: false,
                    });
                }
                Some(InstallSnapshotReq {
                    term: asm.term,
                    leader_id: asm.leader_id,
                    last_included_index: asm.last_included_index,
                    last_included_term: asm.last_included_term,
                    data: asm.buf,
                })
            }
        };

        match assembled_opt {
            None => Ok(InstallSnapshotResp {
                term: req.term.max(cur_term),
                success: true,
            }),
            Some(full_req) => self.handle_install_snapshot(&full_req),
        }
    }

    /// Handle incoming `InstallSnapshot` RPC with strict validation and ZERO TOCTOU window
    /// between term verification, local `TrajectDb` state reconciliation, and Raft snapshot commit.
    pub fn handle_install_snapshot(&self, req: &InstallSnapshotReq) -> Result<InstallSnapshotResp> {
        // 1. Validate snapshot bytes BEFORE acquiring locks or mutating Raft/DB state!
        let parsed = match ShardSnapshotPayload::from_bytes(&req.data, self.shard_id) {
            Ok(p) => p,
            Err(_) => {
                let cur_term = self
                    .runtime
                    .lock()
                    .map(|rt| rt.node.current_term)
                    .unwrap_or(0);
                return Ok(InstallSnapshotResp {
                    term: cur_term,
                    success: false,
                });
            }
        };

        // 2. Acquire apply_lock -> runtime lock (strict lock order!) and HOLD `rt` across the
        // term check, DB reconciliation, and `handle_install_snapshot` so NO concurrent higher-term
        // RPC can interleave and leave `self.db` overwritten by a stale snapshot (Audit #6)!
        let _apply_guard = self
            .apply_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let record_applied = self.db.prepare_raft_apply(self.shard_id)?;
        let (resp, did_install, next_owned_opt) = {
            let mut rt = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            // Reject an out-of-window term BEFORE `install_snapshot_into_db` rewrites local state;
            // `RaftNode::handle_install_snapshot_with_repair` would only refuse it afterwards (`TRA-65`).
            crate::cluster::raft::validate_peer_raft_term_jump(
                rt.node.current_term,
                req.term,
                "InstallSnapshot.term",
            )?;
            let local_floor = self.fencing_guard.highest_term(self.shard_id);
            if req.term < rt.node.current_term || req.term < local_floor {
                return Ok(InstallSnapshotResp {
                    term: rt.node.current_term.max(local_floor),
                    success: false,
                });
            }
            let allow_repair = rt.apply_halted;
            let already_covered = if allow_repair {
                req.last_included_index <= rt.node.snapshot_index
                    || req.last_included_index <= rt.persisted_applied_index
            } else {
                req.last_included_index <= rt.node.snapshot_index
                    || req.last_included_index <= rt.node.commit_index
            };
            if already_covered {
                let resp = rt.node.handle_install_snapshot_with_repair(req, allow_repair)?;
                rt.record_leader_rpc(self.election_timeout_ms, self.shard_id);
                (resp, false, None)
            } else {
                // 3. Reconcile ONLY this shard's owned traces in local TrajectDb atomically under
                // both locks BEFORE committing Raft snapshot metadata (if DB install fails, Raft
                // state remains untouched; other shard groups sharing `self.db` are NEVER touched!).
                let next_owned = self.install_snapshot_into_db(&parsed, &rt.owned_traces)?;
                let resp = rt.node.handle_install_snapshot_with_repair(req, allow_repair)?;
                if req.term >= rt.node.current_term {
                    rt.record_leader_rpc(self.election_timeout_ms, self.shard_id);
                }
                let ok = resp.success;
                let persisted_owned = if ok {
                    rt.persisted_applied_index =
                        rt.persisted_applied_index.max(req.last_included_index);
                    rt.applied_terms
                        .insert(req.last_included_index, req.last_included_term);
                    rt.owned_traces = next_owned.clone();
                    rt.last_apply_error = None;
                    rt.apply_halted = false;
                    rt.halted_at_index = None;
                    rt.halted_last_log = None;
                    Some(next_owned)
                } else {
                    None
                };
                (resp, ok, persisted_owned)
            }
        };

        if did_install {
            set_db_shard_apply_halted(&self.db, self.shard_id, false);
            // Crash-safe ordering: persist `owned_traces.state` BEFORE `applied_index.state`!
            if let Some(ref owned) = next_owned_opt {
                persist_owned_traces(
                    &self.persist_dir.join("owned_traces.state"),
                    self.shard_id,
                    owned,
                    self.key_ring.as_ref(),
                )?;
            }
            persist_applied_index(
                &self.persist_dir.join("applied_index.state"),
                req.last_included_index,
            )?;
            record_applied(req.last_included_index);
            // Only the window-checked RPC term reaches the fencing guard. The payload's own
            // `fencing_term` is the term its leader held when it built the snapshot, never above
            // `req.term` for an honest leader, and it has no jump bound (`TRA-65`).
            self.record_observed_term(req.term, req.leader_id, req.last_included_index);
            self.commit_cv.notify_all();
            drop(_apply_guard);
            // Apply any committed suffix entries after the snapshot!
            let _ = self.apply_committed();
        } else if resp.success {
            self.record_observed_term(req.term, req.leader_id, req.last_included_index);
        }
        Ok(resp)
    }

    /// Stage one v2 streaming snapshot chunk on disk. Trace IDs and span keys stay in memory
    /// across chunks until the final chunk reconciles deletions.
    ///
    /// No part of the payload (spans, scores, keyed tables, custom tables, built-in
    /// extensions, databases, MVs, dictionaries) touches `self.db` before the exact last chunk
    /// has arrived and the term has been rechecked. The staged chunks are then replayed from
    /// disk one at a time, so a stream that stops early or is superseded never leaves a
    /// partial install visible to reads (`TRA-15`, `TRA-199`).
    fn handle_install_stream_snapshot_chunk(
        &self,
        req: &InstallSnapshotReq,
        chunk: SnapshotStreamChunk,
        total_chunks_hint: usize,
        done: bool,
    ) -> Result<InstallSnapshotResp> {
        let _apply_guard = self
            .apply_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        // Validate term & fencing BEFORE mutating local DB!
        let (cur_term, skip_resp_opt) = {
            let mut rt = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            // Same single-RPC jump bound `RaftNode::handle_install_snapshot` applies, checked
            // before `observe_higher_term` or any other state change on this path (`TRA-65`).
            crate::cluster::raft::validate_peer_raft_term_jump(
                rt.node.current_term,
                req.term,
                "InstallSnapshot.term",
            )?;
            let floor = self.fencing_guard.highest_term(self.shard_id);
            let eff = rt.node.current_term.max(floor);
            if req.term < eff {
                return Ok(InstallSnapshotResp {
                    term: eff,
                    success: false,
                });
            }
            // As on the chunked path: never install under a term that could not be persisted.
            if req.term > rt.node.current_term {
                rt.node.observe_higher_term(req.term)?;
            } else if rt.node.role != RaftRole::Follower {
                rt.node.role = RaftRole::Follower;
            }
            rt.node.leader_id = Some(req.leader_id);
            rt.record_leader_rpc(self.election_timeout_ms, self.shard_id);
            let allow_repair = rt.apply_halted;
            let old = if allow_repair {
                req.last_included_index <= rt.node.snapshot_index
                    || req.last_included_index <= rt.persisted_applied_index
            } else {
                req.last_included_index <= rt.node.snapshot_index
                    || req.last_included_index <= rt.node.commit_index
            };
            if old {
                let resp = rt.node.handle_install_snapshot_with_repair(req, allow_repair)?;
                (eff, Some(resp))
            } else {
                (eff, None)
            }
        };
        if let Some(resp) = skip_resp_opt {
            if resp.success {
                self.record_observed_term(req.term, req.leader_id, req.last_included_index);
            }
            return Ok(resp);
        }

        // Refuse the install at chunk 0, before anything is staged, while a local custom table
        // is held unavailable (corrupt catalog entry): the custom-table reset would wipe its
        // preserved files (`TRA-40`). `import_snapshot_chunk_bytes` re-checks on the reset.
        if chunk.chunk_seq == 0 {
            self.db
                .custom_tables()
                .ensure_no_unavailable_tables("Multi-Raft snapshot install")?;
        }

        let record_applied = self.db.prepare_raft_apply(self.shard_id)?;
        let staging_dir = self.persist_dir.join("snapshot_stream_v2.incoming");
        let mut session = {
            let mut slot = self
                .pending_stream_snapshot
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if chunk.chunk_seq == 0 {
                // A new stream wipes the staging dir, so no earlier session may continue into it.
                *slot = None;
                if staging_dir.exists() {
                    let _ = fs::remove_dir_all(&staging_dir);
                }
                fs::create_dir_all(&staging_dir)?;
                PendingStreamInstall {
                    term: req.term,
                    leader_id: req.leader_id,
                    last_included_index: req.last_included_index,
                    last_included_term: req.last_included_term,
                    total_chunks: if chunk.total_chunks > 0 {
                        chunk.total_chunks
                    } else {
                        total_chunks_hint.max(1)
                    },
                    next_chunk_seq: 0,
                    catalog_chunks: Vec::new(),
                    keyed_chunks: Vec::new(),
                    data_chunks: Vec::new(),
                    fencing_term: chunk.fencing_term,
                    fencing_leader_id: chunk.fencing_leader_id,
                    seen_traces: HashSet::new(),
                    seen_span_traces: HashSet::new(),
                    seen_span_keys: HashSet::new(),
                    seen_eval_keys: HashSet::new(),
                }
            } else {
                let Some(s) = slot.take() else {
                    return Ok(InstallSnapshotResp {
                        term: cur_term,
                        success: false,
                    });
                };
                let matches = s.term == req.term
                    && s.leader_id == req.leader_id
                    && s.last_included_index == req.last_included_index
                    && s.last_included_term == req.last_included_term
                    && s.next_chunk_seq == chunk.chunk_seq;
                if !matches {
                    return Ok(InstallSnapshotResp {
                        term: cur_term,
                        success: false,
                    });
                }
                s
            }
        };

        // Only the exact last chunk may close an install, and only the last chunk may say so.
        // A truncated or mislabelled stream is refused before anything is staged or applied, and
        // the session is dropped so the leader restarts from chunk 0 (`TRA-199`).
        if chunk.chunk_seq >= session.total_chunks
            || done != (chunk.chunk_seq + 1 == session.total_chunks)
            || (total_chunks_hint != 0 && total_chunks_hint != session.total_chunks)
        {
            return Ok(InstallSnapshotResp {
                term: cur_term,
                success: false,
            });
        }

        // Stage the exact received chunk bytes on disk (AEAD-encrypted at rest when `key_ring` is set!) so:
        // 1. The whole payload is replayed from these files, one chunk at a time and in chunk
        //    order, only once the whole stream has arrived (`TRA-15`, `TRA-199`), and
        // 2. If this follower later becomes leader, `persist_dir/snapshot_stream_v2/` holds real chunks!
        let snap_applied_idx = chunk.applied_index.max(req.last_included_index);
        let staged_chunk_path = staging_dir.join(format!("chunk_{:06}.bin", chunk.chunk_seq));
        let disk_chunk = encrypt_snapshot_chunk_for_disk(
            self.shard_id,
            snap_applied_idx,
            chunk.chunk_seq,
            &req.data,
            self.key_ring.as_ref(),
        )?;
        atomic_write_file(&staged_chunk_path, &disk_chunk)?;
        if chunk.carries_catalog() {
            session.catalog_chunks.push(chunk.chunk_seq);
        }
        if chunk.keyed_tables_json.is_some() {
            session.keyed_chunks.push(chunk.chunk_seq);
        }
        if !chunk.spans.is_empty() || !chunk.scores.is_empty() {
            session.data_chunks.push(chunk.chunk_seq);
        }

        // Track trace ownership and the snapshot's keys now, but keep every write staged until
        // the last chunk: a sender that disconnects or is superseded must not leave a partial
        // install visible to reads (`TRA-15`).
        for sp in &chunk.spans {
            session.seen_traces.insert(sp.trace_id);
            session.seen_span_traces.insert(sp.trace_id);
            session.seen_span_keys.insert(sp.lww_key());
        }
        for sc in &chunk.scores {
            session.seen_traces.insert(sc.trace_id);
            session.seen_eval_keys.insert(snapshot_score_key(sc));
        }
        // The rows are on disk; free the decoded chunk before any replay below.
        drop(chunk);
        session.next_chunk_seq += 1;

        if !done && session.next_chunk_seq < session.total_chunks {
            if let Ok(mut slot) = self.pending_stream_snapshot.lock() {
                *slot = Some(session);
            }
            return Ok(InstallSnapshotResp {
                term: req.term.max(cur_term),
                success: true,
            });
        }

        // Final chunk received: reconcile full AND partial-trace deletions strictly within this
        // shard's trace ownership (`owned_traces ∪ seen_traces`), promote staged chunks, and commit Raft state!
        let (resp, did_install, next_owned) = {
            let mut rt = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let floor = self.fencing_guard.highest_term(self.shard_id);
            if req.term < rt.node.current_term || req.term < floor {
                let _ = fs::remove_dir_all(&staging_dir);
                return Ok(InstallSnapshotResp {
                    term: rt.node.current_term.max(floor),
                    success: false,
                });
            }

            // Every chunk is now staged and the term has been rechecked, so the payload is
            // applied only from here on, from disk, one chunk at a time and in chunk order. A
            // stream that stopped early or was restarted at chunk 0 left local reads untouched
            // (`TRA-15`, `TRA-199`).
            //
            // Keyed state goes first, as in a single-payload install: it adds the leader's live
            // overlay keys to `seen_eval_keys`, which the trace purge below must keep.
            for &seq in &session.keyed_chunks {
                let part = self.read_staged_stream_chunk(&staging_dir, snap_applied_idx, seq)?;
                if let Some(ref kt_json) = part.keyed_tables_json {
                    self.db
                        .import_snapshot_keys(kt_json, Some(&mut session.seen_eval_keys))?;
                }
            }

            let mut stale_full_traces: HashSet<TraceId> = HashSet::new();
            let mut partially_deleted_traces: HashSet<TraceId> = HashSet::new();
            let mut candidate_traces: HashSet<TraceId> = rt.owned_traces.clone();
            candidate_traces.extend(session.seen_traces.iter().copied());

            for tid in candidate_traces {
                if !session.seen_traces.contains(&tid) {
                    stale_full_traces.insert(tid);
                    continue;
                }
                let local_spans = self.db.get_trace_spans(&tid)?;
                if !session.seen_span_traces.contains(&tid) {
                    if !local_spans.is_empty() {
                        partially_deleted_traces.insert(tid);
                    }
                } else if local_spans
                    .iter()
                    .any(|sp| !session.seen_span_keys.contains(&sp.lww_key()))
                {
                    partially_deleted_traces.insert(tid);
                }
            }

            for tid in stale_full_traces.iter().chain(&partially_deleted_traces) {
                self.db.purge_trace_except(tid, Some(&session.seen_eval_keys))?;
            }

            // Spans and scores replay after the purge, so the surviving spans of a partially
            // deleted trace come back with the rest of the snapshot.
            for &seq in &session.data_chunks {
                let part = self.read_staged_stream_chunk(&staging_dir, snap_applied_idx, seq)?;
                if !part.spans.is_empty() {
                    self.db.import_stored_spans(part.spans)?;
                }
                if !part.scores.is_empty() {
                    self.db.put_scores(part.scores)?;
                    }
                }

            // The catalog replays last, in chunk order (`TRA-199`).
            for &seq in &session.catalog_chunks {
                let part = self.read_staged_stream_chunk(&staging_dir, snap_applied_idx, seq)?;
                self.apply_stream_snapshot_catalog(&part)?;
            }

            // Atomically promote staged `snapshot_stream_v2.incoming/` into an immutable versioned
            // `snapshot_stream_v2/snap_<idx>_<nonce>/` dir so concurrent readers NEVER hit ENOENT!
            let final_dir =
                promote_snapshot_stream_dir(&self.persist_dir, &staging_dir, snap_applied_idx)?;

            let manifest = SnapshotStreamManifest {
                shard_id: self.shard_id,
                applied_index: snap_applied_idx,
                fencing_term: session.fencing_term,
                fencing_leader_id: session.fencing_leader_id,
                chunk_count: session.next_chunk_seq,
                chunks_dir: final_dir.to_string_lossy().into_owned(),
            };
            let compact_req = InstallSnapshotReq {
                term: req.term,
                leader_id: req.leader_id,
                last_included_index: req.last_included_index,
                last_included_term: req.last_included_term,
                data: manifest.to_bytes(),
            };
            let allow_repair = rt.apply_halted;
            let resp = rt
                .node
                .handle_install_snapshot_with_repair(&compact_req, allow_repair)?;
            if req.term >= rt.node.current_term {
                rt.record_leader_rpc(self.election_timeout_ms, self.shard_id);
            }
            let ok = resp.success;
            if ok {
                rt.persisted_applied_index =
                    rt.persisted_applied_index.max(req.last_included_index);
                rt.applied_terms
                    .insert(req.last_included_index, req.last_included_term);
                rt.owned_traces = session.seen_traces.clone();
                rt.last_apply_error = None;
                rt.apply_halted = false;
                rt.halted_at_index = None;
                rt.halted_last_log = None;
            }
            (resp, ok, session.seen_traces)
        };

        if did_install {
            set_db_shard_apply_halted(&self.db, self.shard_id, false);
            persist_owned_traces(
                &self.persist_dir.join("owned_traces.state"),
                self.shard_id,
                &next_owned,
                self.key_ring.as_ref(),
            )?;
            persist_applied_index(
                &self.persist_dir.join("applied_index.state"),
                req.last_included_index,
            )?;
            record_applied(req.last_included_index);
            // As on the single-shot path: the chunk's `fencing_term` stays out of the fencing
            // guard, which records only the window-checked RPC term (`TRA-65`).
            self.record_observed_term(req.term, req.leader_id, req.last_included_index);
            self.commit_cv.notify_all();
            drop(_apply_guard);
            let _ = self.apply_committed();
        }
        Ok(resp)
    }

    /// Read back and decode one chunk that `handle_install_stream_snapshot_chunk` staged under
    /// `staging_dir`, so a complete stream replays one bounded chunk at a time (`TRA-15`).
    fn read_staged_stream_chunk(
        &self,
        staging_dir: &Path,
        snap_applied_idx: u64,
        seq: usize,
    ) -> Result<SnapshotStreamChunk> {
        let raw = fs::read(staging_dir.join(format!("chunk_{seq:06}.bin")))?;
        let bytes = decrypt_snapshot_chunk_from_disk(
            self.shard_id,
            snap_applied_idx,
            seq,
            &raw,
            self.key_ring.as_ref(),
        )?;
        SnapshotStreamChunk::try_from_bytes(&bytes, self.shard_id)?.ok_or_else(|| {
            DbError::Corruption(format!("staged snapshot chunk {seq} is not a stream chunk"))
        })
    }

    /// Apply the catalog parts of one staged stream chunk, in the order a single chunk always
    /// used. Called only from the last chunk of a complete stream (`TRA-199`).
    fn apply_stream_snapshot_catalog(&self, part: &SnapshotStreamChunk) -> Result<()> {
        if let Some(ref ct_json) = part.custom_tables_json {
            self.db.custom_tables().import_state_bytes(ct_json.as_bytes())?;
            self.db.bump_data_generation();
        }
        if let Some(ref ct_chunk) = part.custom_tables_chunk_json {
            self.db
                .custom_tables()
                .import_snapshot_chunk_bytes(ct_chunk.as_bytes())?;
            self.db.bump_data_generation();
        }
        if let Some(ref ext_json) = part.builtin_schema_extensions_json {
            self.db
                .replace_builtin_schema_extensions_bytes(ext_json.as_bytes())?;
        }
        if let Some(ref db_json) = part.databases_json {
            self.db.replace_databases_bytes(db_json.as_bytes())?;
        }
        if let Some(ref mv_json) = part.mv_catalog_json {
            self.db.mv_catalog().import_state_bytes(mv_json.as_bytes())?;
            self.db.bump_data_generation();
        }
        if let Some(ref dict_json) = part.dictionaries_json {
            self.db
                .dictionaries()
                .import_state_bytes(dict_json.as_bytes())?;
            self.db.bump_data_generation();
        }
        Ok(())
    }

    fn install_snapshot_into_db(
        &self,
        snap: &ShardSnapshotPayload,
        owned_traces: &HashSet<TraceId>,
    ) -> Result<HashSet<TraceId>> {
        // Reconcile STRICTLY within this shard's trace ownership (`owned_traces ∪ snap_all_traces`)
        // at exact `SpanLwwKey` granularity (tenant_scope + trace_id + span_id + raw_span_id) so:
        // - Partial-trace `DeleteByFilter` deletions NEVER resurrect on snapshot install (Audit #6),
        // - Cross-tenant or arbitrary-string raw_span_id spans NEVER collide (Review #3 P0 #5),
        // - Traces owned by OTHER shard groups sharing `self.db` are NEVER touched or purged (P0-6),
        // - Shard eval scores replicated under Multi-Raft are restored alongside spans!
        //
        // `import_state_bytes` below refuses while a local custom table is unavailable (corrupt
        // catalog entry); refuse before reconciling spans so the install never half-applies (`TRA-40`).
        if snap.custom_tables_json.is_some() {
            self.db
                .custom_tables()
                .ensure_no_unavailable_tables("Multi-Raft snapshot install")?;
        }
        let snap_keys: HashSet<SpanLwwKey> = snap.spans.iter().map(|s| s.lww_key()).collect();
        let snap_span_traces: HashSet<TraceId> = snap.spans.iter().map(|s| s.trace_id).collect();
        let snap_score_traces: HashSet<TraceId> = snap.scores.iter().map(|s| s.trace_id).collect();
        let mut snap_all_traces: HashSet<TraceId> = snap_span_traces.clone();
        snap_all_traces.extend(snap_score_traces.iter().copied());

        let existing_spans = export_all_hydrated_spans(&self.db)?;
        let mut existing_keys: HashSet<SpanLwwKey> =
            HashSet::with_capacity(existing_spans.len());
        let mut stale_full_traces: HashSet<TraceId> = HashSet::new();
        let mut partially_deleted_traces: HashSet<TraceId> = HashSet::new();

        for sp in &existing_spans {
            // Cross-shard isolation barrier: skip spans belonging to other shard groups!
            if !owned_traces.contains(&sp.trace_id) && !snap_all_traces.contains(&sp.trace_id) {
                continue;
            }
            let lww_k = sp.lww_key();
            if !snap_span_traces.contains(&sp.trace_id) {
                stale_full_traces.insert(sp.trace_id);
            } else if !snap_keys.contains(&lww_k) {
                partially_deleted_traces.insert(sp.trace_id);
            }
            existing_keys.insert(lww_k);
        }
        // Also purge any score-only trace previously owned by this shard that is no longer in `snap`!
        for &tid in owned_traces {
            if !snap_all_traces.contains(&tid) {
                stale_full_traces.insert(tid);
            }
        }

        // A trace can lose all its spans but still have live keys in the snapshot.
        // Protect those keys during reconciliation, just as for streamed installs.
        let reconcile = !stale_full_traces.is_empty() || !partially_deleted_traces.is_empty();
        let mut seen_eval_keys = HashSet::new();
        if let Some(ref kt_json) = snap.keyed_tables_json {
            self.db.import_snapshot_keys(kt_json, reconcile.then_some(&mut seen_eval_keys))?;
        }
        if reconcile {
            seen_eval_keys.extend(snap.scores.iter().map(snapshot_score_key));
            for tid in stale_full_traces.iter().chain(&partially_deleted_traces) {
                self.db.purge_trace_except(tid, Some(&seen_eval_keys))?;
            }
        }

        // Insert spans missing locally PLUS surviving spans from any purged partial-delete trace!
        let to_insert: Vec<Span> = snap
            .spans
            .iter()
            .filter(|s| {
                !existing_keys.contains(&s.lww_key())
                    || partially_deleted_traces.contains(&s.trace_id)
            })
            .cloned()
            .collect();
        if !to_insert.is_empty() {
            self.db.import_stored_spans(to_insert)?;
        }
        // Restore shard-local eval scores (idempotent upsert by `EvalScore::lsm_key`)!
        if !snap.scores.is_empty() {
            self.db.put_scores(snap.scores.clone())?;
        }
        if let Some(ref ct_json) = snap.custom_tables_json {
            self.db.custom_tables().import_state_bytes(ct_json.as_bytes())?;
            self.db.bump_data_generation();
        }
        if let Some(ref ext_json) = snap.builtin_schema_extensions_json {
            self.db
                .replace_builtin_schema_extensions_bytes(ext_json.as_bytes())?;
        }
        if let Some(ref db_json) = snap.databases_json {
            self.db.replace_databases_bytes(db_json.as_bytes())?;
        }
        if let Some(ref mv_json) = snap.mv_catalog_json {
            self.db.mv_catalog().import_state_bytes(mv_json.as_bytes())?;
            self.db.bump_data_generation();
        }
        if let Some(ref dict_json) = snap.dictionaries_json {
            self.db
                .dictionaries()
                .import_state_bytes(dict_json.as_bytes())?;
            self.db.bump_data_generation();
        }
        Ok(snap_all_traces)
    }

    /// Report a failed fence or applied-watermark write in `last_apply_error` (`TRA-65`). The
    /// caller returns before publishing the watermark, so the next apply pass retries the same
    /// entries. Retries while the durable watermark stays put are counted once and logged at
    /// most once a minute, like a halt. A later entry that halted in the same pass is named
    /// here and counted by the halt accounting once the watermark is written.
    fn report_metadata_error(
        &self,
        rt: &mut ShardRaftRuntime,
        message: String,
        halted: Option<&(u64, u64, bool, DbError)>,
    ) {
        let stuck_at = rt.persisted_applied_index;
        let now = Instant::now();
        let (repeated, should_log) = match rt.metadata_error_at {
            Some((at, last)) if at == stuck_at => {
                (true, now.duration_since(last) >= Duration::from_secs(60))
            }
            _ => (false, true),
        };
        if !repeated {
            MULTI_RAFT_APPLY_ERRORS_TOTAL.fetch_add(1, Ordering::Relaxed);
            rt.apply_error_count = rt.apply_error_count.saturating_add(1);
        }
        let message = match halted {
            Some((idx, term, _, err)) => {
                format!("{message}; apply also halted at index={idx} term={term}: {err}")
            }
            None => message,
        };
        if should_log {
            rt.metadata_error_at = Some((stuck_at, now));
            eprintln!(
                "[trajectdb][multi-raft][shard={}][node={}] Raft metadata write failed: {message}",
                self.shard_id, self.node_id
            );
        }
        rt.last_apply_error = Some(message);
        self.commit_cv.notify_all();
    }

    /// Apply all committed Raft log entries `(persisted_applied_index + 1 ..= commit_index)`
    /// in exact log index order to the local `TrajectDb`.
    ///
    /// Replay guards:
    /// - Earlier entries that succeed before a mid-batch error are persisted before returning `Err`.
    /// - Custom table mutations (INSERT, TRUNCATE, UPDATE, DELETE, CLEAR COLUMN), built-in
    ///   `CLEAR COLUMN`, and custom-table-sourced MV feeds record the highest applied
    ///   `(shard_id, raft_index, step_ordinal)` per table / MV and skip any write at or below it.
    ///   Step ordinals are assigned deterministically by top-level statement position (and action
    ///   position within multi-action `ALTER TABLE`) so branch-dependent early returns never shift
    ///   ordinals across crash-recovery replay.
    pub fn apply_committed(&self) -> Result<usize> {
        let apply_guard = self
            .apply_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let (entries, cur_term, leader_id, locally_proposed) = {
            let rt = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let start = rt.persisted_applied_index.max(rt.node.snapshot_index);
            let target = rt.node.commit_index;
            let mut pending = Vec::new();
            let mut local_props = HashSet::new();
            if target > start {
                for idx in (start + 1)..=target {
                    let pos = (idx - rt.node.snapshot_index - 1) as usize;
                    if let Some(entry) = rt.node.log.get(pos) {
                        if rt.locally_proposed_entries.get(&entry.index) == Some(&entry.term) {
                            local_props.insert((entry.index, entry.term));
                        }
                        pending.push(entry.clone());
                    }
                }
            }
            (
                pending,
                rt.node.current_term,
                rt.node.leader_id.unwrap_or(self.node_id),
                local_props,
            )
        };

        if entries.is_empty() {
            return Ok(0);
        }

        let record_applied = self.db.prepare_raft_apply(self.shard_id)?;
        let mut total_spans_applied = 0usize;
        let mut last_idx = 0u64;
        let mut max_effective_term = cur_term;
        // `(index, term)` of the highest committed fence in this batch.
        let mut max_fence_bump: Option<(u64, u64)> = None;
        let mut applied_pairs: Vec<(u64, u64)> = Vec::with_capacity(entries.len());
        let mut applied_errors_batch: Vec<(u64, AppliedEntryError)> = Vec::new();
        let mut applied_http_responses_batch: Vec<(u64, (u16, Vec<u8>))> = Vec::new();
        let mut applied_replays_batch: Vec<(u64, bool)> = Vec::new();
        let mut added_traces: Vec<TraceId> = Vec::new();
        let mut removed_traces: Vec<TraceId> = Vec::new();
        let mut halted_err: Option<(u64, u64, bool, DbError)> = None;

        for entry in &entries {
            let is_locally_proposed = locally_proposed.contains(&(entry.index, entry.term));
            match self.apply_single_entry(entry, is_locally_proposed) {
                Ok(outcome) => {
                    total_spans_applied += outcome.applied_count;
                    last_idx = last_idx.max(entry.index);
                    max_effective_term = max_effective_term
                        .max(entry.term)
                        .max(outcome.fence_bump.unwrap_or(0));
                    if let Some(bt) = outcome.fence_bump
                        && max_fence_bump.is_none_or(|(_, prev)| bt > prev)
                    {
                        max_fence_bump = Some((entry.index, bt));
                    }
                    added_traces.extend(outcome.added_traces);
                    if let Some(del_tid) = outcome.removed_trace {
                        removed_traces.push(del_tid);
                    }
                    if let Some(app_err) = outcome.apply_error {
                        MULTI_RAFT_APPLY_ERRORS_TOTAL.fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "[trajectdb][multi-raft][shard={}][node={}] deterministic apply error at index={} term={}: {:?}",
                            self.shard_id, self.node_id, entry.index, entry.term, app_err
                        );
                        applied_errors_batch.push((entry.index, app_err));
                    }
                    if let Some(http_resp) = outcome.http_response {
                        applied_http_responses_batch.push((entry.index, http_resp));
                    }
                    if outcome.idempotency_replayed {
                        applied_replays_batch.push((entry.index, true));
                    }
                    applied_pairs.push((entry.index, entry.term));
                }
                Err(err) => {
                    halted_err = Some((entry.index, entry.term, is_locally_proposed, err));
                    break;
                }
            }
        }

        if last_idx > 0 {
            let active_enc = self.key_ring.as_ref().is_some_and(|k| k.has_master_key());
            let (delta_added, delta_removed, full_owned_for_enc) =
                if !added_traces.is_empty() || !removed_traces.is_empty() {
                    let mut rt = self
                        .runtime
                        .lock()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    let mut new_adds = Vec::new();
                    let mut new_removes = Vec::new();
                    for tid in &added_traces {
                        if rt.owned_traces.insert(*tid) {
                            new_adds.push(*tid);
                        }
                    }
                    for tid in &removed_traces {
                        if rt.owned_traces.remove(tid) {
                            new_removes.push(*tid);
                        }
                    }
                    let snap = if active_enc && (!new_adds.is_empty() || !new_removes.is_empty()) {
                        Some(rt.owned_traces.clone())
                    } else {
                        None
                    };
                    (new_adds, new_removes, snap)
                } else {
                    (Vec::new(), Vec::new(), None)
                };
            // Crash-safe persistence BEFORE persisting `applied_index.state`!
            // When KMS at-rest encryption is active, rewrite `owned_traces.state` atomically as a
            // single authenticated AEAD envelope so ZERO plaintext trace IDs ever touch disk.
            if let Some(ref full_owned) = full_owned_for_enc {
                persist_owned_traces(
                    &self.persist_dir.join("owned_traces.state"),
                    self.shard_id,
                    full_owned,
                    self.key_ring.as_ref(),
                )?;
            } else if !delta_added.is_empty() || !delta_removed.is_empty() {
                append_owned_traces_delta(
                    &self.persist_dir.join("owned_traces.state"),
                    &delta_added,
                    &delta_removed,
                )?;
            }
            // A committed fence must be durable in `raft_meta.state` before its applied
            // watermark (`TRA-65`). If either write fails, return before publishing the
            // watermark so `applied_index.state` stays put and the next pass retries these
            // entries, and show the failure in `last_apply_error`. A fence above
            // `MAX_RAFT_TERM`, which only an older build could have committed, cannot become a
            // Raft term and is still skipped here so such a log keeps applying.
            if let Some((fence_idx, fence_term)) = max_fence_bump
                && fence_term <= MAX_RAFT_TERM
            {
                let mut rt = self
                    .runtime
                    .lock()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                if let Err(err) = rt.node.observe_higher_term(fence_term) {
                    let message = format!("index={fence_idx} fence term={fence_term}: {err}");
                    self.report_metadata_error(&mut rt, message, halted_err.as_ref());
                    return Err(err);
                }
            }
            if let Err(err) =
                persist_applied_index(&self.persist_dir.join("applied_index.state"), last_idx)
            {
                let mut rt = self
                    .runtime
                    .lock()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                let message = format!("index={last_idx} applied watermark: {err}");
                self.report_metadata_error(&mut rt, message, halted_err.as_ref());
                return Err(err);
            }
            record_applied(last_idx);
            self.record_observed_term(max_effective_term, leader_id, last_idx);
            {
                let mut rt = self
                    .runtime
                    .lock()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                rt.persisted_applied_index = rt.persisted_applied_index.max(last_idx);
                rt.node.last_applied = rt.node.last_applied.max(last_idx);
                for (idx, term) in applied_pairs {
                    rt.applied_terms.insert(idx, term);
                }
                for (idx, app_err) in applied_errors_batch {
                    rt.apply_error_count = rt.apply_error_count.saturating_add(1);
                    rt.applied_errors.insert(idx, app_err);
                }
                for (idx, http_resp) in applied_http_responses_batch {
                    rt.applied_http_responses.insert(idx, http_resp);
                }
                for (idx, replayed) in applied_replays_batch {
                    rt.applied_idemp_replays.insert(idx, replayed);
                }
                rt.in_flight_custom_ops.retain(|_, &mut (idx, _)| idx > last_idx);
                rt.locally_proposed_entries.retain(|&idx, _| idx > last_idx);
                rt.metadata_error_at = None;
                if halted_err.is_none() {
                    rt.last_apply_error = None;
                    rt.apply_halted = false;
                    rt.halted_at_index = None;
                    rt.halted_last_log = None;
                }
                // Bound the per-index applied history, oldest first, but never evict an
                // `ApplyLocalHttpWrite` index whose local proposer has not read its outcome yet
                // (`TRA-15`): otherwise a committed write is reported without its outcome.
                let snapshot_index = rt.node.snapshot_index;
                let rt_state = &mut *rt;
                let pinned = &rt_state.pending_http_readbacks;
                for k in evict_oldest_unpinned(
                    &mut rt_state.applied_terms,
                    8192,
                    pinned,
                    Some(snapshot_index),
                ) {
                    rt_state.applied_errors.remove(&k);
                    rt_state.applied_http_responses.remove(&k);
                    rt_state.applied_idemp_replays.remove(&k);
                }
                evict_oldest_unpinned(&mut rt_state.applied_errors, 8192, pinned, None);
                evict_oldest_unpinned(&mut rt_state.applied_http_responses, 8192, pinned, None);
                evict_oldest_unpinned(&mut rt_state.applied_idemp_replays, 8192, pinned, None);
            }
            self.commit_cv.notify_all();
        }

        if let Some((err_idx, err_term, was_local, err)) = halted_err {
            set_db_shard_apply_halted(&self.db, self.shard_id, true);
            let mut should_count = true;
            let mut should_log = true;
            if let Ok(mut rt) = self.runtime.lock() {
                let same_halted_idx = rt.apply_halted && rt.halted_at_index == Some(err_idx);
                should_count = !same_halted_idx;
                let now = Instant::now();
                should_log = !same_halted_idx
                    || rt
                        .halted_last_log
                        .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(60));
                if should_count {
                    rt.apply_error_count = rt.apply_error_count.saturating_add(1);
                }
                rt.apply_halted = true;
                rt.halted_at_index = Some(err_idx);
                if should_log {
                    rt.halted_last_log = Some(now);
                }
                rt.last_apply_error = Some(format!("index={err_idx} term={err_term}: {err}"));
            }
            if should_count {
                MULTI_RAFT_APPLY_ERRORS_TOTAL.fetch_add(1, Ordering::Relaxed);
            }
            if should_log {
                eprintln!(
                    "[trajectdb][multi-raft][shard={}][node={}] apply halted at index={} term={} (local_proposer={}): {}",
                    self.shard_id, self.node_id, err_idx, err_term, was_local, err
                );
            }
            return Err(err);
        }
        if let Ok(mut rt) = self.runtime.lock() {
            rt.apply_halted = false;
            rt.halted_at_index = None;
            rt.halted_last_log = None;
            rt.last_apply_error = None;
        }
        set_db_shard_apply_halted(&self.db, self.shard_id, false);

        // Release `apply_lock` BEFORE launching background snapshot compaction so Multi-Raft
        // writes NEVER block while hydrating/Zstd-compressing snapshot chunks on disk!
        drop(apply_guard);

        // Auto-compact into a point-in-time snapshot in the background if log exceeds entry OR byte cap!
        const SNAPSHOT_LOG_BYTES_CAP: usize = 128 * 1024 * 1024;
        let should_compact = if self.snapshot_threshold > 0
            && !self.shutdown.load(Ordering::Relaxed)
        {
            self.runtime
                .lock()
                .map(|rt| {
                    let log_bytes: usize = rt.node.log.iter().map(|e| e.command.len()).sum();
                    (rt.node.log.len() >= self.snapshot_threshold
                        || log_bytes >= SNAPSHOT_LOG_BYTES_CAP)
                        && rt.persisted_applied_index > rt.node.snapshot_index
                })
                .unwrap_or(false)
        } else {
            false
        };
        if should_compact && !self.bg_snapshot_running.swap(true, Ordering::AcqRel) {
            let shard_id = self.shard_id;
            let node_id = self.node_id;
            let persist_dir = self.persist_dir.clone();
            let db = self.db.clone();
            let apply_lock = self.apply_lock.clone();
            let runtime = self.runtime.clone();
            let snap_lock = self.snapshot_io_lock.clone();
            let bg_flag = self.bg_snapshot_running.clone();
            let shutdown = self.shutdown.clone();
            let election_timeout_ms = self.election_timeout_ms;
            let key_ring = self.key_ring.clone();
            let spawn_res = std::thread::Builder::new()
                .name(format!("raft-snap-s{shard_id}-n{node_id}"))
                .spawn(move || {
                    struct FlagReset(Arc<AtomicBool>);
                    impl Drop for FlagReset {
                        fn drop(&mut self) {
                            self.0.store(false, Ordering::Release);
                        }
                    }
                    let _reset = FlagReset(bg_flag);
                    // A refusal (for example while a custom table is unavailable, `TRA-40`) or an
                    // I/O error leaves the log uncompacted: log it instead of discarding it.
                    if let Err(e) = compact_snapshot_io(
                        shard_id,
                        node_id,
                        &persist_dir,
                        &db,
                        &apply_lock,
                        &runtime,
                        &snap_lock,
                        &shutdown,
                        election_timeout_ms,
                        key_ring.as_ref(),
                    ) && !shutdown.load(Ordering::Acquire)
                    {
                        log_bg_snapshot_compaction_error(shard_id, node_id, &e);
                    }
                });
            if spawn_res.is_err() {
                self.bg_snapshot_running.store(false, Ordering::Release);
            }
        }

        Ok(total_spans_applied)
    }

    /// Apply a single committed Raft log entry.
    /// Purely input-deterministic errors (`QueryParse`, `PayloadTooLarge`, `Json`, `Codec`, and
    /// non-transient `InvalidArgument`) record `apply_error` so a poison-pill entry cannot brick
    /// the shard. Transient local conditions (locked KMS KeyRing, read-only replica) ALWAYS halt
    /// apply without advancing `applied_index`. Local-state-dependent errors (`NotFound`,
    /// `PermissionDenied`, missing-object `QueryExec`) halt apply on non-proposing replicas
    /// (followers / restarted nodes) so committed writes acked by the leader are NEVER silently
    /// dropped (`TRA-62`).
    fn apply_single_entry(
        &self,
        entry: &RaftLogEntry,
        is_locally_proposed: bool,
    ) -> Result<ApplyEntryOutcome> {
        // Decode failures (unknown op, non-UTF8, malformed JSON, missing fields) are NOT
        // deterministic application errors: halt before advancing `applied_index` so a mixed-version
        // replica resumes cleanly once upgraded (`TRA-325`).
        let (cmd, floor) = MultiRaftCmd::from_log_bytes(&entry.command)?;
        match self.apply_single_entry_inner(cmd, floor, entry, is_locally_proposed) {
            Ok(outcome) => Ok(outcome),
            Err(err) => {
                if let Some(app_err) =
                    AppliedEntryError::from_apply_error(&err, is_locally_proposed)
                {
                    Ok(ApplyEntryOutcome {
                        applied_count: 0,
                        fence_bump: None,
                        added_traces: Vec::new(),
                        removed_trace: None,
                        apply_error: Some(app_err),
                        http_response: None,
                        idempotency_replayed: false,
                    })
                } else {
                    Err(err)
                }
            }
        }
    }

    fn apply_single_entry_inner(
        &self,
        cmd: MultiRaftCmd,
        floor: Option<u64>,
        entry: &RaftLogEntry,
        is_locally_proposed: bool,
    ) -> Result<ApplyEntryOutcome> {
        let _raft_apply_scope = ScopedRaftApplyEntry::enter(self.shard_id, entry.index);
        let _apply = floor.map(ReplicatedApplyGuard::enter);
        match cmd {
            MultiRaftCmd::IngestSpanBatch { spans_json, .. } => {
                let spans = MultiRaftCmd::parse_spans_json(&spans_json)?;
                let count = spans.len();
                let tids: Vec<TraceId> = spans.iter().map(|s| s.trace_id).collect();
                if !spans.is_empty() {
                    // Apply the already authorized, tenant-stamped batch identically on every
                    // replica. A coordinator policy name is not a replica-local SQL identity.
                    self.db.ingest_spans_lww(spans)?;
                }
                Ok(ApplyEntryOutcome {
                    applied_count: count,
                    fence_bump: None,
                    added_traces: tids,
                    removed_trace: None,
                    apply_error: None,
                    http_response: None,
                    idempotency_replayed: false,
                })
            }
            MultiRaftCmd::IngestScoreBatch {
                scores_json,
                caller_role,
                tenant_scope,
                ..
            } => {
                let lww_items = MultiRaftCmd::parse_scores_lww_json(&scores_json)?;
                let mut scores: Vec<EvalScore> = Vec::with_capacity(lww_items.len());
                let mut del_flags: Vec<bool> = Vec::with_capacity(lww_items.len());
                for (sc, is_del) in lww_items {
                    scores.push(sc);
                    del_flags.push(is_del);
                }
                if let Some(ref ts) = tenant_scope
                    && !ts.is_empty()
                {
                    for sc in &mut scores {
                        let existing_ts = sc.tenant_scope();
                        if !existing_ts.is_empty() && existing_ts != *ts {
                            return Err(DbError::PermissionDenied(format!(
                                "cross-tenant Multi-Raft score rejected: tenant '{existing_ts}' != '{ts}'"
                            )));
                        }
                        if existing_ts.is_empty() {
                            sc.set_tenant_scope(ts);
                        }
                        if sc.score_id.is_empty() {
                            sc.score_id = crate::model::eval::derive_deterministic_score_id_scoped(
                                ts,
                                &sc.display_trace_id(),
                                sc.display_span_id().as_deref(),
                                &sc.name,
                                &sc.evaluator_version,
                            );
                        }
                    }
                }
                if let Some(ref role_name) = caller_role {
                    if role_name.trim().is_empty() || !self.db.role_exists(role_name) {
                        return Err(DbError::PermissionDenied(format!(
                            "unknown caller_role '{role_name}' rejected for IngestScoreBatch"
                        )));
                    }
                    self.db
                        .validate_score_write_scope(&mut scores, Some(role_name))?;
                }
                let count = scores.len();
                let tids: Vec<TraceId> = scores.iter().map(|s| s.trace_id).collect();
                if !scores.is_empty() {
                    let items: Vec<(EvalScore, bool)> =
                        scores.into_iter().zip(del_flags).collect();
                    self.db.put_scores_lww(items)?;
                }
                Ok(ApplyEntryOutcome {
                    applied_count: count,
                    fence_bump: None,
                    added_traces: tids,
                    removed_trace: None,
                    apply_error: None,
                    http_response: None,
                    idempotency_replayed: false,
                })
            }
            MultiRaftCmd::ExecuteDdl {
                sql, caller_role, ..
            } => {
                // Fail closed on unknown/empty `caller_role`: NEVER downgrade `Some(unknown)` to
                // superuser `None` (`TRA-14`).
                let effective_role = match caller_role.as_deref() {
                    None => None,
                    Some(r) if r.trim().is_empty() || !self.db.role_exists(r) => {
                        return Err(DbError::PermissionDenied(format!(
                            "unknown caller_role '{r}' rejected for ExecuteDdl"
                        )));
                    }
                    Some(r) => Some(r),
                };
                // Replicated apply: `OPTIMIZE TABLE <span table> FINAL` (including entries already
                // in an older log) runs the ordinary compaction here, never the full LWW
                // reconcile, so it can neither stall every replica at once nor halt apply.
                match self.db.query_as_role_replicated_apply(&sql, effective_role) {
                    Ok(_) => Ok(ApplyEntryOutcome {
                        applied_count: 1,
                        fence_bump: None,
                        added_traces: Vec::new(),
                        removed_trace: None,
                        apply_error: None,
                        http_response: None,
                        idempotency_replayed: false,
                    }),
                    Err(err) if is_idempotent_ddl_replay_applied(&self.db, &sql, &err) => {
                        Ok(ApplyEntryOutcome {
                            applied_count: 0,
                            fence_bump: None,
                            added_traces: Vec::new(),
                            removed_trace: None,
                            apply_error: None,
                            http_response: None,
                            idempotency_replayed: false,
                        })
                    }
                    Err(err) => Err(err),
                }
            }
            MultiRaftCmd::InsertCustomRows {
                table,
                rows_json,
                caller_role,
                op_id,
                ..
            } => {
                let parsed = json::parse(&rows_json)?;
                let arr = parsed.as_array().ok_or_else(|| {
                    DbError::InvalidArgument("rows_json must be a JSON array".into())
                })?;
                let mut rows = Vec::with_capacity(arr.len());
                for item in arr {
                    if let JsonValue::Object(map) = item {
                        rows.push(map.clone());
                    }
                }
                // Fail closed on unknown/empty `caller_role`: NEVER downgrade `Some(unknown)` to
                // superuser `None` (`TRA-14`).
                let effective_role = match caller_role.as_deref() {
                    None => None,
                    Some(r) if r.trim().is_empty() || !self.db.role_exists(r) => {
                        return Err(DbError::PermissionDenied(format!(
                            "unknown caller_role '{r}' rejected for InsertCustomRows"
                        )));
                    }
                    Some(r) => Some(r),
                };
                let (database, table) = crate::query::namespace::split_name(&table, "default");
                // The shared apply wrapper distinguishes a rejected local
                // proposal from a follower missing the expected catalog.
                self.db.custom_tables().check_table_database(table, database)?;
                let (n, replayed) = self.db.insert_custom_rows_as_role_idempotent_in(
                    table,
                    Some(database),
                    rows,
                    effective_role,
                    op_id.as_deref(),
                )?;
                Ok(ApplyEntryOutcome {
                    applied_count: n,
                    fence_bump: None,
                    added_traces: Vec::new(),
                    removed_trace: None,
                    apply_error: None,
                    http_response: None,
                    idempotency_replayed: replayed,
                })
            }
            MultiRaftCmd::DeleteByFilter {
                trace_id, user_id, ..
            } => {
                let mut removed = None;
                if let Some(tid_str) = trace_id {
                    let tid = TraceId::parse_flexible(&tid_str)?;
                    self.db.purge_trace(&tid)?;
                    removed = Some(tid);
                }
                if let Some(uid) = user_id {
                    self.db.delete_user_data(&uid)?;
                }
                Ok(ApplyEntryOutcome {
                    applied_count: 0,
                    fence_bump: None,
                    added_traces: Vec::new(),
                    removed_trace: removed,
                    apply_error: None,
                    http_response: None,
                    idempotency_replayed: false,
                })
            }
            MultiRaftCmd::ApplyLocalHttpWrite {
                method,
                path,
                query,
                body_b64,
                headers,
                principal,
                ..
            } => {
                let Some(rp) = principal else {
                    return Ok(ApplyEntryOutcome {
                        applied_count: 0,
                        fence_bump: None,
                        added_traces: Vec::new(),
                        removed_trace: None,
                        apply_error: Some(AppliedEntryError::PermissionDenied(
                            "ApplyLocalHttpWrite missing leader-verified principal".into(),
                        )),
                        http_response: None,
                        idempotency_replayed: false,
                    });
                };
                let body = if body_b64.is_empty() {
                    Vec::new()
                } else {
                    crate::codec::base64::base64_decode(&body_b64)?
                };
                let local_req = HttpRequest {
                    method,
                    path: path.clone(),
                    query,
                    headers: headers.into_iter().collect(),
                    body,
                };
                let principal_for_apply = rp.into_principal();
                let principal_can_write = principal_for_apply.can_write;
                let principal_is_admin = principal_for_apply.is_admin;
                let principal_is_superuser = principal_for_apply.is_superuser;
                let resp = crate::server::routes::handle_request_with_principal(
                    &self.db,
                    &local_req,
                    principal_for_apply,
                );
                classify_local_http_write_response(
                    &local_req.method,
                    &local_req.path,
                    &resp,
                    (principal_can_write, principal_is_admin, principal_is_superuser),
                    is_locally_proposed,
                )?;
                let added_traces = if (200..300).contains(&resp.status) {
                    extract_trace_ids_from_local_http_write(
                        &local_req.path,
                        &local_req.body,
                        &resp.body,
                    )
                } else {
                    Vec::new()
                };
                let removed = if local_req.method.eq_ignore_ascii_case("DELETE")
                    && (200..300).contains(&resp.status)
                {
                    let segs: Vec<&str> = path.trim_matches('/').split('/').collect();
                    if segs.len() == 4 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "traces"
                    {
                        let (tid, _) = TraceId::parse_lossless(segs[3]);
                        if !tid.is_zero() {
                            Some(tid)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                Ok(ApplyEntryOutcome {
                    applied_count: usize::from((200..300).contains(&resp.status)),
                    fence_bump: None,
                    added_traces,
                    removed_trace: removed,
                    apply_error: None,
                    http_response: Some((resp.status, resp.body)),
                    idempotency_replayed: false,
                })
            }
            MultiRaftCmd::EpochFence { new_term } => Ok(ApplyEntryOutcome {
                applied_count: 0,
                fence_bump: Some(new_term),
                added_traces: Vec::new(),
                removed_trace: None,
                apply_error: None,
                http_response: None,
                idempotency_replayed: false,
            }),
            MultiRaftCmd::Noop => Ok(ApplyEntryOutcome {
                applied_count: 0,
                fence_bump: None,
                added_traces: Vec::new(),
                removed_trace: None,
                apply_error: None,
                http_response: None,
                idempotency_replayed: false,
            }),
        }
    }

    /// Force an immediate point-in-time snapshot compaction at `last_applied_index` (tests & ops).
    pub fn force_compact_snapshot(&self) -> Result<u64> {
        // First drain any pending committed entries so snapshot captures latest committed state
        let _ = self.apply_committed()?;
        compact_snapshot_io(
            self.shard_id,
            self.node_id,
            &self.persist_dir,
            &self.db,
            &self.apply_lock,
            &self.runtime,
            &self.snapshot_io_lock,
            &self.shutdown,
            self.election_timeout_ms,
            self.key_ring.as_ref(),
        )
    }

    /// Resolve an omitted dataset version and enforce strict dataset name / duplicate-version
    /// rules on the leader inside `self.runtime` right before `rt.node.propose(...)` so every
    /// replica applies the exact same snapshot version and concurrent unapplied proposals on a
    /// multi-node Raft shard allocate monotonic versions while committed legacy entries replay
    /// compatibly during rolling upgrades.
    fn normalize_dataset_http_command(
        &self,
        cmd: &mut MultiRaftCmd,
        rt: &ShardRaftRuntime,
    ) -> Result<()> {
        let MultiRaftCmd::ApplyLocalHttpWrite {
            method,
            path,
            body_b64,
            ..
        } = cmd
        else {
            return Ok(());
        };
        if !method.eq_ignore_ascii_case("POST") || body_b64.is_empty() {
            return Ok(());
        }
        if path == "/api/v1/datasets/promote" {
            let raw = crate::codec::base64::base64_decode(body_b64)?;
            let value = json::parse(
                std::str::from_utf8(&raw).map_err(|e| DbError::Json(e.to_string()))?,
            )?;
            let name = value
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("golden");
            crate::DatasetSnapshot::validate_name(name)?;
            // Each replica would run a trace selector against its own spans, and replicas
            // apply promotes without one, so a replicated promote must list its trace ids.
            if ["filter", "where", "query"]
                .iter()
                .any(|k| value.get(k).and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty()))
            {
                return Err(DbError::InvalidArgument(
                    "a replicated dataset promote must list 'trace_ids'; trace selectors ('filter', 'where', 'query') are not replicated"
                        .into(),
                ));
            }
            return Ok(());
        }
        if path != "/api/v1/datasets" {
            return Ok(());
        }
        let raw = crate::codec::base64::base64_decode(body_b64)?;
        let value =
            json::parse(std::str::from_utf8(&raw).map_err(|e| DbError::Json(e.to_string()))?)?;
        let snapshot = crate::DatasetSnapshot::from_json_strict(&value)?;
        let mut latest_version = self.db.get_dataset(&snapshot.name, None)?.map(|s| s.version);
        let mut pending_versions: HashSet<u32> = HashSet::new();
        let record_pending_promote =
            |pending_versions: &mut HashSet<u32>, latest_version: &mut Option<u32>| -> Result<()> {
                let next_pending = latest_version
                    .unwrap_or(0)
                    .checked_add(1)
                    .ok_or_else(|| DbError::Conflict("dataset version limit reached".into()))?;
                pending_versions.insert(next_pending);
                *latest_version = Some(next_pending);
                Ok(())
            };
        for entry in rt
            .node
            .log
            .iter()
            .filter(|e| e.index > rt.node.last_applied)
        {
            match MultiRaftCmd::from_bytes(&entry.command) {
                Ok(MultiRaftCmd::ExecuteDdl { sql, .. }) => {
                    for _ in 0..count_sql_promotes_for_dataset(&sql, &snapshot.name) {
                        record_pending_promote(&mut pending_versions, &mut latest_version)?;
                    }
                }
                Ok(MultiRaftCmd::ApplyLocalHttpWrite {
                    path: pending_path,
                    query: pending_query,
                    body_b64: pending_body_b64,
                    ..
                }) => {
                    if pending_path == "/api/v1/datasets" && !pending_body_b64.is_empty() {
                        if let Ok(pending_raw) =
                            crate::codec::base64::base64_decode(&pending_body_b64)
                            && let Ok(pending_str) = std::str::from_utf8(&pending_raw)
                            && let Ok(pending_val) = json::parse(pending_str)
                            && let Ok(pending_snap) =
                                crate::DatasetSnapshot::from_json_raft_replay(&pending_val)
                            && pending_snap.name == snapshot.name
                        {
                            pending_versions.insert(pending_snap.version);
                            if pending_snap.version > 0 {
                                latest_version = Some(
                                    latest_version.map_or(pending_snap.version, |cur| {
                                        cur.max(pending_snap.version)
                                    }),
                                );
                            }
                        }
                    } else if pending_path == "/api/v1/datasets/promote"
                        && !pending_body_b64.is_empty()
                        && let Ok(pending_raw) =
                            crate::codec::base64::base64_decode(&pending_body_b64)
                        && let Ok(pending_str) = std::str::from_utf8(&pending_raw)
                        && let Ok(pending_val) = json::parse(pending_str)
                    {
                        // Match handler default name ("golden") when omitted so an unnamed pending
                        // promote is always accounted for before allocating the next version.
                        let target_name = pending_val
                            .get("name")
                            .or_else(|| pending_val.get("dataset_name"))
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("golden");
                        if target_name == snapshot.name {
                            record_pending_promote(&mut pending_versions, &mut latest_version)?;
                        }
                    } else if pending_path == "/api/v1/admin/migrations/record"
                        && !pending_body_b64.is_empty()
                        && let Ok(pending_raw) =
                            crate::codec::base64::base64_decode(&pending_body_b64)
                        && let Ok(pending_str) = std::str::from_utf8(&pending_raw)
                        && let Ok(pending_val) = json::parse(pending_str)
                    {
                        if let Some(stmts) =
                            pending_val.get("statements").and_then(|x| x.as_array())
                        {
                            for s in stmts {
                                if let Some(sql) = s.as_str() {
                                    for _ in 0..count_sql_promotes_for_dataset(sql, &snapshot.name)
                                    {
                                        record_pending_promote(&mut pending_versions, &mut latest_version)?;
                                    }
                                }
                            }
                        } else if let Some(sql) = pending_val.get("sql").and_then(|x| x.as_str()) {
                            for _ in 0..count_sql_promotes_for_dataset(sql, &snapshot.name) {
                                record_pending_promote(&mut pending_versions, &mut latest_version)?;
                            }
                        }
                    } else if pending_path == "/api/v1/query" || pending_path == "/" {
                        let sql_text = if pending_path == "/api/v1/query" {
                            crate::codec::base64::base64_decode(&pending_body_b64)
                                .ok()
                                .and_then(|raw| String::from_utf8(raw).ok())
                                .map(|s| match json::parse(&s) {
                                    Ok(v) => v
                                        .get("query")
                                        .or_else(|| v.get("sql"))
                                        .and_then(|x| x.as_str())
                                        .unwrap_or("")
                                        .to_string(),
                                    Err(_) => s,
                                })
                                .unwrap_or_default()
                        } else {
                            let q_part =
                                crate::server::routes::parse_query_param(&pending_query, "query");
                            let b_part = crate::codec::base64::base64_decode(&pending_body_b64)
                                .ok()
                                .and_then(|raw| String::from_utf8(raw).ok())
                                .unwrap_or_default();
                            match q_part {
                                Some(q) if b_part.trim().is_empty() => q,
                                Some(q) => format!("{q}\n{b_part}"),
                                None => b_part,
                            }
                        };
                        for _ in 0..count_sql_promotes_for_dataset(&sql_text, &snapshot.name) {
                            record_pending_promote(&mut pending_versions, &mut latest_version)?;
                        }
                    }
                }
                _ => {}
            }
        }
        let mut fields = match value {
            JsonValue::Object(fields) => fields,
            _ => {
                return Err(DbError::InvalidArgument(
                    "dataset body must be an object".into(),
                ));
            }
        };
        if snapshot.version != 0 {
            if pending_versions.contains(&snapshot.version)
                || self
                    .db
                    .get_dataset(&snapshot.name, Some(snapshot.version))?
                    .is_some()
            {
                return Err(DbError::Conflict(format!(
                    "dataset '{}' version {} already exists",
                    snapshot.name, snapshot.version
                )));
            }
            fields.insert("_tdb_raft_strict_version".into(), JsonValue::Bool(true));
            *body_b64 = crate::codec::base64::base64_encode(
                JsonValue::Object(fields).to_canonical_string().as_bytes(),
            );
            return Ok(());
        }
        let parent_version = latest_version;
        let version = parent_version
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| DbError::Conflict("dataset version limit reached".into()))?;
        fields.insert("version".into(), JsonValue::Int(version as i64));
        if let Some(parent) = parent_version {
            fields.insert("parent_version".into(), JsonValue::Int(parent as i64));
        }
        fields.insert("_tdb_raft_strict_version".into(), JsonValue::Bool(true));
        *body_b64 = crate::codec::base64::base64_encode(
            JsonValue::Object(fields).to_canonical_string().as_bytes(),
        );
        Ok(())
    }

    /// Pre-authorize an `ApplyLocalHttpWrite` request on the leader BEFORE appending it
    /// to the Raft log so unauthorized callers (e.g. read-only keys calling
    /// `DELETE /api/v1/traces/<id>`, `/api/v1/datasets`, `/api/v1/query`, or admin routes)
    /// are rejected immediately without entering consensus.
    fn pre_authorize_local_http_write(
        &self,
        req: &HttpRequest,
        principal: &crate::engine::AuthenticatedPrincipal,
    ) -> Result<()> {
        let method = req.method.as_str();
        let path = req.path.trim_end_matches('/');

        let is_security_read_proof = (method == "GET" && path == "/api/v1/security/attestation-key")
            || (method == "POST"
                && matches!(
                    path,
                    "/api/v1/security/prove/trace" | "/api/v1/security/verify-proof"
                ));
        if path.starts_with("/api/v1/security/")
            && !is_security_read_proof
            && !principal.is_superuser
        {
            return Err(DbError::PermissionDenied(
                "forbidden: superuser privilege required".into(),
            ));
        }

        if (path.starts_with("/api/v1/admin/")
            || path == "/api/v1/replication/wal"
            || path.starts_with("/api/v1/audit/")
            || path.starts_with("/api/v1/internal/shard/"))
            && !principal.is_admin
        {
            return Err(DbError::PermissionDenied(
                "forbidden: admin/superuser privilege required".into(),
            ));
        }

        let req_read_only = req.headers.get("x-trajectdb-read-only").is_some_and(|v| {
            matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
        });
        let is_safe_method = matches!(method, "GET" | "HEAD" | "OPTIONS");
        let is_sql_post = method == "POST"
            && matches!(
                req.path.as_str(),
                "/" | "/api/v1/query"
                    | "/api/v1/export/parquet"
                    | "/api/v1/flight/query"
                    | "/api/v1/arrow/query"
                    | "/api/v1/internal/shuffle"
            );
        if req_read_only && !is_safe_method && !is_sql_post {
            return Err(DbError::PermissionDenied(
                "read-only request: mutating HTTP endpoints are not permitted".into(),
            ));
        }

        if self.db.is_read_only() && !is_safe_method && !is_sql_post {
            return Err(DbError::PermissionDenied(
                "read-only replica: writes are not permitted".into(),
            ));
        }

        let trimmed = req
            .path
            .strip_prefix('/')
            .unwrap_or(req.path.as_str())
            .trim_end_matches('/');
        let segs: Vec<&str> = if trimmed.is_empty() {
            Vec::new()
        } else {
            trimmed.split('/').collect()
        };

        // DELETE /api/v1/traces/<id>: enforce write + trace-purge RBAC and tenant RLS ownership!
        if method == "DELETE"
            && segs.len() == 4
            && segs[0] == "api"
            && segs[1] == "v1"
            && segs[2] == "traces"
        {
            let affected = [
                "spans",
                "scores",
                "memories",
                "media_assets",
                "computer_actions",
                "voice_sessions",
                "voice_turns",
                "media_tracks",
            ];
            if !principal.can_write
                || !self
                    .db
                    .role_can_write(principal.resolved_role.as_deref(), &affected)
            {
                return Err(DbError::PermissionDenied(
                    "forbidden: role lacks trace purge privileges".into(),
                ));
            }
            let raw_id = crate::server::routes::url_decode_path_segment(segs[3]);
            let (tid, _) = TraceId::parse_lossless(&raw_id);
            if tid.is_zero() {
                return Err(DbError::InvalidArgument("invalid trace_id".into()));
            }
            if !principal.is_admin {
                let mut preds: Vec<(String, String)> = Vec::new();
                let mut seen = HashSet::new();
                if let Some(role_name) = principal.resolved_role.as_deref() {
                    let guard = self
                        .db
                        .inner
                        .read()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    for p in guard.eval_lsm.all_policies()? {
                        if p.role_name.eq_ignore_ascii_case(role_name)
                            && (p.table_name == "*"
                                || p.table_name.eq_ignore_ascii_case("spans")
                                || matches!(
                                    p.table_name.as_str(),
                                    "spans" | "observations" | "traces"
                                ))
                        {
                            let col = p.filter_column.trim().to_ascii_lowercase();
                            let val = p.filter_value.trim().to_string();
                            if !col.is_empty()
                                && !val.is_empty()
                                && seen.insert((col.clone(), val.clone()))
                            {
                                preds.push((col, val));
                            }
                        }
                    }
                }
                if preds.is_empty() {
                    for raw in &principal.tenant_scopes {
                        if let Some(body) = raw.strip_prefix("rls:") {
                            for pred in body.split('&') {
                                if let Some((col, val)) = pred.split_once('=') {
                                    let c = col.trim().to_ascii_lowercase();
                                    let v = val.trim().to_string();
                                    if !c.is_empty()
                                        && !v.is_empty()
                                        && seen.insert((c.clone(), v.clone()))
                                    {
                                        preds.push((c, v));
                                    }
                                }
                            }
                        }
                    }
                }
                if preds.is_empty() {
                    return Err(DbError::PermissionDenied(
                        "forbidden: DELETE /api/v1/traces requires admin role or tenant-scoped RLS ownership".into(),
                    ));
                }
                let tid_hex = tid.to_hex();
                for (col, expected) in &preds {
                    if col == "trace_id" && !tid_hex.eq_ignore_ascii_case(expected) {
                        return Err(DbError::PermissionDenied(format!(
                            "cross-tenant write to 'spans' rejected: trace_id '{tid_hex}' violates policy 'trace_id={expected}'"
                        )));
                    }
                }
                let spans = self.db.get_trace_spans(&tid)?;
                let attr_eq = |attrs: &BTreeMap<String, JsonValue>, key: &str, expected: &str| {
                    attrs.iter().any(|(k, v)| {
                        k.eq_ignore_ascii_case(key)
                            && match v {
                                JsonValue::String(s) => s.trim() == expected,
                                JsonValue::Int(i) => i.to_string() == expected,
                                _ => false,
                            }
                    })
                };
                if !spans.is_empty()
                    && !spans.iter().all(|sp| {
                        preds.iter().all(|(col, expected)| match col.as_str() {
                            "project_id" => {
                                attr_eq(&sp.attributes, "project_id", expected)
                                    || attr_eq(&sp.attributes, "project.id", expected)
                                    || attr_eq(&sp.attributes, "fi.project_id", expected)
                            }
                            "user_id" => {
                                sp.user_id == *expected
                                    || attr_eq(&sp.attributes, "user_id", expected)
                            }
                            "agent_name" => {
                                sp.agent_name == *expected
                                    || attr_eq(&sp.attributes, "agent_name", expected)
                            }
                            "session_id" | "trace_session_id" => {
                                sp.session_id == *expected
                                    || attr_eq(&sp.attributes, "session_id", expected)
                                    || attr_eq(&sp.attributes, "trace_session_id", expected)
                            }
                            "conversation_id" => {
                                sp.conversation_id == *expected
                                    || attr_eq(&sp.attributes, "conversation_id", expected)
                            }
                            "experiment_id" => {
                                sp.experiment_id == *expected
                                    || attr_eq(&sp.attributes, "experiment_id", expected)
                            }
                            "dataset_item_id" => {
                                sp.dataset_item_id == *expected
                                    || attr_eq(&sp.attributes, "dataset_item_id", expected)
                            }
                            "generation_id" => {
                                sp.generation_id == *expected
                                    || attr_eq(&sp.attributes, "generation_id", expected)
                            }
                            "rollout_group_id" => {
                                sp.rollout_group_id == *expected
                                    || attr_eq(&sp.attributes, "rollout_group_id", expected)
                            }
                            "embodiment_id" => {
                                sp.embodiment_id == *expected
                                    || attr_eq(&sp.attributes, "embodiment_id", expected)
                            }
                            "model" => {
                                sp.model == *expected || attr_eq(&sp.attributes, "model", expected)
                            }
                            "provider" => {
                                sp.provider == *expected
                                    || attr_eq(&sp.attributes, "provider", expected)
                            }
                            "name" => {
                                sp.name == *expected || attr_eq(&sp.attributes, "name", expected)
                            }
                            "trace_id" => {
                                sp.trace_id.to_hex().eq_ignore_ascii_case(expected)
                                    || sp.display_trace_id().eq_ignore_ascii_case(expected)
                            }
                            other => attr_eq(&sp.attributes, other, expected),
                        })
                    })
                {
                    return Err(DbError::PermissionDenied(format!(
                        "cross-tenant write to 'spans' rejected: trace '{tid_hex}' belongs to another tenant"
                    )));
                }
            }
            return Ok(());
        }

        // Non-admin role REST endpoint RBAC gate (mirrors routes.rs).
        let is_clickhouse_sql = req.path == "/"
            && (method == "POST"
                || (method == "GET"
                    && crate::server::routes::parse_query_param(&req.query, "query").is_some()));
        if principal.resolved_role.is_some() && !principal.is_admin {
            let is_sql_or_allowed_read = is_clickhouse_sql
                || path == "/api/v1/query"
                || path == "/api/v1/export/parquet"
                || path == "/api/v1/flight/query"
                || path == "/v1/config"
                || path == "/v1/namespaces"
                || path.starts_with("/v1/namespaces/")
                || (method == "POST" && path == "/api/v1/internal/shuffle");
            let is_ingest_write = (method == "POST"
                && (matches!(
                    path,
                    "/v1/traces"
                        | "/api/v1/spans"
                        | "/api/v1/spans/batch"
                        | "/api/v1/scores"
                        | "/api/v1/annotations"
                        | "/api/v1/memories"
                        | "/api/v1/blobs"
                        | "/api/v1/media"
                        | "/api/v1/media/image"
                        | "/api/v1/computer-use"
                        | "/api/v1/voice/sessions"
                        | "/api/v1/voice/turns"
                        | "/api/v1/robotics/frames"
                        | "/api/v1/robotics/plans"
                        | "/api/v1/robotics/mcap"
                        | "/api/v1/robotics/video/ingest"
                        | "/api/v1/robotics/spatial/ingest"
                        | "/api/v1/training/per/priorities"
                        | "/api/v1/rl/signals"
                        | "/api/v1/edge/sync"
                        | "/api/v1/compaction/record"
                        | "/api/v1/branches"
                        | "/api/v1/branches/merge"
                        | "/api/v1/streaming/rollups"
                ) || path.starts_with("/api/v1/media/tracks")
                    || (path.starts_with("/api/v1/branches/") && path.ends_with("/spans"))
                    || (path.starts_with("/api/v1/dictionaries/") && path.ends_with("/rows"))
                    || path.starts_with("/api/v1/iceberg/v1/namespaces/")))
                || (method == "DELETE"
                    && (path.starts_with("/api/v1/traces/")
                        || path.starts_with("/api/v1/iceberg/v1/namespaces/")
                        || (path.starts_with("/api/v1/streaming/rollups/")
                            && !path.ends_with("/query"))));
            if is_ingest_write {
                if !principal.can_write {
                    return Err(DbError::PermissionDenied(
                        "forbidden: role lacks write privileges".into(),
                    ));
                }
            } else if !is_sql_or_allowed_read
                && (path.starts_with("/api/") || path.starts_with("/v1/"))
            {
                return Err(DbError::PermissionDenied(
                    "forbidden: tenant-scoped roles must query via RLS-enforced SQL/Parquet endpoints".into(),
                ));
            }
        }

        // Upload & dictionary write privileges.
        if method == "POST"
            && matches!(path, "/api/v1/blobs" | "/api/v1/media/image")
            && (!principal.can_write
                || !self
                    .db
                    .role_can_upload(principal.resolved_role.as_deref(), "blobs"))
        {
            return Err(DbError::PermissionDenied(
                "forbidden: role lacks write access to blobs".into(),
            ));
        }
        if method == "POST"
            && path == "/api/v1/media"
            && (!principal.can_write
                || !self
                    .db
                    .role_can_upload(principal.resolved_role.as_deref(), "media_assets"))
        {
            return Err(DbError::PermissionDenied(
                "forbidden: role lacks write access to media_assets".into(),
            ));
        }
        if method == "POST"
            && path.starts_with("/api/v1/dictionaries/")
            && path.ends_with("/rows")
            && !principal.can_write
        {
            return Err(DbError::PermissionDenied(
                "forbidden: role lacks write privileges".into(),
            ));
        }

        // SQL endpoints (`/api/v1/query` and ClickHouse `POST /`): pre-authorize SQL privileges,
        // database/object existence, and cross-owner DDL access BEFORE proposing to Raft so
        // missing databases/tables/columns or cross-owner DDL are rejected on the leader instead
        // of entering the Raft log and halting followers.
        if (method == "POST" && path == "/api/v1/query") || is_clickhouse_sql {
            let sql_text = if path == "/api/v1/query" {
                std::str::from_utf8(&req.body)
                    .ok()
                    .map(|s| match json::parse(s) {
                        Ok(v) => v
                            .get("query")
                            .or_else(|| v.get("sql"))
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string(),
                        Err(_) => s.trim().to_string(),
                    })
                    .unwrap_or_default()
            } else {
                let qp = crate::server::routes::parse_query_param(&req.query, "query");
                let body_txt = std::str::from_utf8(&req.body).unwrap_or("").trim();
                match qp {
                    Some(q) if body_txt.is_empty() => q,
                    Some(q) => format!("{q}\n{body_txt}"),
                    None => body_txt.to_string(),
                }
            };
            let trimmed_sql = sql_text.trim();
            // Pre-check explicit `X-ClickHouse-Database` / `?database=` before proposing so an
            // unknown database returns 404 on the leader without entering consensus.
            let explicit_db = req
                .headers
                .get("x-clickhouse-database")
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .or_else(|| {
                    req.query.split('&').find_map(|pair| {
                        let (k, v) = pair.split_once('=')?;
                        if k.eq_ignore_ascii_case("database") {
                            let dec = crate::server::routes::url_decode(v);
                            let t = dec.trim().to_string();
                            if t.is_empty() { None } else { Some(t) }
                        } else {
                            None
                        }
                    })
                });
            if let Some(ref db_name) = explicit_db {
                let low_sql = trimmed_sql.to_ascii_lowercase();
                let is_db_ddl = low_sql.starts_with("create database")
                    || low_sql.starts_with("drop database");
                if !db_name.eq_ignore_ascii_case("default")
                    && !db_name.eq_ignore_ascii_case("system")
                    && !is_db_ddl
                    && !self
                        .db
                        .list_databases()
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(db_name))
                {
                    return Err(DbError::NotFound(format!(
                        "Database '{db_name}' does not exist"
                    )));
                }
            }
            if !trimmed_sql.is_empty() {
                let dialect = if is_clickhouse_sql
                    || req
                        .headers
                        .get("x-trajectdb-sql-dialect")
                        .is_some_and(|v| v.trim().eq_ignore_ascii_case("clickhouse"))
                {
                    crate::query::lexer::SqlDialect::ClickHouse
                } else {
                    crate::query::lexer::SqlDialect::Standard
                };
                if let Ok(stmt) =
                    crate::query::parser::parse_query_with_dialect(trimmed_sql, dialect)
                {
                    if !crate::query::executor::is_read_only_sql_stmt(&stmt) {
                        if req_read_only {
                            return Err(DbError::PermissionDenied(
                                "read-only request: mutating SQL statements are not permitted"
                                    .into(),
                            ));
                        }
                        if !principal.can_write {
                            return Err(DbError::PermissionDenied(
                                "forbidden: role lacks write privileges".into(),
                            ));
                        }
                    }
                    crate::query::executor::pre_check_ddl_authorization(
                        &self.db,
                        &stmt,
                        principal.resolved_role.as_deref(),
                    )?;
                    let principal_tenant = principal
                        .tenant_scopes
                        .iter()
                        .find(|s| !s.starts_with("rls:") && !s.is_empty())
                        .map(String::as_str);
                    self.pre_check_leader_sql_objects(
                        &stmt,
                        principal.resolved_role.as_deref(),
                        Some(principal.is_admin || principal.is_superuser),
                        principal_tenant,
                        explicit_db.as_deref(),
                    )?;
                } else if !principal.can_write
                    && !crate::query::executor::is_read_only_sql_allow_parse_err(trimmed_sql)
                {
                    return Err(DbError::PermissionDenied(
                        "forbidden: role lacks write privileges".into(),
                    ));
                }
            }
            // ClickHouse `POST /` inserts: reject a table that is missing on this leader before
            // proposing (`TRA-62`), so a leader missing the table never records the error while
            // followers that have it apply the rows.
            // The check runs only once this leader has applied its own term's no-op, so its
            // catalog reflects every acknowledged DDL; otherwise apply stays authoritative.
            if is_clickhouse_sql
                && method == "POST"
                && self.wait_leader_state_machine_caught_up(Duration::from_millis(500))
            {
                crate::server::routes::precheck_clickhouse_http_insert_target(&self.db, req)?;
            }
            return Ok(());
        }

        // Any remaining mutating REST method/path requires `can_write`.
        if matches!(method, "DELETE" | "PUT" | "PATCH") && !principal.can_write {
            return Err(DbError::PermissionDenied(
                "forbidden: role lacks write privileges".into(),
            ));
        }
        if method == "POST"
            && !principal.can_write
            && matches!(
                path,
                "/v1/traces"
                    | "/api/v1/spans"
                    | "/api/v1/spans/batch"
                    | "/api/v1/scores"
                    | "/api/v1/annotations"
                    | "/api/v1/memories"
                    | "/api/v1/datasets"
                    | "/api/v1/datasets/promote"
                    | "/api/v1/experiments"
                    | "/api/v1/rl/generations"
                    | "/api/v1/rl/signals"
                    | "/api/v1/branches"
                    | "/api/v1/branches/merge"
                    | "/api/v1/branches/drop"
                    | "/api/v1/alerts"
                    | "/api/v1/alerts/drop"
                    | "/api/v1/edge/sync"
                    | "/api/v1/compaction/record"
                    | "/api/v1/streaming/rollups"
                    | "/api/v1/streaming/sources"
                    | "/api/v1/streaming/cdc-sinks"
                    | "/api/v1/cluster/geo/policies"
                    | "/api/v1/lake/external-tables"
                    | "/api/v1/computer-use"
                    | "/api/v1/voice/sessions"
                    | "/api/v1/voice/turns"
            )
        {
            return Err(DbError::PermissionDenied(
                "forbidden: role lacks write privileges".into(),
            ));
        }

        Ok(())
    }

    /// Wait up to `timeout` until this node is leader and has applied the no-op of its own term,
    /// so every entry committed in earlier terms is applied and its local catalog reflects every
    /// DDL a client was acknowledged for. (A DDL of the current term is acknowledged only after
    /// this leader applies it.) Returns `false` when that does not happen in time; leader
    /// pre-checks that read the local catalog are then skipped and apply decides (`TRA-62`).
    /// In steady state the no-op is long applied and this returns at once.
    fn wait_leader_state_machine_caught_up(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let Ok(mut rt) = self.runtime.lock() else {
            return false;
        };
        loop {
            if rt.node.role != RaftRole::Leader || rt.leader_noop_index == u64::MAX {
                return false;
            }
            if rt.persisted_applied_index >= rt.leader_noop_index {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            rt = match self.commit_cv.wait_timeout(rt, deadline - now) {
                Ok((guard, _)) => guard,
                Err(_) => return false,
            };
        }
    }

    /// Pre-check object ownership (`DROP`/`ALTER`/`TRUNCATE`/`RENAME`) and missing target
    /// table/column existence on the leader BEFORE appending a SQL write/DDL to the Raft log.
    fn pre_check_leader_sql_objects(
        &self,
        stmt: &crate::query::ast::Statement,
        active_role: Option<&str>,
        principal_is_admin: Option<bool>,
        principal_tenant: Option<&str>,
        active_database: Option<&str>,
    ) -> Result<()> {
        use crate::query::ast::{AlterTableAction, Statement};
        let (is_admin, tenant_scope) = match (principal_is_admin, active_role) {
            (Some(true), _) | (None, None) => (true, None),
            (adm_opt, Some(rn)) => {
                let guard = self
                    .db
                    .inner
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                let is_adm = adm_opt.unwrap_or(false)
                    || guard
                        .get_role_effective(rn)?
                        .is_some_and(|r| r.is_superuser || r.can_admin);
                let t_scope = if is_adm {
                    None
                } else if let Some(t) = principal_tenant {
                    Some(t.to_string())
                } else {
                    guard.eval_lsm.all_policies()?.into_iter().find_map(|p| {
                        if p.role_name.eq_ignore_ascii_case(rn)
                            && matches!(
                                p.filter_column.trim().to_ascii_lowercase().as_str(),
                                "tenant_id" | "project_id"
                            )
                            && !p.filter_value.trim().is_empty()
                        {
                            Some(p.filter_value.trim().to_string())
                        } else {
                            None
                        }
                    })
                };
                (is_adm, t_scope)
            }
            (Some(false), None) => (false, principal_tenant.map(str::to_string)),
        };

        let is_known_builtin_or_non_custom = |name: &str| -> Result<bool> {
            let low = name.trim().to_ascii_lowercase();
            if crate::storage::custom_tables::is_reserved_table_name(&low)
                || matches!(
                    low.as_str(),
                    "memories"
                        | "datasets"
                        | "media_assets"
                        | "media_tracks"
                        | "media_chunks"
                        | "computer_actions"
                        | "voice_sessions"
                        | "voice_turns"
                        | "sensor_frames"
                        | "plan_graphs"
                        | "rl_signals"
                        | "checkpoints"
                        | "generations"
                        | "dictionaries"
                        | "alerts"
                        | "branches"
                        | "rollups"
                )
            {
                return Ok(true);
            }
            if self.db.mv_catalog().get_mv(name)?.is_some() {
                return Ok(true);
            }
            let guard = self
                .db
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            Ok(guard.eval_lsm.get_materialized_view(&low)?.is_some()
                || guard.eval_lsm.get_user_table(&low)?.is_some())
        };

        match stmt {
            Statement::AlterTable {
                database,
                table,
                actions,
            } => {
                let eff_db = database
                    .as_deref()
                    .or(active_database)
                    .unwrap_or("default");
                if let Ok(schema) = self.db.custom_tables().describe_table(table) {
                    self.db.custom_tables().check_table_database(table, eff_db)?;
                    schema.check_owner_access(active_role, is_admin, tenant_scope.as_deref())?;
                    for act in actions {
                        match act {
                            AlterTableAction::DropColumn {
                                if_exists: false,
                                name,
                            }
                            | AlterTableAction::ClearColumn {
                                if_exists: false,
                                name,
                            }
                            | AlterTableAction::ModifyColumn {
                                if_exists: false,
                                name,
                                ..
                            }
                            | AlterTableAction::RenameColumn {
                                if_exists: false,
                                old_name: name,
                                ..
                            } if !schema
                                .columns
                                .iter()
                                .any(|c| c.name.eq_ignore_ascii_case(name)) =>
                            {
                                return Err(DbError::NotFound(format!(
                                    "column '{name}' does not exist in table '{table}'"
                                )));
                            }
                            _ => {}
                        }
                    }
                } else if !is_known_builtin_or_non_custom(table)? {
                    return Err(DbError::NotFound(format!(
                        "table '{table}' does not exist"
                    )));
                }
            }
            Statement::DropTable {
                database,
                name,
                if_exists,
            } => {
                let eff_db = database
                    .as_deref()
                    .or(active_database)
                    .unwrap_or("default");
                if let Ok(schema) = self.db.custom_tables().describe_table(name) {
                    match self.db.custom_tables().check_table_database(name, eff_db) {
                        Ok(()) => {
                            schema.check_owner_access(
                                active_role,
                                is_admin,
                                tenant_scope.as_deref(),
                            )?;
                        }
                        Err(DbError::NotFound(_)) if *if_exists => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            Statement::TruncateTable {
                database,
                name,
                if_exists,
            } => {
                let eff_db = database
                    .as_deref()
                    .or(active_database)
                    .unwrap_or("default");
                if let Ok(schema) = self.db.custom_tables().describe_table(name) {
                    match self.db.custom_tables().check_table_database(name, eff_db) {
                        Ok(()) => {
                            schema.check_owner_access(
                                active_role,
                                is_admin,
                                tenant_scope.as_deref(),
                            )?;
                        }
                        Err(DbError::NotFound(_)) if *if_exists => {}
                        Err(e) => return Err(e),
                    }
                } else if !*if_exists && !is_known_builtin_or_non_custom(name)? {
                    return Err(DbError::NotFound(format!(
                        "table '{name}' does not exist"
                    )));
                }
            }
            Statement::RenameTable {
                old_database,
                old_name,
                ..
            } => {
                let eff_db = old_database
                    .as_deref()
                    .or(active_database)
                    .unwrap_or("default");
                if let Ok(schema) = self.db.custom_tables().describe_table(old_name) {
                    self.db
                        .custom_tables()
                        .check_table_database(old_name, eff_db)?;
                    schema.check_owner_access(active_role, is_admin, tenant_scope.as_deref())?;
                } else if !is_known_builtin_or_non_custom(old_name)? {
                    return Err(DbError::NotFound(format!(
                        "table '{old_name}' does not exist"
                    )));
                }
            }
            Statement::DeleteFrom {
                database, table, ..
            }
            | Statement::UpdateTable {
                database, table, ..
            }
            | Statement::InsertInto {
                database, table, ..
            } => {
                let eff_db = database
                    .as_deref()
                    .or(active_database)
                    .unwrap_or("default");
                if self.db.custom_tables().resolve_table_name(table).is_some() {
                    self.db.custom_tables().check_table_database(table, eff_db)?;
                } else if !is_known_builtin_or_non_custom(table)? {
                    return Err(DbError::NotFound(format!(
                        "table '{table}' does not exist"
                    )));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Reject a proposal whose fencing `term` is stale. A stale caller alone does not retire a
    /// healthy leader, but if this leader's own term has also been superseded it steps down here,
    /// even though the proposal returns early (`TRA-65`).
    fn check_proposal_fence(&self, term: u64) -> Result<()> {
        if let Err(err) = self.validate_fencing_term(term, None) {
            let mut rt = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if rt.node.role == RaftRole::Leader
                && self
                    .validate_fencing_term(rt.node.current_term, Some(self.node_id))
                    .is_err()
            {
                rt.node.step_down_quorum_lost();
                rt.cancel_pre_vote();
                self.commit_cv.notify_all();
            }
            return Err(err);
        }
        Ok(())
    }

    /// Locally append a command on the Leader (returns `Ok(Err(NotLeader))` on non-leaders,
    /// or `Err("stale leader fencing token rejected")` if fenced!).
    pub fn propose_cmd_local(
        &self,
        mut cmd: MultiRaftCmd,
        expected_fencing_term: Option<u64>,
    ) -> Result<std::result::Result<(u64, u64, usize), NotLeader>> {
        // Hard-reject stale explicit fencing token EVEN on followers!
        if let Some(ft) = expected_fencing_term {
            self.check_proposal_fence(ft)?;
        }
        if let MultiRaftCmd::EpochFence { new_term } = cmd {
            self.check_proposal_fence(new_term)?;
            // A committed `EpochFence` raises the term on every replica when it applies
            // (`fence_bump` -> `observe_higher_term`), so bound `new_term` here, before the log,
            // by the same `MAX_RAFT_TERM` and single-RPC `MAX_RAFT_TERM_JUMP` window that peer
            // RPCs get (`TRA-65`). Fences that are already committed apply unchanged.
            let raft_term = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .node
                .current_term;
            let base_term = raft_term
                .max(self.fencing_guard.highest_term(self.shard_id))
                .max(
                    self.external_fencing_guard
                        .as_ref()
                        .map_or(0, |g| g.highest_term(self.shard_id)),
                );
            crate::cluster::raft::validate_peer_raft_term_jump(
                base_term,
                new_term,
                "EpochFence.new_term",
            )?;
        }
        // Fast-check leadership BEFORE authenticating `ApplyLocalHttpWrite` so followers return
        // `NotLeader` immediately; the mixed-version op gate runs immediately after auth below.
        if matches!(cmd, MultiRaftCmd::ApplyLocalHttpWrite { .. }) {
            let rt = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if rt.node.role != RaftRole::Leader {
                let nl = NotLeader {
                    shard_id: self.shard_id,
                    leader_id: rt.node.leader_id,
                    leader_hint: self.leader_addr_hint(rt.node.leader_id),
                    current_term: rt.node.current_term,
                };
                return Ok(Err(nl));
            }
        }
        match &mut cmd {
            MultiRaftCmd::ExecuteDdl {
                sql, caller_role, ..
            } => {
                let stmt = crate::query::parser::parse_query(sql)?;
                // Fail closed at leader propose time on unknown `caller_role` so replicas never
                // diverge and unknown roles can never run as superuser `None`.
                if let Some(role) = caller_role.as_deref()
                    && (role.trim().is_empty() || !self.db.role_exists(role))
                {
                    return Err(DbError::PermissionDenied(format!(
                        "unknown caller_role '{role}' rejected for Multi-Raft ExecuteDdl"
                    )));
                }
                crate::query::executor::pre_check_ddl_authorization(
                    &self.db,
                    &stmt,
                    caller_role.as_deref(),
                )?;
                // Every replica runs this SQL itself at apply, so a volatile call that the rewrite
                // below does not materialize (e.g. in `DELETE ... WHERE`, or `today()`) would give
                // each replica its own value (TRA-290). Refuse it here, before the log; committed
                // entries from older leaders still apply unchanged.
                let materialized = rewrite_volatile_sql_calls(sql);
                if crate::query::parser::parse_query(&materialized).is_ok_and(|s| {
                    crate::query::executor::replicated_write_evaluates_volatile_function(&s)
                }) {
                    return Err(DbError::InvalidArgument(
                        crate::query::executor::REPLICATED_VOLATILE_FUNCTION_MSG.into(),
                    ));
                }
                // Same for an `INSERT` that leaves a dynamic-DEFAULT column to each replica.
                let omitted = insert_omitted_dynamic_default_columns(&self.db, &stmt);
                if !omitted.is_empty() {
                    return Err(DbError::InvalidArgument(format!(
                        "{}: {}",
                        crate::query::executor::REPLICATED_OMITTED_DYNAMIC_DEFAULT_MSG,
                        omitted.join(", ")
                    )));
                }
                self.pre_check_leader_sql_objects(
                    &stmt,
                    caller_role.as_deref(),
                    None,
                    None,
                    None,
                )?;
                // TRA-308: refuse undecodable Array/Tuple/Map string literals before proposing.
                crate::query::executor::pre_check_container_text(&self.db, &stmt)?;
                // TRA-276: refuse an incremental view body the view cannot compute per row here;
                // apply skips that check so committed entries keep applying the same way.
                crate::query::executor::pre_check_incremental_mv_create(&stmt)?;
                // Unknown functions in `MATERIALIZED` / `ALIAS` column expressions are refused
                // here; apply skips that check so committed entries keep applying the same way.
                crate::query::executor::pre_check_computed_column_functions(&stmt)?;
                // Materialize volatile functions (`now()`, `now64(...)`, `generateUUIDv4()`)
                // once on the leader before proposing so all replicas apply identical values
                // (e.g. `ALTER TABLE ... UPDATE col = now()`).
                if materialized != *sql {
                    *sql = materialized;
                }
            }
            MultiRaftCmd::IngestSpanBatch { spans_json, .. } => {
                let mut spans = MultiRaftCmd::parse_spans_json(spans_json)?;
                if self.db.is_pii_redaction_enabled() {
                    self.db.enforce_geo_residency_for_spans(&spans)?;
                    let mut redacted_any = false;
                    for sp in &mut spans {
                        if crate::model::pii::redact_span_pii(sp) > 0 {
                            redacted_any = true;
                        }
                    }
                    if redacted_any {
                        let arr = JsonValue::Array(
                            spans.iter().map(|s| s.to_internal_json()).collect(),
                        );
                        *spans_json = arr.to_canonical_string();
                    }
                }
            }
            MultiRaftCmd::IngestScoreBatch {
                scores_json,
                caller_role,
                tenant_scope,
                ..
            } => {
                let mut scores = MultiRaftCmd::parse_scores_json(scores_json)?;
                if let Some(ts) = tenant_scope
                    && !ts.is_empty()
                {
                    for sc in &mut scores {
                        let existing_ts = sc.tenant_scope();
                        if !existing_ts.is_empty() && existing_ts != *ts {
                            return Err(DbError::PermissionDenied(format!(
                                "cross-tenant Multi-Raft score rejected: tenant '{existing_ts}' != '{ts}'"
                            )));
                        }
                        if existing_ts.is_empty() {
                            sc.set_tenant_scope(ts);
                        }
                    }
                }
                if let Some(role_name) = caller_role.as_deref() {
                    if role_name.trim().is_empty() || !self.db.role_exists(role_name) {
                        return Err(DbError::PermissionDenied(format!(
                            "unknown caller_role '{role_name}' rejected for Multi-Raft IngestScoreBatch"
                        )));
                    }
                    self.db
                        .validate_score_write_scope(&mut scores, Some(role_name))?;
                }
            }
            MultiRaftCmd::InsertCustomRows {
                table,
                rows_json,
                caller_role,
                ..
            } => {
                if let Some(role) = caller_role.as_deref()
                    && (role.trim().is_empty() || !self.db.role_exists(role))
                {
                    return Err(DbError::PermissionDenied(format!(
                        "unknown caller_role '{role}' rejected for Multi-Raft InsertCustomRows"
                    )));
                }
                let parsed = json::parse(rows_json)?;
                let arr = parsed.as_array().ok_or_else(|| {
                    DbError::InvalidArgument("rows_json must be a JSON array".into())
                })?;
                let mut rows = Vec::with_capacity(arr.len());
                for item in arr {
                    let JsonValue::Object(map) = item else {
                        return Err(DbError::InvalidArgument(
                            "each element in rows_json must be a JSON object".into(),
                        ));
                    };
                    rows.push(map.clone());
                }
                let (database, table) = crate::query::namespace::split_name(table, "default");
                self.db.custom_tables().check_table_database(table, database)?;
                self.db
                    .validate_custom_row_write_scope(table, &mut rows, caller_role.as_deref())?;
                // TRA-308: refuse undecodable Array/Tuple/Map strings before the entry is
                // proposed (after the write-scope check, as on the direct insert path); the
                // apply path keeps the legacy coercion for every replica.
                self.db
                    .custom_tables()
                    .reject_undecodable_container_rows(table, &rows)?;
                self.db
                    .custom_tables()
                    .materialize_row_defaults(table, &mut rows)?;
                *rows_json = JsonValue::Array(rows.into_iter().map(JsonValue::Object).collect())
                    .to_canonical_string();
            }
            MultiRaftCmd::DeleteByFilter { trace_id, .. } => {
                if let Some(tid_str) = trace_id {
                    let _ = TraceId::parse_flexible(tid_str)?;
                }
            }
            MultiRaftCmd::ApplyLocalHttpWrite {
                method,
                path,
                query,
                body_b64,
                headers,
                auth_token,
                principal,
                ..
            } => {
                let body = if body_b64.is_empty() {
                    Vec::new()
                } else {
                    crate::codec::base64::base64_decode(body_b64)?
                };
                // Authenticate transient caller credentials on the leader BEFORE appending to the
                // Raft log, then strip ALL raw credentials (`Authorization`, `X-Api-Key`,
                // `X-ClickHouse-Key`, `X-ClickHouse-User`, `?user=`, `?password=`) and internal
                // coordinator admin markers so ONLY the resolved principal enters the Raft log (`TRA-15`).
                let mut auth_headers: HashMap<String, String> = headers
                    .iter()
                    .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                    .collect();
                let coord_verified_admin = auth_headers
                    .remove("x-trajectdb-coord-verified-admin")
                    .as_deref()
                    == Some("1");
                let mut query_user: Option<String> = None;
                let mut clean_q_parts: Vec<String> = Vec::new();
                if !query.is_empty() {
                    for pair in query.split('&') {
                        if let Some((k, v)) = pair.split_once('=') {
                            if k.eq_ignore_ascii_case("password") {
                                if auth_token.is_none() && !v.is_empty() {
                                    *auth_token = Some(v.to_string());
                                }
                                continue;
                            }
                            if k.eq_ignore_ascii_case("user") {
                                if !v.is_empty() {
                                    query_user = Some(v.to_string());
                                }
                                continue;
                            }
                        }
                        clean_q_parts.push(pair.to_string());
                    }
                }
                if let Some(ref qu) = query_user
                    && !auth_headers.contains_key("x-clickhouse-user")
                {
                    auth_headers.insert("x-clickhouse-user".into(), qu.clone());
                }
                let ch_user_non_default = auth_headers
                    .get("x-clickhouse-user")
                    .map(|u| u.trim())
                    .is_some_and(|u| !u.is_empty() && !u.eq_ignore_ascii_case("default"));
                let has_caller_token = auth_token.as_deref().is_some_and(|t| !t.is_empty())
                    || auth_headers.contains_key("authorization")
                    || auth_headers.contains_key("x-api-key")
                    || auth_headers.contains_key("x-clickhouse-key")
                    || ch_user_non_default;
                if has_caller_token && !self.db.requires_auth() && !coord_verified_admin {
                    return Err(DbError::PermissionDenied(
                        "forbidden: Multi-Raft shard has no RBAC/OIDC configured to verify non-admin forwarded caller credentials".into(),
                    ));
                }
                if let Some(tok) = auth_token.as_deref()
                    && !tok.is_empty()
                {
                    auth_headers.insert("authorization".into(), format!("Bearer {tok}"));
                }
                let auth_req = HttpRequest {
                    method: method.clone(),
                    path: path.clone(),
                    query: query.clone(),
                    headers: auth_headers,
                    body,
                };
                let verified =
                    match crate::server::routes::authenticate_http_request(&self.db, &auth_req) {
                        Ok(p) => p,
                        Err(err_resp) => {
                            let msg = String::from_utf8_lossy(&err_resp.body).into_owned();
                            return match err_resp.status {
                                401 => Err(DbError::PermissionDenied(format!("HTTP 401: {msg}"))),
                                403 => Err(DbError::PermissionDenied(msg)),
                                400 => Err(DbError::InvalidArgument(msg)),
                                _ => Err(DbError::Storage(format!(
                                    "HTTP {}: {msg}",
                                    err_resp.status
                                ))),
                            };
                        }
                    };
                self.pre_authorize_local_http_write(&auth_req, &verified)?;
                // TRA-308: refuse undecodable Array/Tuple/Map strings before proposing; the
                // apply path keeps the legacy coercion for every replica.
                pre_check_http_write_container_text(
                    &self.db,
                    auth_req.method.as_str(),
                    auth_req.path.as_str(),
                    auth_req.query.as_str(),
                    &auth_req.body,
                )?;
                // A replayed SQL request runs on every replica; refuse volatile functions here
                // exactly as the `ExecuteDdl` arm does (TRA-290).
                if method.eq_ignore_ascii_case("POST")
                    && path == "/api/v1/query"
                    && replicated_query_body_evaluates_volatile_function(&auth_req)
                {
                    return Err(DbError::InvalidArgument(
                        crate::query::executor::REPLICATED_VOLATILE_FUNCTION_MSG.into(),
                    ));
                }
                // An `INSERT ... VALUES` replayed as SQL (the coordinator's fallback for values
                // it cannot fold, e.g. `now() - INTERVAL 1 HOUR` or `concat(...)`) leaves each
                // replica to fill omitted dynamic-DEFAULT columns with its own clock and random
                // generator (TRA-290). Refuse it here, before the log; committed entries from
                // older leaders still apply unchanged.
                if method.eq_ignore_ascii_case("POST") && path == "/api/v1/query" {
                    let omitted =
                        replicated_query_body_omitted_dynamic_defaults(&self.db, &auth_req);
                    if !omitted.is_empty() {
                        return Err(DbError::InvalidArgument(format!(
                            "{}: {}",
                            crate::query::executor::REPLICATED_OMITTED_DYNAMIC_DEFAULT_MSG,
                            omitted.join(", ")
                        )));
                    }
                }
                *auth_token = None;
                *query = clean_q_parts.join("&");
                headers.retain(|k, _| {
                    !matches!(
                        k.to_ascii_lowercase().as_str(),
                        "authorization"
                            | "x-api-key"
                            | "x-clickhouse-key"
                            | "x-clickhouse-user"
                            | "x-trajectdb-coord-verified-admin"
                    )
                });
                *principal = Some(ReplicatedPrincipal::from_principal(&verified));
                let ch_jsoneachrow_body = if method.eq_ignore_ascii_case("POST") && path == "/" {
                    materialize_ch_jsoneachrow_body(&self.db, query, &auth_req.body)?
                } else {
                    None
                };
                if let Some(new_body) = ch_jsoneachrow_body {
                    *body_b64 = crate::codec::base64::base64_encode(&new_body);
                } else if method.eq_ignore_ascii_case("POST")
                    && path == "/api/v1/query"
                    && let Ok(raw_str) = std::str::from_utf8(&auth_req.body)
                {
                    // Materialize volatile SQL calls (`now()`, `now64(...)`, `generateUUIDv4()`)
                    // in INSERT/UPDATE/ALTER-UPDATE payloads once on the leader before proposing,
                    // skipping quoted text as the replica's dialect lexes it.
                    let dialect = replicated_request_sql_dialect(&auth_req);
                    if let Ok(JsonValue::Object(mut obj)) = json::parse(raw_str) {
                        let mut changed = false;
                        for key in ["query", "sql"] {
                            if let Some(JsonValue::String(s)) = obj.get(key) {
                                let rw = rewrite_volatile_sql_calls_with_dialect(s, dialect);
                                if rw != *s {
                                    obj.insert(key.into(), JsonValue::String(rw));
                                    changed = true;
                                }
                            }
                        }
                        if changed {
                            *body_b64 = crate::codec::base64::base64_encode(
                                JsonValue::Object(obj).to_canonical_string().as_bytes(),
                            );
                        }
                    } else {
                        let rw = rewrite_volatile_sql_calls_with_dialect(raw_str, dialect);
                        if rw != raw_str {
                            *body_b64 = crate::codec::base64::base64_encode(rw.as_bytes());
                        }
                    }
                }
            }
            MultiRaftCmd::EpochFence { .. } | MultiRaftCmd::Noop => {}
        }

        let (idx, term, is_single_node, span_count) = {
            let mut rt = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if rt.node.role != RaftRole::Leader {
                let nl = NotLeader {
                    shard_id: self.shard_id,
                    leader_id: rt.node.leader_id,
                    leader_hint: self.leader_addr_hint(rt.node.leader_id),
                    current_term: rt.node.current_term,
                };
                return Ok(Err(nl));
            }
            if let Err(reason) = Self::check_all_peers_support_op_locked(&rt, cmd.op_name()) {
                return Err(DbError::ResourceExhausted(format!(
                    "shard {} mixed-version gate: {reason}",
                    self.shard_id
                )));
            }
            let cur_term = rt.node.current_term;
            if let Some(ft) = expected_fencing_term
                && ft < cur_term
            {
                return Err(DbError::Storage(format!(
                    "{STALE_FENCING_MSG}: shard {} expected_fencing_term={ft} < current_term={cur_term}",
                    self.shard_id
                )));
            }
            if self
                .validate_fencing_term(cur_term, Some(self.node_id))
                .is_err()
            {
                // Leader was superseded by a strictly higher term on FencingGuard: step down cleanly
                // and return NotLeader so ShardLeaderRouter transparently redirects to the new leader!
                let highest = self.fencing_guard.highest_term(self.shard_id).max(
                    self.external_fencing_guard
                        .as_ref()
                        .map(|g| g.highest_term(self.shard_id))
                        .unwrap_or(0),
                );
                // Retire first: even if the superseding term cannot be recorded (out of range or
                // a failed write), this node must stop acting as the current leader (`TRA-65`).
                rt.node.step_down_quorum_lost();
                rt.cancel_pre_vote();
                self.commit_cv.notify_all();
                rt.node.observe_higher_term(highest).map_err(|err| {
                    DbError::Storage(format!("cannot record superseding fence: {err}"))
                })?;
                let hint_lid = self
                    .external_fencing_guard
                    .as_ref()
                    .and_then(|g| g.highest_observed(self.shard_id))
                    .or_else(|| self.fencing_guard.highest_observed(self.shard_id))
                    .map(|t| t.leader_id)
                    .filter(|&lid| lid != 0 && lid != self.node_id);
                return Ok(Err(NotLeader {
                    shard_id: self.shard_id,
                    leader_id: hint_lid,
                    leader_hint: self.leader_addr_hint(hint_lid),
                    current_term: rt.node.current_term.max(highest),
                }));
            }
            let custom_op_id = match &cmd {
                MultiRaftCmd::InsertCustomRows { op_id: Some(oid), .. } => Some(oid.clone()),
                _ => None,
            };
            if let Some(ref oid) = custom_op_id
                && let Some(&(existing_idx, existing_term)) = rt.in_flight_custom_ops.get(oid)
            {
                if existing_term == cur_term && rt.node.term_at(existing_idx) == existing_term {
                    let span_count = cmd.span_count_hint();
                    return Ok(Ok((existing_idx, existing_term, span_count)));
                }
                rt.in_flight_custom_ops.remove(oid);
            }
            self.normalize_dataset_http_command(&mut cmd, &rt)?;
            let awaits_http_readback = matches!(cmd, MultiRaftCmd::ApplyLocalHttpWrite { .. });
            let stamped = cmd.with_fencing_term(cur_term);
            let span_count = stamped.span_count_hint();
            let cmd_bytes = stamped.to_log_bytes();
            let encoded_est = APPEND_ENTRIES_ENVELOPE_OVERHEAD_BYTES
                .saturating_add(estimate_append_entry_encoded_bytes(cmd_bytes.len()));
            if encoded_est > MAX_APPEND_ENTRIES_ENCODED_BYTES {
                return Err(DbError::PayloadTooLarge(format!(
                    "Multi-Raft command encoded size ({encoded_est} bytes) exceeds AppendEntries RPC cap ({MAX_APPEND_ENTRIES_ENCODED_BYTES} bytes); split the write into smaller batches"
                )));
            }
            // A leader whose log is exhausted retires inside `propose`: wake its waiters.
            let idx = rt
                .node
                .propose(cmd_bytes)
                .inspect_err(|_| self.commit_cv.notify_all())?;
            if let Some(oid) = custom_op_id {
                rt.in_flight_custom_ops.insert(oid, (idx, cur_term));
            }
            rt.locally_proposed_entries.insert(idx, cur_term);
            while rt.locally_proposed_entries.len() > 8192 {
                let Some(&oldest) = rt.locally_proposed_entries.keys().next() else {
                    break;
                };
                rt.locally_proposed_entries.remove(&oldest);
            }
            if awaits_http_readback {
                // Pin this entry's applied history until `wait_for_commit` reads it (`TRA-15`).
                rt.pending_http_readbacks.insert(idx);
                while rt.pending_http_readbacks.len() > MAX_PENDING_HTTP_READBACKS {
                    if rt.pending_http_readbacks.pop_first().is_none() {
                        break;
                    }
                }
            }
            (idx, cur_term, rt.node.quorum() == 1, span_count)
        };

        if is_single_node {
            let _ = self.apply_committed()?;
        }
        Ok(Ok((idx, term, span_count)))
    }

    /// Block on `commit_cv` until `target_idx` in `proposed_term` is committed AND applied to `TrajectDb`
    /// (with strict term verification so an overwritten entry can NEVER be falsely acknowledged!).
    pub fn wait_for_commit(
        &self,
        target_idx: u64,
        proposed_term: u64,
        applied_spans: usize,
        timeout: Duration,
    ) -> Result<ProposeReceipt> {
        let res = self.wait_for_commit_inner(target_idx, proposed_term, applied_spans, timeout);
        // The proposer has read (or given up on) this entry's outcome: release the pin taken in
        // `propose_cmd_local` so its applied history follows the ordinary eviction (`TRA-15`).
        if let Ok(mut rt) = self.runtime.lock() {
            rt.pending_http_readbacks.remove(&target_idx);
        }
        res
    }

    fn wait_for_commit_inner(
        &self,
        target_idx: u64,
        proposed_term: u64,
        applied_spans: usize,
        timeout: Duration,
    ) -> Result<ProposeReceipt> {
        let deadline = Instant::now() + timeout;
        let mut rt = self
            .runtime
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        loop {
            if rt.persisted_applied_index >= target_idx && rt.node.last_applied >= target_idx {
                let term_ok = rt.applied_terms.get(&target_idx).copied() == Some(proposed_term)
                    || rt.node.term_at(target_idx) == proposed_term;
                if term_ok {
                    if let Some(app_err) = rt.applied_errors.get(&target_idx) {
                        return Err(app_err.clone().into_db_error());
                    }
                    let (http_status, http_body_b64) =
                        match rt.applied_http_responses.get(&target_idx) {
                            Some((st, body)) => {
                                (Some(*st), Some(crate::codec::base64::base64_encode(body)))
                            }
                            None => (None, None),
                        };
                    let idempotency_replayed = rt
                        .applied_idemp_replays
                        .get(&target_idx)
                        .copied()
                        .unwrap_or(false);
                    let tok = FencingToken::new(proposed_term, self.node_id, target_idx);
                    return Ok(ProposeReceipt {
                        shard_id: self.shard_id,
                        index: target_idx,
                        term: proposed_term,
                        leader_id: self.node_id,
                        fencing_token: tok,
                        applied_spans,
                        http_status,
                        http_body_b64,
                        idempotency_replayed,
                    });
                }
                return Err(DbError::Storage(format!(
                    "shard {} proposal at index {target_idx} (term {proposed_term}) overwritten by higher term",
                    self.shard_id
                )));
            }
            if self.shutdown.load(Ordering::Acquire) {
                return Err(DbError::Storage(format!(
                    "shard {} node shutting down before proposal index {target_idx} committed",
                    self.shard_id
                )));
            }
            // A committed fence can retire this leader before the batch holding `target_idx`
            // publishes its applied watermark. The entry is still committed (`TRA-65`).
            let committed = rt.node.commit_index >= target_idx
                && rt.node.term_at(target_idx) == proposed_term;
            if !committed
                && (rt.node.role != RaftRole::Leader || rt.node.current_term != proposed_term)
            {
                return Err(DbError::Storage(format!(
                    "shard {} leader stepped down before proposal index {target_idx} committed",
                    self.shard_id
                )));
            }
            let now = Instant::now();
            if now >= deadline {
                if committed {
                    return Err(DbError::Timeout(format!(
                        "shard {} index {target_idx} committed but not yet applied",
                        self.shard_id
                    )));
                }
                return Err(DbError::Timeout(format!(
                    "shard {} quorum commit timed out waiting for index {target_idx}",
                    self.shard_id
                )));
            }
            let wait = (deadline - now).min(Duration::from_millis(20));
            let (guard, _) = self
                .commit_cv
                .wait_timeout(rt, wait)
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            rt = guard;
        }
    }

    /// Manually trigger an election timeout on this shard group (also called by background timer).
    pub fn trigger_election(&self) -> Result<Option<RequestVoteReq>> {
        let mut rt = self
            .runtime
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        rt.reset_election_deadline(self.election_timeout_ms, self.shard_id);
        let req = rt.node.start_election()?;
        let new_term = rt.node.current_term;
        let became_single_leader = rt.node.role == RaftRole::Leader;
        if became_single_leader {
            rt.on_became_leader()?;
        }
        drop(rt);
        if became_single_leader {
            self.record_observed_term(new_term, self.node_id, self.commit_index());
            let _ = self.apply_committed();
            self.commit_cv.notify_all();
            Ok(None)
        } else {
            let _ = self
                .fencing_guard
                .observe_leader(self.shard_id, new_term, 0, 0);
            Ok(Some(req))
        }
    }

    /// Rank follower peers for graceful Raft §3.10 leadership transfer together with the leader's
    /// current `commit_index`: `(term, commit_index, ranked_candidates)`.
    /// Returns `None` if this node is not currently the leader or has no peers.
    pub fn transfer_readiness(&self) -> Option<(u64, u64, Vec<TransferCandidate>)> {
        if self.peers.is_empty() {
            return None;
        }
        let rt = self.runtime.lock().ok()?;
        if rt.node.role != RaftRole::Leader {
            return None;
        }
        let cur_term = rt.node.current_term;
        let commit_index = rt.node.commit_index;
        let healthy_window = Duration::from_millis(self.election_timeout_ms.saturating_mul(2).max(300));
        let mut candidates: Vec<(bool, u64, u64, String)> = self
            .peers
            .iter()
            .map(|(&pid, addr)| {
                let recently_acked = rt
                    .peer_last_ack
                    .get(&pid)
                    .is_some_and(|ts| ts.elapsed() <= healthy_window);
                let m_idx = rt.node.match_index.get(&pid).copied().unwrap_or(0);
                (recently_acked, m_idx, pid, addr.clone())
            })
            .collect();
        candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        let ordered = candidates
            .into_iter()
            .map(|(_, m_idx, pid, addr)| (pid, addr, m_idx))
            .collect();
        Some((cur_term, commit_index, ordered))
    }

    /// Rank follower peers for graceful Raft §3.10 leadership transfer: recently-acknowledged
    /// healthy followers first, then highest `match_index` descending.
    /// Returns `None` if this node is not currently the leader or has no peers.
    pub fn ranked_transfer_candidates(&self) -> Option<RankedTransferCandidates> {
        let (cur_term, _commit_index, ordered) = self.transfer_readiness()?;
        Some((cur_term, ordered))
    }

    fn healthy_caught_up_transfer_targets(&self) -> Option<(u64, u64, Vec<TransferCandidate>)> {
        if self.peers.is_empty() {
            return None;
        }
        let rt = self.runtime.lock().ok()?;
        if rt.node.role != RaftRole::Leader {
            return None;
        }
        let cur_term = rt.node.current_term;
        let commit_index = rt.node.commit_index;
        let healthy_window =
            Duration::from_millis(self.election_timeout_ms.saturating_mul(2).max(300));
        let mut targets: Vec<TransferCandidate> = self
            .peers
            .iter()
            .filter_map(|(&pid, addr)| {
                let recently_acked = rt
                    .peer_last_ack
                    .get(&pid)
                    .is_some_and(|ts| ts.elapsed() <= healthy_window);
                let m_idx = rt.node.match_index.get(&pid).copied().unwrap_or(0);
                if recently_acked && m_idx >= commit_index {
                    Some((pid, addr.clone(), m_idx))
                } else {
                    None
                }
            })
            .collect();
        targets.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        Some((cur_term, commit_index, targets))
    }

    /// Step down voluntarily from leadership during graceful transfer and defer local election
    /// timeout so this draining node grants its vote cleanly to the transferee.
    pub fn step_down_for_transfer(&self) {
        if let Ok(mut rt) = self.runtime.lock() {
            if rt.node.role == RaftRole::Leader {
                rt.node.step_down_quorum_lost();
            }
            rt.cancel_pre_vote();
            rt.election_deadline =
                Instant::now() + Duration::from_millis(self.election_timeout_ms.saturating_mul(3).max(900));
        }
        self.commit_cv.notify_all();
    }

    /// Handle an incoming Raft §3.10 `TimeoutNow` RPC from the stepping-down leader by
    /// immediately starting a real election (skipping election-timeout wait and Pre-Vote!).
    ///
    /// Hardened against forged/unverified election storms:
    /// - Strictly requires `from_leader_id != 0`
    /// - Strictly requires `from_leader_id` to be a known peer in `self.peers`
    /// - Strictly requires `rt.node.leader_id == Some(from_leader_id)`
    /// - Strictly requires `from_term == rt.node.current_term`
    /// - Enforces a `>= 500ms` cooldown between accepted `TimeoutNow` triggers
    pub fn handle_timeout_now(
        &self,
        from_term: u64,
        from_leader_id: u64,
    ) -> Result<(bool, u64, RaftRole)> {
        if from_term > MAX_RAFT_TERM {
            return Err(DbError::InvalidArgument(format!(
                "timeout_now term {from_term} exceeds MAX_RAFT_TERM ({MAX_RAFT_TERM})"
            )));
        }
        if self.shutdown.load(Ordering::Acquire) {
            return Ok((false, 0, RaftRole::Follower));
        }
        if from_leader_id == 0 || !self.peers.contains_key(&from_leader_id) {
            let rt = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            return Ok((false, rt.node.current_term, rt.node.role));
        }
        let (accepted, new_term, new_role, became_single_leader) = {
            let mut rt = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if rt.node.leader_id != Some(from_leader_id) || from_term != rt.node.current_term {
                return Ok((false, rt.node.current_term, rt.node.role));
            }
            if rt.node.role == RaftRole::Leader || rt.apply_halted {
                return Ok((false, rt.node.current_term, rt.node.role));
            }
            if rt
                .last_timeout_now_accepted
                .is_some_and(|ts| ts.elapsed() < Duration::from_millis(500))
            {
                return Ok((false, rt.node.current_term, rt.node.role));
            }
            let _ = rt.node.start_election()?;
            rt.last_timeout_now_accepted = Some(Instant::now());
            rt.cancel_pre_vote();
            rt.reset_election_deadline(self.election_timeout_ms, self.shard_id);
            rt.vote_sent_term.clear();
            let won = rt.node.role == RaftRole::Leader;
            if won {
                rt.on_became_leader()?;
            }
            (true, rt.node.current_term, rt.node.role, won)
        };
        if became_single_leader {
            self.record_observed_term(new_term, self.node_id, self.commit_index());
            let _ = self.apply_committed();
            self.commit_cv.notify_all();
        } else if accepted && new_term > 0 {
            let _ = self
                .fencing_guard
                .observe_leader(self.shard_id, new_term, 0, 0);
        }
        Ok((accepted, new_term, new_role))
    }

    /// Returns `Some((leader_id, term))` once this group has observed a different leader at a
    /// strictly newer term `> prev_term` (confirming graceful leadership transfer completion).
    pub fn observed_new_leader(&self, prev_term: u64) -> Option<(u64, u64)> {
        let rt = self.runtime.lock().ok()?;
        if rt.node.current_term > prev_term
            && let Some(lid) = rt.node.leader_id
            && lid != self.node_id
        {
            return Some((lid, rt.node.current_term));
        }
        None
    }

    /// Advance timer tick (election timeout + Pre-Vote + Leader Check-Quorum);
    /// returns `(wake_peers, notify_commit)`.
    fn tick_timer(&self) -> (bool, bool) {
        let mut wake_peers = false;
        let mut notify_commit = false;
        let mut became_single_leader_term: Option<u64> = None;

        {
            let Ok(mut rt) = self.runtime.lock() else {
                return (false, false);
            };
            let now = Instant::now();
            match rt.node.role {
                RaftRole::Leader => {
                    if rt.leader_quorum_expired(self.election_timeout_ms) {
                        rt.node.step_down_quorum_lost();
                        rt.cancel_pre_vote();
                        rt.reset_election_deadline(self.election_timeout_ms, self.shard_id);
                        notify_commit = true;
                    }
                }
                RaftRole::Follower | RaftRole::Candidate => {
                    if now >= rt.election_deadline {
                        if rt.apply_halted {
                            // Never start an election or pre-vote while local state-machine apply
                            // is halted; keep extending the deadline until repaired or restarted.
                            rt.cancel_pre_vote();
                            rt.reset_election_deadline(self.election_timeout_ms, self.shard_id);
                        } else if rt.node.peers.is_empty() {
                            rt.reset_election_deadline(self.election_timeout_ms, self.shard_id);
                            if rt.node.start_election().is_ok()
                                && rt.node.role == RaftRole::Leader
                                && rt.on_became_leader().is_ok()
                            {
                                became_single_leader_term = Some(rt.node.current_term);
                                notify_commit = true;
                            }
                        } else {
                            // Raft §9.6 Pre-Vote: verify quorum availability & log freshness
                            // BEFORE incrementing `current_term` so restarted/lagging or
                            // partitioned nodes NEVER disrupt a healthy leader! An exhausted
                            // node does not open a round, so there is nothing to send.
                            rt.start_pre_vote(self.election_timeout_ms, self.shard_id);
                            wake_peers = rt.pre_vote_active;
                        }
                    }
                }
            }
        }

        if let Some(term) = became_single_leader_term {
            self.record_observed_term(term, self.node_id, self.commit_index());
            let _ = self.apply_committed();
        }
        if notify_commit {
            self.commit_cv.notify_all();
        }
        (wake_peers, notify_commit)
    }

    fn next_peer_rpc(&self, peer_id: u64) -> Option<PeerGroupRpc> {
        let mut rt = self.runtime.lock().ok()?;
        match rt.node.role {
            RaftRole::Leader => {
                if let Some(snap) = rt.node.build_install_snapshot(peer_id) {
                    Some(PeerGroupRpc::Snapshot(snap))
                } else {
                    rt.node
                        .build_append_entries(peer_id)
                        .map(PeerGroupRpc::Append)
                }
            }
            RaftRole::Follower | RaftRole::Candidate => {
                if rt.pre_vote_active {
                    let round = rt.pre_vote_round;
                    let already_sent =
                        rt.pre_vote_sent_round.get(&peer_id).copied().unwrap_or(0) == round;
                    if !already_sent && round > 0 {
                        rt.pre_vote_sent_round.insert(peer_id, round);
                        return Some(PeerGroupRpc::PreVote(
                            RequestVoteReq {
                                term: rt.pre_vote_term,
                                candidate_id: rt.node.node_id,
                                last_log_index: rt.node.last_log_index(),
                                last_log_term: rt.node.last_log_term(),
                            },
                            round,
                        ));
                    }
                    return None;
                }
                if rt.node.role == RaftRole::Candidate {
                    let cur_term = rt.node.current_term;
                    let already_sent =
                        rt.vote_sent_term.get(&peer_id).copied().unwrap_or(0) == cur_term;
                    if !already_sent && cur_term > 0 {
                        rt.vote_sent_term.insert(peer_id, cur_term);
                        return Some(PeerGroupRpc::Vote(RequestVoteReq {
                            term: cur_term,
                            candidate_id: rt.node.node_id,
                            last_log_index: rt.node.last_log_index(),
                            last_log_term: rt.node.last_log_term(),
                        }));
                    }
                }
                None
            }
        }
    }

    /// Process a Raft §9.6 Pre-Vote response from `peer_id`.
    /// Returns `true` if Pre-Vote reached quorum and promoted immediately to a real election.
    fn on_pre_vote_response(&self, peer_id: u64, round: u64, resp: &RequestVoteResp) -> bool {
        let (promoted, observed_term, became_leader) = {
            let Ok(mut rt) = self.runtime.lock() else {
                return false;
            };
            if crate::cluster::raft::validate_peer_raft_term_jump(
                rt.node.current_term,
                resp.term,
                "PreVoteResp.term",
            )
            .is_err()
            {
                // A term past the single-RPC jump bound that `handle_vote_response` applies
                // (`TRA-65`): ignore this response entirely. The term is not adopted or recorded,
                // and the pre-vote round stays open so the other peers can still grant it.
                return false;
            }
            if resp.term > rt.node.current_term {
                rt.cancel_pre_vote();
                // A higher term that cannot be persisted is neither adopted nor recorded in the
                // fencing guard; the node has already stepped down (`TRA-65`).
                if rt.node.observe_higher_term(resp.term).is_err() {
                    self.commit_cv.notify_all();
                    return false;
                }
                (false, rt.node.current_term, false)
            } else if rt.pre_vote_active
                && rt.pre_vote_round == round
                && rt.node.role != RaftRole::Leader
                && resp.vote_granted
            {
                rt.pre_votes_granted.insert(peer_id);
                if rt.pre_votes_granted.len() >= rt.node.quorum() {
                    rt.cancel_pre_vote();
                    rt.reset_election_deadline(self.election_timeout_ms, self.shard_id);
                    if rt.node.start_election().is_ok() {
                        rt.vote_sent_term.clear();
                        let won = rt.node.role == RaftRole::Leader;
                        if won && rt.on_became_leader().is_err() {
                            return false;
                        }
                        (true, rt.node.current_term, won)
                    } else {
                        (false, rt.node.current_term, false)
                    }
                } else {
                    (false, 0, false)
                }
            } else {
                (false, 0, false)
            }
        };
        if became_leader {
            self.record_observed_term(observed_term, self.node_id, self.commit_index());
            self.commit_cv.notify_all();
        } else if observed_term > 0 {
            let _ = self
                .fencing_guard
                .observe_leader(self.shard_id, observed_term, 0, 0);
        }
        promoted
    }

    fn on_vote_response(&self, peer_id: u64, resp: &RequestVoteResp) -> bool {
        let (won_election, won_term, resp_term_in_window) = {
            let Ok(mut rt) = self.runtime.lock() else {
                return false;
            };
            let resp_term_in_window = crate::cluster::raft::validate_peer_raft_term_jump(
                rt.node.current_term,
                resp.term,
                "RequestVoteResp.term",
            )
            .is_ok();
            let prev_role = rt.node.role;
            let won = rt
                .node
                .handle_vote_response(peer_id, resp)
                .unwrap_or(false);
            if won && prev_role != RaftRole::Leader && rt.on_became_leader().is_ok() {
                (true, rt.node.current_term, resp_term_in_window)
            } else {
                if rt.node.role == RaftRole::Follower && prev_role != RaftRole::Follower {
                    rt.cancel_pre_vote();
                }
                (false, rt.node.current_term, resp_term_in_window)
            }
        };
        if won_election {
            self.record_observed_term(won_term, self.node_id, self.commit_index());
            self.commit_cv.notify_all();
            true
        } else {
            // Record the peer's term in the fencing guard only if `handle_vote_response` could
            // accept it: the guard's highest term is fed to `observe_higher_term` on the next
            // propose, so an out-of-window term would bypass the jump bound (`TRA-65`).
            if resp.term > 0 && resp_term_in_window {
                let _ = self
                    .fencing_guard
                    .observe_leader(self.shard_id, resp.term, 0, 0);
            }
            false
        }
    }

    /// Process `AppendEntriesResp` from `peer_id`. Returns `(should_continue_burst, commit_advanced)`.
    fn on_append_response(
        &self,
        peer_id: u64,
        req_term: u64,
        sent_at: Instant,
        resp: &AppendEntriesResp,
    ) -> (bool, bool) {
        let (commit_advanced, role_changed, needs_burst, leader_term, resp_term_in_window) = {
            let Ok(mut rt) = self.runtime.lock() else {
                return (false, false);
            };
            let resp_term_in_window = crate::cluster::raft::validate_peer_raft_term_jump(
                rt.node.current_term,
                resp.term,
                "AppendEntriesResp.term",
            )
            .is_ok();
            let prev_commit = rt.node.commit_index;
            let prev_role = rt.node.role;
            if rt.node.role == RaftRole::Leader
                && rt.node.current_term == req_term
                && resp.term == req_term
            {
                rt.peer_last_ack
                    .entry(peer_id)
                    .and_modify(|prev| *prev = (*prev).max(sent_at))
                    .or_insert(sent_at);
            }
            let _ = rt.node.handle_append_response(peer_id, resp);
            let commit_adv = rt.node.commit_index > prev_commit;
            let role_chg = rt.node.role != prev_role;
            if role_chg && rt.node.role != RaftRole::Leader {
                rt.cancel_pre_vote();
            }
            let still_behind = rt.node.role == RaftRole::Leader
                && (!resp.success
                    || rt.node.next_index.get(&peer_id).copied().unwrap_or(1)
                        <= rt.node.last_log_index());
            (
                commit_adv,
                role_chg,
                still_behind,
                rt.node.current_term,
                resp_term_in_window,
            )
        };

        // Only a term `handle_append_response` could accept reaches the fencing guard, whose
        // highest term feeds `observe_higher_term` on the next propose (`TRA-65`).
        if resp.term > req_term && resp_term_in_window {
            let _ = self
                .fencing_guard
                .observe_leader(self.shard_id, resp.term, 0, 0);
        }
        if commit_advanced {
            self.record_observed_term(leader_term, self.node_id, self.commit_index());
        }
        if commit_advanced || role_changed {
            self.commit_cv.notify_all();
        }
        (needs_burst, commit_advanced)
    }

    /// Process `InstallSnapshotResp` from `peer_id`. Returns `(should_continue_burst, commit_advanced)`.
    fn on_install_snapshot_response(
        &self,
        peer_id: u64,
        req_term: u64,
        sent_last_included: u64,
        sent_at: Instant,
        resp: &InstallSnapshotResp,
    ) -> (bool, bool) {
        let (commit_advanced, role_changed, has_tail, resp_term_in_window) = {
            let Ok(mut rt) = self.runtime.lock() else {
                return (false, false);
            };
            let resp_term_in_window = crate::cluster::raft::validate_peer_raft_term_jump(
                rt.node.current_term,
                resp.term,
                "InstallSnapshotResp.term",
            )
            .is_ok();
            let prev_commit = rt.node.commit_index;
            let prev_role = rt.node.role;
            if rt.node.role == RaftRole::Leader
                && rt.node.current_term == req_term
                && resp.term == req_term
            {
                rt.peer_last_ack
                    .entry(peer_id)
                    .and_modify(|prev| *prev = (*prev).max(sent_at))
                    .or_insert(sent_at);
            }
            let _ =
                rt.node
                    .handle_install_snapshot_response(peer_id, resp, sent_last_included);
            let commit_adv = rt.node.commit_index > prev_commit;
            let role_chg = rt.node.role != prev_role;
            if role_chg && rt.node.role != RaftRole::Leader {
                rt.cancel_pre_vote();
            }
            let tail = rt.node.role == RaftRole::Leader
                && resp.success
                && rt.node.next_index.get(&peer_id).copied().unwrap_or(1)
                    <= rt.node.last_log_index();
            (commit_adv, role_chg, tail, resp_term_in_window)
        };
        // Only a term `handle_install_snapshot_response` could accept reaches the fencing guard,
        // whose highest term feeds `observe_higher_term` on the next propose (`TRA-65`).
        if resp.term > req_term && resp_term_in_window {
            let _ = self
                .fencing_guard
                .observe_leader(self.shard_id, resp.term, 0, 0);
        }
        if commit_advanced || role_changed {
            self.commit_cv.notify_all();
        }
        (has_tail, commit_advanced)
    }

    fn mark_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.commit_cv.notify_all();
    }
}

// ── Multi-Shard Manager (`MultiRaftManager`) ──────────────────────────────────────────────────────

/// Manages N independent `ShardRaftGroup` instances on a single node (`shard_id -> ShardRaftGroup`).
pub struct MultiRaftManager {
    pub node_id: u64,
    pub data_dir: PathBuf,
    pub self_raft_addr: String,
    groups: RwLock<BTreeMap<u32, Arc<ShardRaftGroup>>>,
    peer_wake_lock: Mutex<u64>,
    peer_wake_cv: Condvar,
    apply_wake_lock: Mutex<u64>,
    apply_wake_cv: Condvar,
}

impl MultiRaftManager {
    pub fn new(
        node_id: u64,
        data_dir: impl Into<PathBuf>,
        self_raft_addr: impl Into<String>,
    ) -> Self {
        Self {
            node_id,
            data_dir: data_dir.into(),
            self_raft_addr: self_raft_addr.into(),
            groups: RwLock::new(BTreeMap::new()),
            peer_wake_lock: Mutex::new(0),
            peer_wake_cv: Condvar::new(),
            apply_wake_lock: Mutex::new(0),
            apply_wake_cv: Condvar::new(),
        }
    }

    pub fn add_shard_group(&self, group: Arc<ShardRaftGroup>) -> Result<()> {
        let mut g = self
            .groups
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.insert(group.shard_id, group);
        Ok(())
    }

    pub fn open_and_add_shard(&self, cfg: ShardRaftConfig) -> Result<Arc<ShardRaftGroup>> {
        let group = ShardRaftGroup::open(cfg)?;
        self.add_shard_group(group.clone())?;
        self.wake_peers();
        Ok(group)
    }

    pub fn remove_shard_group(&self, shard_id: u32) -> Option<Arc<ShardRaftGroup>> {
        self.groups.write().ok().and_then(|mut g| g.remove(&shard_id))
    }

    pub fn get_group(&self, shard_id: u32) -> Option<Arc<ShardRaftGroup>> {
        self.groups.read().ok().and_then(|g| g.get(&shard_id).cloned())
    }

    pub fn shard_ids(&self) -> Vec<u32> {
        self.groups
            .read()
            .map(|g| g.keys().copied().collect())
            .unwrap_or_default()
    }

    pub fn all_groups(&self) -> Vec<Arc<ShardRaftGroup>> {
        self.groups
            .read()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn all_statuses(&self) -> Result<Vec<ShardGroupStatus>> {
        let groups = self.all_groups();
        let mut out = Vec::with_capacity(groups.len());
        for g in groups {
            out.push(g.status()?);
        }
        Ok(out)
    }

    /// Synchronously propose a batch of `Span`s on `shard_id`, replicating via `AppendEntries`
    /// and committing ONLY once a strict majority (`>= (N/2) + 1`) persists the entry!
    pub fn propose_span_batch_quorum(
        &self,
        shard_id: u32,
        spans: Vec<Span>,
        timeout: Duration,
    ) -> Result<ProposeOutcome> {
        let normalized = normalize_spans_for_replication(spans);
        let cmd = MultiRaftCmd::from_spans(0, &normalized);
        self.propose_cmd_quorum(shard_id, cmd, None, timeout)
    }

    /// Synchronously propose a batch of `EvalScore`s on `shard_id`, replicating via `AppendEntries`
    /// and committing ONLY once a strict majority (`>= (N/2) + 1`) persists the entry!
    pub fn propose_score_batch_quorum(
        &self,
        shard_id: u32,
        scores: Vec<EvalScore>,
        timeout: Duration,
    ) -> Result<ProposeOutcome> {
        let normalized = normalize_scores_for_replication(scores);
        let cmd = MultiRaftCmd::from_scores(0, &normalized);
        self.propose_cmd_quorum(shard_id, cmd, None, timeout)
    }

    /// Propose any `MultiRaftCmd` on `shard_id` with optional explicit `expected_fencing_term` check.
    pub fn propose_cmd_quorum(
        &self,
        shard_id: u32,
        cmd: MultiRaftCmd,
        expected_fencing_term: Option<u64>,
        timeout: Duration,
    ) -> Result<ProposeOutcome> {
        let group = self.get_group(shard_id).ok_or_else(|| {
            DbError::NotFound(format!(
                "shard {shard_id} not hosted on node {}",
                self.node_id
            ))
        })?;
        match group.propose_cmd_local(cmd, expected_fencing_term)? {
            Err(not_leader) => Ok(ProposeOutcome::NotLeader(not_leader)),
            Ok((target_idx, proposed_term, span_count)) => {
                self.wake_peers();
                let receipt =
                    group.wait_for_commit(target_idx, proposed_term, span_count, timeout)?;
                // Immediately push updated `leader_commit` so followers apply without heartbeat delay!
                self.wake_peers();
                Ok(ProposeOutcome::Committed(receipt))
            }
        }
    }

    pub fn force_compact_snapshot(&self, shard_id: u32) -> Result<u64> {
        let group = self
            .get_group(shard_id)
            .ok_or_else(|| DbError::NotFound(format!("shard {shard_id} not hosted")))?;
        let snap_idx = group.force_compact_snapshot()?;
        self.wake_peers();
        Ok(snap_idx)
    }

    pub fn validate_fencing_token(&self, shard_id: u32, token: &FencingToken) -> Result<()> {
        let group = self
            .get_group(shard_id)
            .ok_or_else(|| DbError::NotFound(format!("shard {shard_id} not hosted")))?;
        group.validate_fencing_term(
            token.term,
            if token.leader_id == 0 {
                None
            } else {
                Some(token.leader_id)
            },
        )
    }

    pub fn wake_peers(&self) {
        if let Ok(mut g) = self.peer_wake_lock.lock() {
            *g = g.wrapping_add(1);
            self.peer_wake_cv.notify_all();
        }
    }

    pub fn notify_applier(&self) {
        if let Ok(mut g) = self.apply_wake_lock.lock() {
            *g = g.wrapping_add(1);
            self.apply_wake_cv.notify_all();
        }
    }

    fn wait_peer_wake(&self, last_seq: &mut u64, timeout: Duration) {
        if let Ok(g) = self.peer_wake_lock.lock() {
            if *g != *last_seq {
                *last_seq = *g;
            } else if let Ok((g2, _)) = self.peer_wake_cv.wait_timeout(g, timeout) {
                *last_seq = *g2;
            }
        }
    }

    fn wait_apply_wake(&self, last_seq: &mut u64, timeout: Duration) {
        if let Ok(g) = self.apply_wake_lock.lock() {
            if *g != *last_seq {
                *last_seq = *g;
            } else if let Ok((g2, _)) = self.apply_wake_cv.wait_timeout(g, timeout) {
                *last_seq = *g2;
            }
        }
    }

    fn mark_all_shutdown(&self) {
        for g in self.all_groups() {
            g.mark_shutdown();
        }
    }

    fn clear_groups(&self) {
        if let Ok(mut g) = self.groups.write() {
            g.clear();
        }
    }
}

// ── Multiplexed TCP/HTTP + Optional mTLS Transport (`MultiRaftTransport`) ─────────────────────────

/// HTTP header name carrying the optional shared inter-peer Raft authentication token.
pub const RAFT_PEER_TOKEN_HEADER: &str = "x-trajectdb-raft-peer-token";
/// Environment variable name for the optional shared inter-peer Raft authentication token.
pub const RAFT_PEER_TOKEN_ENV: &str = "TRAJECTDB_RAFT_PEER_TOKEN";

#[inline]
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as usize;
    }
    diff == 0
}

fn env_raft_peer_token() -> Option<String> {
    std::env::var(RAFT_PEER_TOKEN_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.contains('\r') && !s.contains('\n'))
}

/// Lightweight TCP/HTTP (+ optional TLS 1.3 / mTLS) RPC transport multiplexing all shard Raft
/// groups over `/raft/group/{shard_id}/(request_vote|append_entries|install_snapshot|propose|status)`.
#[derive(Clone)]
pub struct MultiRaftTransport {
    tls_client: Option<TlsClientConfig>,
    tls_server_name: String,
    connect_timeout: Duration,
    rpc_timeout: Duration,
    snapshot_chunk_bytes: usize,
    key_ring: Option<KeyRing>,
    peer_auth_token: Option<String>,
    max_append_entries_body_bytes: Arc<AtomicUsize>,
    append_entries_rpcs_sent: Arc<AtomicU64>,
    /// Persistent per-peer HTTP/1.1 keep-alive connection pool eliminating repeated mTLS 1.3
    /// handshakes on every Raft heartbeat and AppendEntries RPC under CPU contention.
    idle_pool: Arc<Mutex<HashMap<String, Vec<MaybeTlsStream>>>>,
}

impl MultiRaftTransport {
    pub fn new(tls_client: Option<TlsClientConfig>, tls_server_name: impl Into<String>) -> Self {
        Self {
            tls_client,
            tls_server_name: tls_server_name.into(),
            connect_timeout: Duration::from_millis(500),
            rpc_timeout: Duration::from_millis(1_500),
            snapshot_chunk_bytes: DEFAULT_SNAPSHOT_CHUNK_BYTES,
            key_ring: None,
            peer_auth_token: env_raft_peer_token(),
            max_append_entries_body_bytes: Arc::new(AtomicUsize::new(0)),
            append_entries_rpcs_sent: Arc::new(AtomicU64::new(0)),
            idle_pool: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn max_append_entries_body_bytes(&self) -> usize {
        self.max_append_entries_body_bytes.load(Ordering::Relaxed)
    }

    pub fn append_entries_rpcs_sent(&self) -> u64 {
        self.append_entries_rpcs_sent.load(Ordering::Relaxed)
    }

    pub fn with_key_ring(mut self, key_ring: Option<KeyRing>) -> Self {
        self.key_ring = key_ring;
        self
    }

    /// Attach (or clear) the shared peer authentication token sent via `X-TrajectDB-Raft-Peer-Token`.
    pub fn with_peer_auth_token(mut self, token: Option<String>) -> Self {
        self.peer_auth_token = token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.contains('\r') && !s.contains('\n'));
        self
    }

    pub fn plain() -> Self {
        Self::new(None, "localhost")
    }

    pub fn with_timeouts(mut self, connect_timeout: Duration, rpc_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.rpc_timeout = rpc_timeout;
        self
    }

    /// Override maximum raw payload bytes per chunked `InstallSnapshot` HTTP RPC
    /// for legacy (non-manifest) snapshots (default `4 MiB`, clamped `>= 256` bytes). Streaming
    /// v2 snapshots send one chunk file per request regardless of this setting.
    pub fn with_snapshot_chunk_bytes(mut self, bytes: usize) -> Self {
        self.snapshot_chunk_bytes = bytes.clamp(256, DEFAULT_SNAPSHOT_CHUNK_BYTES);
        self
    }

    pub fn send_pre_vote(
        &self,
        raft_addr: &str,
        shard_id: u32,
        req: &RequestVoteReq,
    ) -> Result<RequestVoteResp> {
        self.send_pre_vote_with_caps(raft_addr, shard_id, req)
            .map(|(r, _)| r)
    }

    fn send_pre_vote_with_caps(
        &self,
        raft_addr: &str,
        shard_id: u32,
        req: &RequestVoteReq,
    ) -> Result<(RequestVoteResp, Option<Vec<String>>)> {
        let path = format!("/raft/group/{shard_id}/request_vote");
        let body = encode_pre_vote_req_json(req)?.to_canonical_string();
        let (status, resp_bytes) =
            self.send_http_request(raft_addr, "POST", &path, body.as_bytes(), self.rpc_timeout)?;
        if status != 200 {
            return Err(DbError::Http(format!(
                "pre_vote to {raft_addr}{path} returned HTTP {status}"
            )));
        }
        let v = parse_json_bytes(&resp_bytes)?;
        let caps = parse_supported_ops_from_json(&v);
        Ok((decode_request_vote_resp_json(&v)?, caps))
    }

    pub fn send_request_vote(
        &self,
        raft_addr: &str,
        shard_id: u32,
        req: &RequestVoteReq,
    ) -> Result<RequestVoteResp> {
        self.send_request_vote_with_caps(raft_addr, shard_id, req)
            .map(|(r, _)| r)
    }

    fn send_request_vote_with_caps(
        &self,
        raft_addr: &str,
        shard_id: u32,
        req: &RequestVoteReq,
    ) -> Result<(RequestVoteResp, Option<Vec<String>>)> {
        let path = format!("/raft/group/{shard_id}/request_vote");
        let body = encode_request_vote_req_json(req)?.to_canonical_string();
        let (status, resp_bytes) =
            self.send_http_request(raft_addr, "POST", &path, body.as_bytes(), self.rpc_timeout)?;
        if status != 200 {
            return Err(DbError::Http(format!(
                "request_vote to {raft_addr}{path} returned HTTP {status}"
            )));
        }
        let v = parse_json_bytes(&resp_bytes)?;
        let caps = parse_supported_ops_from_json(&v);
        Ok((decode_request_vote_resp_json(&v)?, caps))
    }

    pub fn send_append_entries(
        &self,
        raft_addr: &str,
        shard_id: u32,
        req: &AppendEntriesReq,
    ) -> Result<AppendEntriesResp> {
        self.send_append_entries_with_caps(raft_addr, shard_id, req)
            .map(|(r, _)| r)
    }

    fn send_append_entries_with_caps(
        &self,
        raft_addr: &str,
        shard_id: u32,
        req: &AppendEntriesReq,
    ) -> Result<(AppendEntriesResp, Option<Vec<String>>)> {
        let path = format!("/raft/group/{shard_id}/append_entries");
        let body = try_encode_append_entries_req_json(req)?.to_canonical_string();
        self.append_entries_rpcs_sent.fetch_add(1, Ordering::Relaxed);
        self.max_append_entries_body_bytes
            .fetch_max(body.len(), Ordering::Relaxed);
        let (status, resp_bytes) =
            self.send_http_request(raft_addr, "POST", &path, body.as_bytes(), self.rpc_timeout)?;
        if status != 200 {
            return Err(DbError::Http(format!(
                "append_entries to {raft_addr}{path} returned HTTP {status}"
            )));
        }
        let v = parse_json_bytes(&resp_bytes)?;
        let caps = parse_supported_ops_from_json(&v);
        Ok((decode_append_entries_resp_json(&v)?, caps))
    }

    pub fn send_install_snapshot(
        &self,
        raft_addr: &str,
        shard_id: u32,
        req: &InstallSnapshotReq,
    ) -> Result<InstallSnapshotResp> {
        self.send_install_snapshot_with_keyring(raft_addr, shard_id, req, self.key_ring.as_ref())
    }

    pub fn send_install_snapshot_with_keyring(
        &self,
        raft_addr: &str,
        shard_id: u32,
        req: &InstallSnapshotReq,
        key_ring: Option<&KeyRing>,
    ) -> Result<InstallSnapshotResp> {
        let path = format!("/raft/group/{shard_id}/install_snapshot");
        let timeout = self.rpc_timeout.max(Duration::from_secs(15));

        // Streaming Snapshot v2: `req.data` is a manifest pointing to chunk files on disk. Each
        // file is sent as one base64 RPC body, which must fit the 96 MiB HTTP limit.
        if let Some(manifest) = SnapshotStreamManifest::try_from_bytes(&req.data) {
            let chunks_dir = PathBuf::from(&manifest.chunks_dir);
            let total_chunks = manifest.chunk_count.max(1);
            let mut last_resp = InstallSnapshotResp {
                term: req.term,
                success: false,
            };
            for seq in 0..total_chunks {
                let chunk_path = chunks_dir.join(format!("chunk_{seq:06}.bin"));
                let raw_chunk_bytes = fs::read(&chunk_path)?;
                let chunk_bytes = decrypt_snapshot_chunk_from_disk(
                    shard_id,
                    manifest.applied_index,
                    seq,
                    &raw_chunk_bytes,
                    key_ring,
                )?;
                let done = seq + 1 == total_chunks;
                let body = encode_install_snapshot_chunk_req_json(
                    req,
                    seq,
                    total_chunks,
                    done,
                    &chunk_bytes,
                )?
                .to_canonical_string();
                let (status, resp_bytes) =
                    self.send_http_request(raft_addr, "POST", &path, body.as_bytes(), timeout)?;
                if status != 200 {
                    return Err(DbError::Http(format!(
                        "install_snapshot stream chunk ({seq}/{total_chunks}) to {raft_addr}{path} returned HTTP {status}"
                    )));
                }
                let v = parse_json_bytes(&resp_bytes)?;
                let resp = decode_install_snapshot_resp_json(&v)?;
                last_resp = resp.clone();
                if !resp.success {
                    return Ok(resp);
                }
            }
            return Ok(last_resp);
        }

        let total_len = req.data.len();
        let chunk_size = self.snapshot_chunk_bytes.max(256);

        if total_len <= chunk_size {
            let body = encode_install_snapshot_chunk_req_json(req, 0, total_len, true, &req.data)?
                .to_canonical_string();
            let (status, resp_bytes) =
                self.send_http_request(raft_addr, "POST", &path, body.as_bytes(), timeout)?;
            if status != 200 {
                return Err(DbError::Http(format!(
                    "install_snapshot to {raft_addr}{path} returned HTTP {status}"
                )));
            }
            let v = parse_json_bytes(&resp_bytes)?;
            return decode_install_snapshot_resp_json(&v);
        }

        // Legacy (non-manifest) snapshot payloads are sent in sequential slices of
        // `snapshot_chunk_bytes` (default 4 MiB raw, base64 on the wire) with `offset`,
        // `total_len` and `done`, so each request stays under the 96 MiB request body limit.
        let mut offset = 0usize;
        let mut last_resp = InstallSnapshotResp {
            term: req.term,
            success: false,
        };
        while offset < total_len {
            let end = (offset + chunk_size).min(total_len);
            let done = end == total_len;
            let body = encode_install_snapshot_chunk_req_json(
                req,
                offset,
                total_len,
                done,
                &req.data[offset..end],
            )?
            .to_canonical_string();
            let (status, resp_bytes) =
                self.send_http_request(raft_addr, "POST", &path, body.as_bytes(), timeout)?;
            if status != 200 {
                return Err(DbError::Http(format!(
                    "install_snapshot chunk (offset={offset}/{total_len}) to {raft_addr}{path} returned HTTP {status}"
                )));
            }
            let v = parse_json_bytes(&resp_bytes)?;
            let resp = decode_install_snapshot_resp_json(&v)?;
            last_resp = resp.clone();
            if !resp.success {
                return Ok(resp);
            }
            offset = end;
        }
        Ok(last_resp)
    }

    pub fn send_propose(
        &self,
        raft_addr: &str,
        shard_id: u32,
        cmd: &MultiRaftCmd,
        expected_fencing_term: Option<u64>,
        timeout: Duration,
    ) -> Result<ProposeOutcome> {
        let path = format!("/raft/group/{shard_id}/propose");
        let mut m = BTreeMap::new();
        m.insert("cmd".into(), cmd.to_json());
        if let Some(ft) = expected_fencing_term {
            m.insert(
                "expected_fencing_term".into(),
                encode_checked_raft_term(ft, "expected_fencing_term", "propose")?,
            );
        }
        let timeout_ms = timeout.as_millis().clamp(50, 30_000) as i64;
        m.insert("timeout_ms".into(), JsonValue::Int(timeout_ms));
        let body = JsonValue::Object(m).to_canonical_string();

        let io_timeout = timeout + Duration::from_millis(500);
        let (status, resp_bytes) =
            self.send_http_request(raft_addr, "POST", &path, body.as_bytes(), io_timeout)?;
        let v = parse_json_bytes(&resp_bytes).unwrap_or(JsonValue::Null);

        if status == 200 && v.get("committed").and_then(|x| x.as_bool()) == Some(true) {
            return Ok(ProposeOutcome::Committed(ProposeReceipt::from_json(&v)?));
        }
        if v.get("not_leader").and_then(|x| x.as_bool()) == Some(true) {
            return Ok(ProposeOutcome::NotLeader(NotLeader::from_json(
                &v, shard_id,
            )));
        }
        let err_msg = v
            .get("error")
            .and_then(|x| x.as_str())
            .unwrap_or("propose RPC failed")
            .to_string();
        if err_msg.contains(STALE_FENCING_MSG) {
            return Err(DbError::Storage(err_msg));
        }
        match status {
            401 => return Err(DbError::PermissionDenied(format!("HTTP 401: {err_msg}"))),
            403 => return Err(DbError::PermissionDenied(err_msg)),
            400 => return Err(DbError::InvalidArgument(err_msg)),
            404 => return Err(DbError::NotFound(err_msg)),
            409 => return Err(DbError::Conflict(err_msg)),
            413 => return Err(DbError::PayloadTooLarge(err_msg)),
            503 => return Err(DbError::ResourceExhausted(err_msg)),
            _ => {}
        }
        Err(DbError::Http(format!(
            "propose to {raft_addr}{path} failed (HTTP {status}): {err_msg}"
        )))
    }

    pub fn send_status(&self, raft_addr: &str, shard_id: u32) -> Result<ShardGroupStatus> {
        let path = format!("/raft/group/{shard_id}/status");
        let (status, resp_bytes) =
            self.send_http_request(raft_addr, "GET", &path, &[], self.rpc_timeout)?;
        if status != 200 {
            return Err(DbError::Http(format!(
                "status to {raft_addr}{path} returned HTTP {status}"
            )));
        }
        let v = parse_json_bytes(&resp_bytes)?;
        ShardGroupStatus::from_json(&v)
    }

    /// Send a Raft §3.10 `TimeoutNow` leadership-transfer trigger to `raft_addr` for `shard_id`,
    /// prompting the chosen up-to-date follower to start an immediate election without waiting
    /// for its election timeout.
    pub fn send_timeout_now(
        &self,
        raft_addr: &str,
        shard_id: u32,
        term: u64,
        from_leader_id: u64,
        target_node_id: u64,
    ) -> Result<bool> {
        let io_timeout = self.rpc_timeout.min(Duration::from_millis(500));
        self.send_timeout_now_with_timeout(
            raft_addr,
            shard_id,
            term,
            from_leader_id,
            target_node_id,
            io_timeout,
        )
    }

    /// Same as [`Self::send_timeout_now`] with an explicit bounded I/O timeout.
    pub fn send_timeout_now_with_timeout(
        &self,
        raft_addr: &str,
        shard_id: u32,
        term: u64,
        from_leader_id: u64,
        target_node_id: u64,
        io_timeout: Duration,
    ) -> Result<bool> {
        if io_timeout.is_zero() {
            return Ok(false);
        }
        let path = format!("/raft/group/{shard_id}/timeout_now");
        let mut m = BTreeMap::new();
        m.insert("term".into(), encode_checked_raft_term(term, "term", "timeout_now")?);
        m.insert(
            "from_leader_id".into(),
            encode_checked_raft_u64(from_leader_id, "from_leader_id", "timeout_now")?,
        );
        m.insert(
            "target_node_id".into(),
            encode_checked_raft_u64(target_node_id, "target_node_id", "timeout_now")?,
        );
        let body = JsonValue::Object(m).to_canonical_string();
        let (status, resp_bytes) =
            self.send_http_request(raft_addr, "POST", &path, body.as_bytes(), io_timeout)?;
        if status != 200 {
            return Ok(false);
        }
        let v = parse_json_bytes(&resp_bytes).unwrap_or(JsonValue::Null);
        Ok(v.get("accepted").and_then(|x| x.as_bool()).unwrap_or(false))
    }

    fn dial(&self, raft_addr: &str, io_timeout: Duration) -> Result<(MaybeTlsStream, String)> {
        let host_port = strip_addr_scheme(raft_addr);
        let addrs: Vec<SocketAddr> = host_port
            .to_socket_addrs()
            .map_err(|e| {
                DbError::InvalidArgument(format!("failed to resolve raft addr '{raft_addr}': {e}"))
            })?
            .collect();
        if addrs.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "no socket addresses resolved for '{raft_addr}'"
            )));
        }
        let mut tcp_opt = None;
        let mut last_err = None;
        for sa in addrs {
            match TcpStream::connect_timeout(&sa, self.connect_timeout) {
                Ok(s) => {
                    tcp_opt = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let tcp = tcp_opt.ok_or_else(|| {
            DbError::Io(last_err.unwrap_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "raft connect timed out")
            }))
        })?;
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(io_timeout));
        let _ = tcp.set_write_timeout(Some(io_timeout));
        let stream = if let Some(ref cfg) = self.tls_client {
            let peer_host = host_port
                .rsplit_once(':')
                .map(|(h, _)| h.trim_matches(['[', ']']))
                .unwrap_or(host_port);
            let sni = if peer_host.parse::<std::net::IpAddr>().is_ok() || peer_host.is_empty() {
                self.tls_server_name.as_str()
            } else {
                peer_host
            };
            let tls_budget = raft_tls_handshake_budget(io_timeout, self.connect_timeout);
            let deadline = Instant::now() + tls_budget;
            cfg.connect_with_deadline(sni, tcp, deadline)?
        } else {
            MaybeTlsStream::Plain(tcp)
        };
        Ok((stream, host_port.to_string()))
    }

    fn checkout_pooled_stream(&self, raft_addr: &str) -> Option<(MaybeTlsStream, String)> {
        let host_port = strip_addr_scheme(raft_addr).to_string();
        let stream = self
            .idle_pool
            .lock()
            .ok()
            .and_then(|mut map| map.get_mut(&host_port).and_then(Vec::pop))?;
        Some((stream, host_port))
    }

    fn return_pooled_stream(&self, host_port: String, stream: MaybeTlsStream) {
        if let Ok(mut map) = self.idle_pool.lock() {
            let entry = map.entry(host_port).or_default();
            if entry.len() < 2 {
                entry.push(stream);
            }
        }
    }

    fn send_http_request(
        &self,
        raft_addr: &str,
        method: &str,
        path: &str,
        body: &[u8],
        io_timeout: Duration,
    ) -> Result<(u16, Vec<u8>)> {
        let allow_keep_alive = !path.ends_with("/propose");
        for attempt in 0..2 {
            let (from_pool, mut stream, host_port) = if attempt == 0
                && allow_keep_alive
                && let Some((s, hp)) = self.checkout_pooled_stream(raft_addr)
            {
                let _ = s.set_read_timeout(Some(io_timeout));
                let _ = s.set_write_timeout(Some(io_timeout));
                (true, s, hp)
            } else {
                let (s, hp) = self.dial(raft_addr, io_timeout)?;
                (false, s, hp)
            };

            let mut header = format!(
                "{method} {path} HTTP/1.1\r\n\
                 Host: {host_port}\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: {}\r\n",
                body.len()
            );
            if let Some(ref tok) = self.peer_auth_token {
                header.push_str("X-TrajectDB-Raft-Peer-Token: ");
                header.push_str(tok);
                header.push_str("\r\n");
            }
            if allow_keep_alive {
                header.push_str("Connection: keep-alive\r\n\r\n");
            } else {
                header.push_str("Connection: close\r\n\r\n");
            }
            let write_res = stream
                .write_all(header.as_bytes())
                .and_then(|()| {
                    if !body.is_empty() {
                        stream.write_all(body)?;
                    }
                    stream.flush()
                });
            if let Err(e) = write_res {
                if from_pool {
                    continue;
                }
                return Err(DbError::Io(e));
            }

            let deadline = Instant::now() + io_timeout;
            let mut reader = BufReader::new(stream);
            let status_line = match read_bounded_line(&mut reader, 4096, deadline) {
                Ok(line) if !line.is_empty() => line,
                Ok(_) | Err(_) if from_pool => continue,
                Ok(line) => line,
                Err(e) => return Err(DbError::Io(e)),
            };
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| DbError::Http(format!("malformed HTTP status line: '{status_line}'")))?;

            let mut content_length: Option<usize> = None;
            let mut server_closed = false;
            for _ in 0..64 {
                let line = read_bounded_line(&mut reader, 4096, deadline)?;
                if line.is_empty() || line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    let kt = k.trim();
                    if kt.eq_ignore_ascii_case("content-length") {
                        content_length = v.trim().parse::<usize>().ok();
                    } else if kt.eq_ignore_ascii_case("connection")
                        && v.trim().eq_ignore_ascii_case("close")
                    {
                        server_closed = true;
                    }
            }
        }

            let resp_body = if let Some(cl) = content_length {
                if cl > MAX_RPC_BODY_BYTES {
                    return Err(DbError::PayloadTooLarge(
                        "Multi-Raft RPC response exceeds 32 MiB".into(),
                    ));
                }
                let mut buf = vec![0u8; cl];
                if cl > 0 {
                    reader.read_exact(&mut buf)?;
                }
                if allow_keep_alive && !server_closed && reader.buffer().is_empty() {
                    self.return_pooled_stream(host_port, reader.into_inner());
                }
                buf
            } else {
                let mut buf = Vec::new();
                reader
                    .take((MAX_RPC_BODY_BYTES + 1) as u64)
                    .read_to_end(&mut buf)?;
                if buf.len() > MAX_RPC_BODY_BYTES {
                    return Err(DbError::PayloadTooLarge(
                        "Multi-Raft RPC response exceeds 32 MiB".into(),
                    ));
                }
                buf
            };
            return Ok((status_code, resp_body));
        }
        Err(DbError::Http(format!(
            "Multi-Raft RPC to {raft_addr}{path} failed after pooled connection retry"
        )))
    }

    /// Server-side HTTP dispatcher routing `/raft/group/{shard_id}/...` to `MultiRaftManager`.
    pub fn dispatch_http_request(manager: &MultiRaftManager, req: &HttpRequest) -> HttpResponse {
        if req.path == "/raft/status" && req.method == "GET" {
            return match manager.all_statuses() {
                Ok(list) => {
                    let mut m = BTreeMap::new();
                    m.insert("node_id".into(), JsonValue::Int(manager.node_id as i64));
                    m.insert(
                        "raft_addr".into(),
                        JsonValue::String(manager.self_raft_addr.clone()),
                    );
                    m.insert(
                        "shards".into(),
                        JsonValue::Array(list.iter().map(|s| s.to_json()).collect()),
                    );
                    HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
                }
                Err(e) => HttpResponse::error_json(500, &e.to_string()),
            };
        }

        let Some((shard_id, action)) = parse_group_route(&req.path) else {
            return HttpResponse::error_json(
                404,
                "unknown Multi-Raft route (expected /raft/group/{shard_id}/{action})",
            );
        };
        let Some(group) = manager.get_group(shard_id) else {
            return HttpResponse::error_json(
                404,
                &format!("shard_id {shard_id} not hosted on node {}", manager.node_id),
            );
        };

        match (req.method.as_str(), action) {
            ("POST", "request_vote") => {
                let Ok(v) = parse_json_bytes(&req.body) else {
                    return HttpResponse::error_json(400, "invalid JSON in request_vote");
                };
                let Ok(rv) = decode_request_vote_req_json(&v) else {
                    return HttpResponse::error_json(400, "malformed RequestVoteReq");
                };
                if !group.peers().contains_key(&rv.candidate_id) {
                    return HttpResponse::error_json(
                        403,
                        &format!(
                            "forbidden: candidate_id {} is not a configured peer of shard group {shard_id}",
                            rv.candidate_id
                        ),
                    );
                }
                let is_pre_vote = v
                    .get("pre_vote")
                    .and_then(|x| x.as_bool())
                    .unwrap_or(false);
                let result = if is_pre_vote {
                    group.handle_pre_vote(&rv)
                } else {
                    group.handle_request_vote(&rv)
                };
                match result {
                    Ok(resp) => match encode_request_vote_resp_json(&resp) {
                        Ok(json) => HttpResponse::json(200, json.to_canonical_string()),
                        Err(e) => HttpResponse::error_json(500, &e.to_string()),
                    },
                    Err(DbError::InvalidArgument(msg)) => HttpResponse::error_json(400, &msg),
                    Err(e) => HttpResponse::error_json(500, &e.to_string()),
                }
            }
            ("POST", "append_entries") => {
                let Ok(v) = parse_json_bytes(&req.body) else {
                    return HttpResponse::error_json(400, "invalid JSON in append_entries");
                };
                let Ok(ae) = decode_append_entries_req_json(&v) else {
                    return HttpResponse::error_json(400, "malformed AppendEntriesReq");
                };
                if !group.peers().contains_key(&ae.leader_id) {
                    return HttpResponse::error_json(
                        403,
                        &format!(
                            "forbidden: leader_id {} is not a configured peer of shard group {shard_id}",
                            ae.leader_id
                        ),
                    );
                }
                match group.handle_append_entries_deferred(&ae) {
                    Ok((resp, should_apply)) => {
                        if should_apply {
                            manager.notify_applier();
                        }
                        match encode_append_entries_resp_json(&resp) {
                            Ok(json) => HttpResponse::json(200, json.to_canonical_string()),
                            Err(e) => HttpResponse::error_json(500, &e.to_string()),
                        }
                    }
                    Err(DbError::InvalidArgument(msg)) => HttpResponse::error_json(400, &msg),
                    Err(e) => HttpResponse::error_json(500, &e.to_string()),
                }
            }
            ("POST", "install_snapshot") => {
                let Ok(v) = parse_json_bytes(&req.body) else {
                    return HttpResponse::error_json(400, "invalid JSON in install_snapshot");
                };
                let Ok((is_req, offset, total_len, done)) =
                    decode_install_snapshot_chunk_req_json(&v)
                else {
                    return HttpResponse::error_json(400, "malformed InstallSnapshotReq");
                };
                if !group.peers().contains_key(&is_req.leader_id) {
                    return HttpResponse::error_json(
                        403,
                        &format!(
                            "forbidden: leader_id {} is not a configured peer of shard group {shard_id}",
                            is_req.leader_id
                        ),
                    );
                }
                match group.handle_install_snapshot_chunk(&is_req, offset, total_len, done) {
                    Ok(resp) => match encode_install_snapshot_resp_json(&resp) {
                        Ok(json) => HttpResponse::json(200, json.to_canonical_string()),
                        Err(e) => HttpResponse::error_json(500, &e.to_string()),
                    },
                    Err(DbError::InvalidArgument(msg)) => HttpResponse::error_json(400, &msg),
                    Err(e) => HttpResponse::error_json(500, &e.to_string()),
                }
            }
            ("POST", "propose") => {
                // Check leadership BEFORE decoding the command so a non-leader receiving an
                // unknown future op returns retryable 503 NotLeader rather than client 400 (`TRA-325`).
                if let Some(nl) = group.not_leader_hint_if_not_leader() {
                    return HttpResponse::json(503, nl.to_json().to_canonical_string());
                }
                let Ok(v) = parse_json_bytes(&req.body) else {
                    return HttpResponse::error_json(400, "invalid JSON in propose");
                };
                let cmd_val = v.get("cmd").unwrap_or(&v);
                let cmd = match MultiRaftCmd::from_json(cmd_val) {
                    Ok(c) => c,
                    Err(e) => return HttpResponse::error_json(400, &e.to_string()),
                };
                // `MultiRaftCmd::from_json` also decodes committed log entries, so it is left as
                // is. A proposed `epoch_fence` must carry `new_term` as a JSON integer in
                // 0..=MAX_RAFT_TERM, the strict form the other Raft term fields use (`TRA-65`).
                if matches!(cmd, MultiRaftCmd::EpochFence { .. })
                    && let Err(e) =
                        parse_required_strict_raft_term(cmd_val, "new_term", "epoch_fence")
                {
                    return HttpResponse::error_json(400, &e.to_string());
                }
                let expected_fencing_term = match v.get("expected_fencing_term") {
                    None | Some(JsonValue::Null) => None,
                    Some(val) => match parse_strict_raft_term(
                        val,
                        "expected_fencing_term",
                        "propose",
                    ) {
                        Ok(t) => Some(t),
                        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
                    },
                };
                let timeout_ms = v
                    .get("timeout_ms")
                    .and_then(|x| x.as_u64())
                    .unwrap_or(3000)
                    .clamp(50, 30_000);
                match manager.propose_cmd_quorum(
                    shard_id,
                    cmd,
                    expected_fencing_term,
                    Duration::from_millis(timeout_ms),
                ) {
                    Ok(ProposeOutcome::Committed(receipt)) => {
                        HttpResponse::json(200, receipt.to_json().to_canonical_string())
                    }
                    Ok(ProposeOutcome::NotLeader(nl)) => {
                        HttpResponse::json(503, nl.to_json().to_canonical_string())
                    }
                    Err(e) if FencingGuard::is_stale_fencing_error(&e) => {
                        HttpResponse::error_json(403, &e.to_string())
                    }
                    Err(DbError::PermissionDenied(msg)) => {
                        if let Some(rest) = msg.strip_prefix("HTTP 401:") {
                            HttpResponse::error_json(401, rest.trim())
                        } else {
                            HttpResponse::error_json(403, &msg)
                        }
                    }
                    Err(
                        DbError::InvalidArgument(msg)
                        | DbError::QueryParse(msg)
                        | DbError::QueryExec(msg),
                    ) => HttpResponse::error_json(400, &msg),
                    Err(DbError::PayloadTooLarge(msg)) => HttpResponse::error_json(413, &msg),
                    Err(DbError::NotFound(msg)) => HttpResponse::error_json(404, &msg),
                    Err(DbError::Conflict(msg)) => HttpResponse::error_json(409, &msg),
                    Err(DbError::ResourceExhausted(msg)) => HttpResponse::error_json(503, &msg),
                    Err(e) => HttpResponse::error_json(500, &e.to_string()),
                }
            }
            ("GET", "status") => match group.status() {
                Ok(st) => HttpResponse::json(200, st.to_json().to_canonical_string()),
                Err(e) => HttpResponse::error_json(500, &e.to_string()),
            },
            ("POST", "timeout_now") => {
                let Ok(v) = parse_json_bytes(&req.body) else {
                    return HttpResponse::error_json(400, "invalid JSON in timeout_now");
                };
                let term = match parse_optional_strict_raft_term(&v, "term", "timeout_now") {
                    Ok(t) => t,
                    Err(e) => return HttpResponse::error_json(400, &e.to_string()),
                };
                let from_leader_id =
                    match parse_optional_strict_raft_u64(&v, "from_leader_id", "timeout_now") {
                        Ok(id) => id,
                        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
                    };
                if !group.peers().contains_key(&from_leader_id) {
                    return HttpResponse::error_json(
                        403,
                        &format!(
                            "forbidden: from_leader_id {from_leader_id} is not a configured peer of shard group {shard_id}"
                        ),
                    );
                }
                let target_node_id = match v.get("target_node_id") {
                    None | Some(JsonValue::Null) => None,
                    Some(val) => match parse_strict_raft_u64(val, "target_node_id", "timeout_now") {
                        Ok(id) => Some(id),
                        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
                    },
                };
                if target_node_id.is_some_and(|tid| tid != 0 && tid != group.node_id) {
                    let mut m = BTreeMap::new();
                    m.insert("accepted".into(), JsonValue::Bool(false));
                    m.insert(
                        "term".into(),
                        match encode_checked_raft_term(term, "term", "timeout_now") {
                            Ok(tv) => tv,
                            Err(e) => return HttpResponse::error_json(400, &e.to_string()),
                        },
                    );
                    m.insert("role".into(), JsonValue::String("follower".into()));
                    return HttpResponse::json(200, JsonValue::Object(m).to_canonical_string());
                }
                match group.handle_timeout_now(term, from_leader_id) {
                    Ok((accepted, new_term, role)) => {
                        if accepted {
                            manager.wake_peers();
                        }
                        let term_val = match encode_checked_raft_term(new_term, "term", "timeout_now") {
                            Ok(tv) => tv,
                            Err(e) => return HttpResponse::error_json(500, &e.to_string()),
                        };
                        let mut m = BTreeMap::new();
                        m.insert("accepted".into(), JsonValue::Bool(accepted));
                        m.insert("term".into(), term_val);
                        m.insert("role".into(), JsonValue::String(role.as_str().into()));
                        HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
                    }
                    Err(DbError::InvalidArgument(msg)) => HttpResponse::error_json(400, &msg),
                    Err(e) => HttpResponse::error_json(500, &e.to_string()),
                }
            }
            _ => HttpResponse::error_json(405, "method or action not allowed for Multi-Raft group"),
        }
    }
}

// ── Live Multi-Shard Cluster Node (`MultiRaftClusterNode`) ────────────────────────────────────────

/// Public alias matching Multi-Raft configuration naming.
pub type MultiRaftConfig = MultiRaftNodeConfig;

/// Configuration for spawning a live multiplexed `MultiRaftClusterNode`.
#[derive(Clone)]
pub struct MultiRaftNodeConfig {
    pub node_id: u64,
    pub bind_addr: String,
    pub data_dir: PathBuf,
    pub tls_server: Option<TlsServerConfig>,
    pub tls_client: Option<TlsClientConfig>,
    pub tls_server_name: String,
    pub heartbeat_ms: u64,
    pub election_timeout_ms: u64,
    pub snapshot_threshold: usize,
    /// Maximum raw bytes per chunked `InstallSnapshot` HTTP RPC (default 4 MiB).
    pub snapshot_chunk_bytes: usize,
    pub workers: usize,
    /// Optional KMS `KeyRing` propagated to every shard's `RaftNode` and streaming snapshot chunks.
    pub key_ring: Option<KeyRing>,
    /// Optional shared secret authenticating all incoming & outgoing inter-peer Raft RPCs via
    /// `X-TrajectDB-Raft-Peer-Token` (defaults to `TRAJECTDB_RAFT_PEER_TOKEN` env var if set).
    pub peer_auth_token: Option<String>,
    /// Optional explicit allowlist of client-certificate identities (SAN DNS/URI or Subject CN)
    /// permitted to authenticate over mTLS (`TRA-14`). When empty and mTLS client auth is enabled,
    /// accepted client certs must bind to a configured peer node ID or non-loopback peer hostname.
    pub allowed_peer_identities: Vec<String>,
}

impl MultiRaftNodeConfig {
    pub fn new(node_id: u64, bind_addr: impl Into<String>, data_dir: impl Into<PathBuf>) -> Self {
        Self {
            node_id,
            bind_addr: bind_addr.into(),
            data_dir: data_dir.into(),
            tls_server: None,
            tls_client: None,
            tls_server_name: "localhost".into(),
            heartbeat_ms: 40,
            election_timeout_ms: 300,
            snapshot_threshold: 4_096,
            snapshot_chunk_bytes: DEFAULT_SNAPSHOT_CHUNK_BYTES,
            workers: 8,
            key_ring: None,
            peer_auth_token: env_raft_peer_token(),
            allowed_peer_identities: Vec::new(),
        }
    }

    /// Configure explicit allowed client-certificate peer identities for mTLS binding (`TRA-14`).
    pub fn with_allowed_peer_identities(mut self, ids: Vec<String>) -> Self {
        self.allowed_peer_identities = ids
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.contains('*'))
            .collect();
        self
    }

    /// Configure the shared secret authenticating all inter-peer Multi-Raft RPCs.
    /// Rejects CR/LF at `MultiRaftClusterNode::spawn` if present (never silently drops to `None`).
    pub fn with_peer_auth_token(mut self, token: impl Into<String>) -> Self {
        let raw = token.into();
        if raw.contains('\r') || raw.contains('\n') {
            // Preserve the invalid raw token so `spawn()` fails closed instead of silently disabling auth!
            self.peer_auth_token = Some(raw);
        } else {
            let tok = raw.trim().to_string();
            self.peer_auth_token = if tok.is_empty() { None } else { Some(tok) };
        }
        self
    }

    /// Configure the Raft log auto-compaction interval (`snapshot_threshold` entries; 0 disables).
    pub fn with_snapshot_interval_entries(mut self, entries: usize) -> Self {
        self.snapshot_threshold = entries;
        self
    }

    /// Configure maximum raw bytes per chunked `InstallSnapshot` HTTP RPC (default 4 MiB).
    pub fn with_snapshot_chunk_bytes(mut self, bytes: usize) -> Self {
        self.snapshot_chunk_bytes = bytes.clamp(256, DEFAULT_SNAPSHOT_CHUNK_BYTES);
        self
    }

    /// Enable AES-256-GCM (`TAE2`) encryption-at-rest for all shard Raft logs, snapshots & chunks.
    pub fn with_key_ring(mut self, key_ring: KeyRing) -> Self {
        self.key_ring = Some(key_ring);
        self
    }
}

struct AuthenticatedMtlsPeer {
    bound_node_ids: HashSet<u64>,
}

/// Live multi-shard Raft cluster node hosting N independent `ShardRaftGroup`s over ONE TCP/mTLS
/// socket, with per-peer non-blocking replication workers and a unified election/check-quorum timer.
pub struct MultiRaftClusterNode {
    pub node_id: u64,
    pub addr: String,
    manager: Arc<MultiRaftManager>,
    transport: Arc<MultiRaftTransport>,
    heartbeat_ms: u64,
    election_timeout_ms: u64,
    snapshot_threshold: usize,
    key_ring: Option<KeyRing>,
    peer_auth_token: Option<String>,
    allowed_peer_identities: Vec<String>,
    partitioned: Arc<AtomicBool>,
    test_delay_next_propose_ms: Arc<std::sync::atomic::AtomicU64>,
    test_drop_next_propose_reply: Arc<AtomicBool>,
    stopping: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    spawned_peers: Mutex<HashSet<(u64, String)>>,
    joins: Mutex<Vec<thread::JoinHandle<()>>>,
}

impl MultiRaftClusterNode {
    /// Bind the multiplexed Multi-Raft listener socket and start HTTP workers + election timer.
    /// Call `add_shard(...)` afterwards to attach each shard's consensus group.
    pub fn spawn(cfg: MultiRaftNodeConfig) -> Result<Arc<Self>> {
        if cfg
            .peer_auth_token
            .as_deref()
            .is_some_and(|t| t.contains('\r') || t.contains('\n'))
        {
            return Err(DbError::InvalidArgument(
                "invalid Multi-Raft peer_auth_token: CR/LF control characters are forbidden".into(),
            ));
        }
        let listener = TcpListener::bind(&cfg.bind_addr).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("cannot bind --multi-raft-bind {}: {e}", cfg.bind_addr),
            )
        })?;
        let local_addr = listener.local_addr()?.to_string();
        listener.set_nonblocking(true)?;

        let manager = Arc::new(MultiRaftManager::new(
            cfg.node_id,
            cfg.data_dir.clone(),
            local_addr.clone(),
        ));
        let transport = Arc::new(
            MultiRaftTransport::new(cfg.tls_client.clone(), cfg.tls_server_name.clone())
                .with_snapshot_chunk_bytes(cfg.snapshot_chunk_bytes)
                .with_key_ring(cfg.key_ring.clone())
                .with_peer_auth_token(cfg.peer_auth_token.clone()),
        );
        let partitioned = Arc::new(AtomicBool::new(false));
        let stopping = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(AtomicBool::new(false));

        let shared = Arc::new(Self {
            node_id: cfg.node_id,
            addr: local_addr,
            manager,
            transport,
            heartbeat_ms: cfg.heartbeat_ms.max(15),
            election_timeout_ms: cfg.election_timeout_ms.max(60),
            snapshot_threshold: cfg.snapshot_threshold,
            key_ring: cfg.key_ring,
            peer_auth_token: cfg.peer_auth_token,
            allowed_peer_identities: cfg.allowed_peer_identities,
            partitioned,
            test_delay_next_propose_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            test_drop_next_propose_reply: Arc::new(AtomicBool::new(false)),
            stopping,
            shutdown,
            spawned_peers: Mutex::new(HashSet::new()),
            joins: Mutex::new(Vec::new()),
        });

        let worker_count = cfg.workers.clamp(2, 64);
        let (consensus_tx, consensus_rx) = std::sync::mpsc::sync_channel::<TcpStream>(256);
        let consensus_rx = Arc::new(Mutex::new(consensus_rx));
        let (propose_tx, propose_rx) =
            std::sync::mpsc::sync_channel::<(MaybeTlsStream, HttpRequest)>(256);
        let propose_rx = Arc::new(Mutex::new(propose_rx));
        let mut joins = Vec::new();

        // 1a. Dedicated fast ingress + consensus RPC worker pool (`request_vote`, `append_entries`,
        // `install_snapshot`, `status`). Blocking `propose` RPCs are handed off immediately to Pool 1b
        // so concurrent client proposals can NEVER starve Raft heartbeats or elections (Audit #9)!
        for _ in 0..worker_count {
            let rx_w = consensus_rx.clone();
            let ptx = propose_tx.clone();
            let me = shared.clone();
            let tls_s = cfg.tls_server.clone();
            joins.push(thread::spawn(move || {
                loop {
                    let stream = {
                        let Ok(g) = rx_w.lock() else {
                            break;
                        };
                        g.recv()
                    };
                    match stream {
                        Ok(s) => {
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                me.handle_connection(s, tls_s.as_ref(), &ptx);
                            }));
                        }
                        Err(_) => break,
                    }
                }
            }));
        }
        // Drop original sender so Pool 1b closes cleanly as soon as Pool 1a finishes draining!
        drop(propose_tx);

        // 1b. Dedicated blocking client `propose` worker pool (isolated from consensus RPCs, with
        // per-request socket write timeout matched to the proposal's `timeout_ms`!).
        for _ in 0..worker_count {
            let rx_p = propose_rx.clone();
            let me = shared.clone();
            joins.push(thread::spawn(move || {
                loop {
                    let item = {
                        let Ok(g) = rx_p.lock() else {
                            break;
                        };
                        g.recv()
                    };
                    match item {
                        Ok((transport, req)) => {
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                me.handle_propose_connection(transport, req);
                            }));
                        }
                        Err(_) => break,
                    }
                }
            }));
        }

        // 2. Non-blocking accept loop
        let sd_accept = shared.shutdown.clone();
        joins.push(thread::spawn(move || {
            while !sd_accept.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = consensus_tx.try_send(stream);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            drop(consensus_tx);
        }));

        // 3. Dedicated async state-machine applier thread (keeps TrajectDb WAL/fsync completely OFF
        // the Raft heartbeat & RPC paths so disk spikes NEVER trigger spurious election storms!)
        let me_apply = shared.clone();
        joins.push(thread::spawn(move || {
            let mut last_apply_seq = 0u64;
            while !me_apply.shutdown.load(Ordering::SeqCst) {
                for group in me_apply.manager.all_groups() {
                    if me_apply.shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    let _ = group.apply_committed();
                }
                me_apply
                    .manager
                    .wait_apply_wake(&mut last_apply_seq, Duration::from_millis(25));
            }
        }));

        // 4. Unified non-blocking election timeout & Leader Check-Quorum timer thread (ZERO network I/O!)
        let me_timer = shared.clone();
        joins.push(thread::spawn(move || {
            while !me_timer.shutdown.load(Ordering::SeqCst) {
                let mut any_wake = false;
                for group in me_timer.manager.all_groups() {
                    let (w, _) = group.tick_timer();
                    if w {
                        any_wake = true;
                    }
                }
                if any_wake {
                    me_timer.manager.wake_peers();
                }
                thread::sleep(Duration::from_millis(12));
            }
        }));

        if let Ok(mut g) = shared.joins.lock() {
            *g = joins;
        }
        Ok(shared)
    }

    pub fn addr(&self) -> &str {
        &self.addr
    }

    pub fn node_id(&self) -> u64 {
        self.node_id
    }

    pub fn manager(&self) -> &Arc<MultiRaftManager> {
        &self.manager
    }

    pub fn transport(&self) -> &Arc<MultiRaftTransport> {
        &self.transport
    }

    /// Attach a shard consensus group to this node and dynamically spawn per-peer replication workers.
    pub fn add_shard(
        self: &Arc<Self>,
        shard_id: u32,
        peers: HashMap<u64, String>,
        db: Arc<TrajectDb>,
        external_fencing_guard: Option<Arc<FencingGuard>>,
    ) -> Result<Arc<ShardRaftGroup>> {
        let mut cfg = ShardRaftConfig::new(
            shard_id,
            self.node_id,
            self.addr.clone(),
            peers,
            self.manager.data_dir.clone(),
            db,
        );
        cfg.heartbeat_ms = self.heartbeat_ms;
        cfg.election_timeout_ms = self.election_timeout_ms;
        cfg.snapshot_threshold = self.snapshot_threshold;
        cfg.external_fencing_guard = external_fencing_guard;
        cfg.key_ring = self.key_ring.clone();
        self.add_shard_with_config(cfg)
    }

    /// Attach a shard consensus group using a custom `ShardRaftConfig`.
    pub fn add_shard_with_config(
        self: &Arc<Self>,
        mut cfg: ShardRaftConfig,
    ) -> Result<Arc<ShardRaftGroup>> {
        cfg.node_id = self.node_id;
        cfg.self_raft_addr = self.addr.clone();
        if cfg.key_ring.is_none() {
            cfg.key_ring = self.key_ring.clone();
        }
        let peer_pairs: Vec<(u64, String)> = cfg
            .peers
            .iter()
            .map(|(&pid, addr)| (pid, addr.clone()))
            .collect();
        let group = self.manager.open_and_add_shard(cfg)?;
        for (pid, paddr) in peer_pairs {
            self.ensure_peer_worker(pid, paddr);
        }
        self.manager.wake_peers();
        Ok(group)
    }

    fn ensure_peer_worker(self: &Arc<Self>, peer_id: u64, peer_addr: String) {
        let key = (peer_id, peer_addr.clone());
        let should_spawn = match self.spawned_peers.lock() {
            Ok(mut set) => set.insert(key),
            Err(_) => false,
        };
        if !should_spawn {
            return;
        }
        let me = self.clone();
        let hb_dur = Duration::from_millis(self.heartbeat_ms);
        let handle = thread::spawn(move || {
            let mut last_wake_seq = 0u64;
            let mut consecutive_failures: u32 = 0;
            let mut backoff_until: Option<Instant> = None;
            while !me.shutdown.load(Ordering::SeqCst) {
                let backed_off = backoff_until.is_some_and(|until| Instant::now() < until);
                if !me.partitioned.load(Ordering::Acquire) && !backed_off {
                    let mut wake_all = false;
                    let mut had_transport_error = false;
                    let mut had_transport_ok = false;
                    for group in me.manager.all_groups() {
                        if !group.peers().contains_key(&peer_id) {
                            continue;
                        }
                        // Bounded catch-up burst (up to 8 quick rounds) for fast log backtrack / InstallSnapshot!
                        for _burst in 0..8 {
                            if me.shutdown.load(Ordering::SeqCst)
                                || me.partitioned.load(Ordering::Acquire)
                            {
                                break;
                            }
                            let Some(rpc) = group.next_peer_rpc(peer_id) else {
                                break;
                            };
                            match rpc {
                                PeerGroupRpc::PreVote(req, round) => {
                                    match me.transport.send_pre_vote_with_caps(
                                        &peer_addr,
                                        group.shard_id,
                                        &req,
                                    ) {
                                        Ok((resp, caps)) => {
                                            had_transport_ok = true;
                                            group.record_peer_supported_ops(peer_id, caps);
                                            if group.on_pre_vote_response(peer_id, round, &resp) {
                                                wake_all = true;
                                                // Promoted to real election: immediately continue burst
                                                // to send the real `RequestVote` without waiting a tick!
                                                continue;
                                            }
                                        }
                                        Err(_) => {
                                            had_transport_error = true;
                                        }
                                    }
                                    break;
                                }
                                PeerGroupRpc::Vote(req) => {
                                    match me.transport.send_request_vote_with_caps(
                                        &peer_addr,
                                        group.shard_id,
                                        &req,
                                    ) {
                                        Ok((resp, caps)) => {
                                            had_transport_ok = true;
                                            group.record_peer_supported_ops(peer_id, caps);
                                            if group.on_vote_response(peer_id, &resp) {
                                                wake_all = true;
                                            }
                                        }
                                        Err(_) => {
                                            had_transport_error = true;
                                        }
                                    }
                                    break;
                                }
                                PeerGroupRpc::Append(req) => {
                                    let req_term = req.term;
                                    let sent_at = Instant::now();
                                    if let Ok((resp, caps)) = me.transport.send_append_entries_with_caps(
                                        &peer_addr,
                                        group.shard_id,
                                        &req,
                                    ) {
                                        had_transport_ok = true;
                                        group.record_peer_supported_ops(peer_id, caps);
                                        let (cont, commit_adv) = group.on_append_response(
                                            peer_id, req_term, sent_at, &resp,
                                        );
                                        if commit_adv {
                                            me.manager.notify_applier();
                                            wake_all = true;
                                        }
                                        if !cont {
                                            break;
                                        }
                                    } else {
                                        had_transport_error = true;
                                        break;
                                    }
                                }
                                PeerGroupRpc::Snapshot(req) => {
                                    let req_term = req.term;
                                    let last_inc = req.last_included_index;
                                    let sent_at = Instant::now();
                                    if let Ok(resp) = me.transport.send_install_snapshot_with_keyring(
                                        &peer_addr,
                                        group.shard_id,
                                        &req,
                                        group.key_ring().or(me.key_ring.as_ref()),
                                    ) {
                                        had_transport_ok = true;
                                        let (cont, commit_adv) = group.on_install_snapshot_response(
                                            peer_id, req_term, last_inc, sent_at, &resp,
                                        );
                                        if commit_adv {
                                            me.manager.notify_applier();
                                            wake_all = true;
                                        }
                                        if !cont {
                                            break;
                                        }
                                    } else {
                                        had_transport_error = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if had_transport_ok {
                        consecutive_failures = 0;
                        backoff_until = None;
                    } else if had_transport_error {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        let mult = 1u32 << consecutive_failures.min(3);
                        let delay = hb_dur
                            .saturating_mul(mult)
                            .min(Duration::from_millis(400));
                        backoff_until = Some(Instant::now() + delay);
                    }
                    if wake_all {
                        me.manager.wake_peers();
                    }
                }
                let wait_dur = match backoff_until {
                    Some(until) => until
                        .saturating_duration_since(Instant::now())
                        .max(Duration::from_millis(5))
                        .min(Duration::from_millis(400)),
                    None => hb_dur,
                };
                me.manager.wait_peer_wake(&mut last_wake_seq, wait_dur);
            }
        });
        if let Ok(mut g) = self.joins.lock() {
            g.push(handle);
        }
    }

    fn handle_connection(
        &self,
        stream: TcpStream,
        tls_s: Option<&TlsServerConfig>,
        propose_tx: &std::sync::mpsc::SyncSender<(MaybeTlsStream, HttpRequest)>,
    ) {
        if self.partitioned.load(Ordering::Acquire) {
            // Simulate complete network partition drop on incoming TCP!
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let transport = match tls_s {
            Some(tcfg) => match tcfg.accept_with_deadline(stream, deadline) {
                Ok(ts) => ts,
                Err(_) => return,
            },
            None => MaybeTlsStream::Plain(stream),
        };
        // Enforce cryptographic mTLS peer identity binding (`TRA-14`): any CA-signed cert whose
        // SAN/CN is NOT bound to a configured peer node ID / hostname / explicit allowlist is rejected,
        // and consensus RPCs cross-check the JSON sender ID against the authenticated cert's bound node ID!
        let mtls_peer = if tls_s.is_some_and(|t| t.require_client_auth) {
            match self.verify_mtls_peer_identity(&transport) {
                Some(peer) => Some(peer),
                None => {
                    // Drain the client's first HTTP request before replying 403 and closing so
                    // TLS clients writing a request body do not hit EPIPE/Broken pipe mid-write.
                    let mut reject_reader = BufReader::with_capacity(4096, transport);
                    let _ = read_http_request_from_reader_raw(
                        &mut reject_reader,
                        Duration::from_millis(250),
                        false,
                    );
                    let _ = write_http_response(
                        reject_reader.get_mut(),
                        HttpResponse::error_json(
                            403,
                            "forbidden: client TLS certificate identity is not bound to any configured Multi-Raft peer",
                        ),
                        false,
                        None,
                    );
                    let _ = reject_reader.get_mut().flush();
                    return;
                }
            }
        } else {
            None
        };
        let mut reader = BufReader::with_capacity(16 * 1024, transport);
        for req_seq in 0..512u32 {
            if self.shutdown.load(Ordering::SeqCst) || self.partitioned.load(Ordering::Acquire) {
                return;
            }
            let read_timeout = if req_seq == 0 {
                Duration::from_secs(5)
            } else {
                Duration::from_millis(400)
            };
            let mut parsed =
                match read_http_request_from_reader_raw(&mut reader, read_timeout, req_seq > 0) {
                    Ok(Some(p)) => p,
                    Ok(None) => return,
                    Err((status, msg)) => {
                        let _ = write_http_response(
                            reader.get_mut(),
                            HttpResponse::error_json(status, &msg),
                            false,
                            None,
                        );
                        return;
                    }
                };
            // The mTLS peer is already bound to a configured node; decode before the sender-binding
            // check so it never inspects a compressed body.
            if mtls_peer.is_some()
                && let Err((status, msg)) = parsed.req.decode_content_encoding()
            {
                let _ = write_http_response(
                    reader.get_mut(),
                    HttpResponse::error_json(status, &msg),
                    false,
                    None,
                );
                return;
            }
        if let Some(ref peer) = mtls_peer
            && let Err(msg) = self.verify_rpc_sender_binding(peer, &parsed.req)
        {
            let _ = write_http_response(
                reader.get_mut(),
                HttpResponse::error_json(403, &msg),
                false,
                None,
            );
            return;
        }
        if self.partitioned.load(Ordering::Acquire) {
            let _ = write_http_response(
                reader.get_mut(),
                HttpResponse::error_json(503, "node network partitioned"),
                false,
                None,
            );
            return;
        }
        if let Some(ref expected_token) = self.peer_auth_token {
            let provided = parsed
                .req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(RAFT_PEER_TOKEN_HEADER))
                .map(|(_, v)| v.trim());
                let authorized = provided
                    .is_some_and(|v| constant_time_eq(v.as_bytes(), expected_token.as_bytes()));
            if !authorized {
                let _ = write_http_response(
                    reader.get_mut(),
                    HttpResponse::error_json(
                        401,
                        "unauthorized: invalid or missing X-TrajectDB-Raft-Peer-Token",
                    ),
                    false,
                    None,
                );
                return;
            }
        }
            // Without mTLS, decompress the request body only after the peer-token check.
            if mtls_peer.is_none()
                && let Err((status, msg)) = parsed.req.decode_content_encoding()
            {
                let _ = write_http_response(
                    reader.get_mut(),
                    HttpResponse::error_json(status, &msg),
                    false,
                    None,
                );
                return;
            }
            // Offload blocking `POST /raft/group/{shard_id}/propose` RPCs onto the dedicated propose
            // worker pool so consensus RPCs (`append_entries`/`request_vote`/`install_snapshot`) NEVER
            // block or deadlock behind concurrent client proposals (Audit #9)!
            let is_propose = parsed.req.method == "POST"
                && parse_group_route(&parsed.req.path).is_some_and(|(_, act)| act == "propose");
            if is_propose {
                let is_ro = parsed.req.headers.iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("x-trajectdb-read-only")
                        && matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
                });
                if is_ro {
                    let _ = write_http_response(
                        reader.get_mut(),
                        HttpResponse::error_json(
                            403,
                            "read-only request: Multi-Raft write proposals are not permitted",
                        ),
                        false,
                        None,
                    );
                    return;
                }
            let transport = reader.into_inner();
            if let Err(
                std::sync::mpsc::TrySendError::Full((mut t, _))
                | std::sync::mpsc::TrySendError::Disconnected((mut t, _)),
            ) = propose_tx.try_send((transport, parsed.req))
            {
                let _ = write_http_response(
                    &mut t,
                    HttpResponse::error_json(503, "propose worker pool saturated; retry"),
                    false,
                    None,
                );
            }
            return;
        }
            let wants_keep_alive = parsed.req.headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("connection") && v.trim().eq_ignore_ascii_case("keep-alive")
            }) && req_seq + 1 < 512;
            let resp = MultiRaftTransport::dispatch_http_request(&self.manager, &parsed.req);
            if write_http_response(reader.get_mut(), resp, wants_keep_alive, None).is_err()
                || !wants_keep_alive
            {
                return;
            }
        }
    }

    /// Verify that an mTLS client certificate is bound to a configured Multi-Raft peer identity
    /// (`TRA-14`), returning the bound node IDs so consensus RPCs (`request_vote`, `append_entries`,
    /// `install_snapshot`, `timeout_now`) strictly cross-check the RPC sender ID against the
    /// authenticated peer certificate:
    /// - Wildcard SANs/CNs (`*`) are always rejected; IP-only SANs are not matched for identity binding.
    /// - Host DNS SANs matching a configured peer host in `--multi-raft-peers` bind to that peer's
    ///   configured node ID(s).
    /// - `--multi-raft-allowed-peers` supports both explicit `<node_id>=<identity>` bindings and
    ///   bare `<identity>` entries (whose node IDs are inferred from configured peer hostnames or
    ///   canonical `node-<id>` / `trajectdb-shard-<sid>-<id>` / SPIFFE labels; unbound identities
    ///   such as a coordinator client cert may call `/raft/status` and `/propose` but are rejected
    ///   on consensus RPCs).
    /// - The local node's own `node_id` is never accepted as an inbound remote peer when remote
    ///   peers are configured, and is always refused on inbound consensus RPCs.
    fn verify_mtls_peer_identity(
        &self,
        transport: &MaybeTlsStream,
    ) -> Option<AuthenticatedMtlsPeer> {
        let (sans, cns) = transport.peer_cert_identities()?;
        let mut dns_or_cn: Vec<&str> = Vec::with_capacity(sans.len() + cns.len());
        let mut uri_sans: Vec<&str> = Vec::new();
        for (tag, val) in &sans {
            if !val.contains('*') && !val.is_empty() {
                if *tag == 0x82 {
                    dns_or_cn.push(val.as_str());
                } else if *tag == 0x86 {
                    uri_sans.push(val.as_str());
                }
            }
        }
        for cn in &cns {
            if !cn.contains('*') && !cn.is_empty() {
                dns_or_cn.push(cn.as_str());
            }
        }
        if dns_or_cn.is_empty() && uri_sans.is_empty() {
            return None;
        }

        let mut remote_node_ids: HashSet<u64> = HashSet::new();
        let mut remote_shard_nodes: Vec<(u32, u64)> = Vec::new();
        let mut host_to_node_ids: HashMap<String, HashSet<u64>> = HashMap::new();
        for g in self.manager.all_groups() {
            for (&pid, addr) in g.peers() {
                if pid == self.node_id {
                    continue;
                }
                remote_node_ids.insert(pid);
                remote_shard_nodes.push((g.shard_id, pid));
                let stripped = addr
                    .trim()
                    .trim_start_matches("https://")
                    .trim_start_matches("http://");
                let host = if let Some(rest) = stripped.strip_prefix('[') {
                    rest.split(']').next().unwrap_or("")
                } else {
                    stripped.split(':').next().unwrap_or("")
                };
                let hlow = host.trim().to_ascii_lowercase();
                if !hlow.is_empty()
                    && hlow != "localhost"
                    && hlow != "127.0.0.1"
                    && hlow != "::1"
                    && hlow != "0.0.0.0"
                {
                    host_to_node_ids.entry(hlow).or_default().insert(pid);
                }
            }
        }
        let infer_node_ids_for_identity = |id_str: &str, is_uri: bool| -> HashSet<u64> {
            let mut out = HashSet::new();
            let low = id_str.to_ascii_lowercase();
            if is_uri {
                if !low.starts_with("spiffe://") {
                    return out;
                }
                for &nid in &remote_node_ids {
                    if low.ends_with(&format!("/node-{nid}"))
                        || low.ends_with(&format!("/trajectdb-{nid}"))
                        || low.ends_with(&format!("/trajectdb-node-{nid}"))
                    {
                        out.insert(nid);
                    }
                }
                return out;
            }
            if let Some(pids) = host_to_node_ids.get(&low) {
                out.extend(pids.iter().copied());
            }
            for &nid in &remote_node_ids {
                if low == format!("node-{nid}")
                    || low == format!("multi-raft-node-{nid}")
                    || low == format!("trajectdb-node-{nid}")
                    || low == format!("trajectdb-{nid}")
                {
                    out.insert(nid);
                }
            }
            for &(sid, nid) in &remote_shard_nodes {
                if low == format!("trajectdb-shard-{sid}-{nid}")
                    || low == format!("shard-{sid}-node-{nid}")
                {
                    out.insert(nid);
                }
            }
            out
        };

        if !self.allowed_peer_identities.is_empty() {
            let mut matched = false;
            let mut bound_node_ids: HashSet<u64> = HashSet::new();
            for entry in &self.allowed_peer_identities {
                let (explicit_nid, expected_id) = match entry.split_once('=') {
                    Some((lhs, rhs)) if !rhs.is_empty() => match lhs.trim().parse::<u64>() {
                        Ok(nid) if nid > 0 => (Some(nid), rhs.trim()),
                        _ => (None, entry.as_str()),
                    },
                    _ => (None, entry.as_str()),
                };
                if expected_id.is_empty() || expected_id.contains('*') {
                    continue;
                }
                for p in &dns_or_cn {
                    if expected_id.eq_ignore_ascii_case(p) {
                        matched = true;
                        if let Some(nid) = explicit_nid {
                            if nid != self.node_id && remote_node_ids.contains(&nid) {
                                bound_node_ids.insert(nid);
                            }
                        } else {
                            bound_node_ids.extend(infer_node_ids_for_identity(p, false));
                        }
                    }
                }
                for p in &uri_sans {
                    if expected_id.eq_ignore_ascii_case(p) {
                        matched = true;
                        if let Some(nid) = explicit_nid {
                            if nid != self.node_id && remote_node_ids.contains(&nid) {
                                bound_node_ids.insert(nid);
                            }
                        } else {
                            bound_node_ids.extend(infer_node_ids_for_identity(p, true));
                        }
                    }
                }
            }
            return if matched {
                Some(AuthenticatedMtlsPeer { bound_node_ids })
            } else {
                None
            };
        }

        let mut bound_node_ids: HashSet<u64> = HashSet::new();
        for id_str in &dns_or_cn {
            bound_node_ids.extend(infer_node_ids_for_identity(id_str, false));
        }
        for uri in &uri_sans {
            bound_node_ids.extend(infer_node_ids_for_identity(uri, true));
        }

        // Single-node local self-check fallback (ONLY when zero remote peers are configured):
        // allow local node's own identity for `/raft/status` & `/propose`, while consensus RPCs
        // remain unconditionally blocked for `self.node_id` in `verify_rpc_sender_binding`.
        if bound_node_ids.is_empty() && remote_node_ids.is_empty() {
            let self_nid = self.node_id;
            let matches_self = dns_or_cn.iter().any(|s| {
                let low = s.to_ascii_lowercase();
                low == format!("node-{self_nid}")
                    || low == format!("multi-raft-node-{self_nid}")
                    || low == format!("trajectdb-node-{self_nid}")
                    || low == format!("trajectdb-{self_nid}")
            });
            if matches_self {
                bound_node_ids.insert(self_nid);
            }
        }

        if bound_node_ids.is_empty() {
            None
        } else {
            Some(AuthenticatedMtlsPeer { bound_node_ids })
        }
    }

    /// Enforce cryptographic sender-ID and shard-group membership binding on ALL inbound Raft
    /// consensus RPCs (`request_vote`, `append_entries`, `install_snapshot`, and `timeout_now`):
    /// the client certificate MUST be bound to the claimed remote peer node ID (`candidate_id` /
    /// `leader_id` / `from_leader_id`), that sender MUST be a configured peer of the target
    /// `shard_id` group, and MUST NEVER impersonate `self.node_id`.
    fn verify_rpc_sender_binding(
        &self,
        peer: &AuthenticatedMtlsPeer,
        req: &HttpRequest,
    ) -> std::result::Result<(), String> {
        let Some((shard_id, action)) = parse_group_route(&req.path) else {
            return Ok(());
        };
        let sender_field = match action {
            "request_vote" => "candidate_id",
            "append_entries" | "install_snapshot" => "leader_id",
            "timeout_now" => "from_leader_id",
            _ => return Ok(()),
        };
        let claimed_id = parse_json_bytes(&req.body)
            .ok()
            .and_then(|v| v.get(sender_field).and_then(|x| x.as_u64()));
        let Some(sender_id) = claimed_id else {
            return Ok(());
        };
        if sender_id == self.node_id {
            return Err(format!(
                "forbidden: inbound consensus RPC {action} impersonates local node_id {}",
                self.node_id
            ));
        }
        let Some(group) = self.manager.get_group(shard_id) else {
            return Err(format!(
                "forbidden: shard group {shard_id} not hosted on node {}",
                self.node_id
            ));
        };
        if !group.peers().contains_key(&sender_id) {
            return Err(format!(
                "forbidden: sender node_id {sender_id} is not a configured peer of shard group {shard_id}"
            ));
        }
        if peer.bound_node_ids.is_empty() || !peer.bound_node_ids.contains(&sender_id) {
            return Err(format!(
                "forbidden: mTLS certificate node binding {:?} does not match RPC {sender_field}={sender_id}",
                peer.bound_node_ids
            ));
        }
        // Reject certificates bound ONLY to our own local node_id on any consensus RPC.
        if peer.bound_node_ids.iter().all(|&id| id == self.node_id) {
            return Err(format!(
                "forbidden: local node_id {} certificate cannot send inbound consensus RPC {action}",
                self.node_id
            ));
        }
        Ok(())
    }

    fn handle_propose_connection(&self, mut transport: MaybeTlsStream, req: HttpRequest) {
        if self.partitioned.load(Ordering::Acquire) {
            let _ = write_http_response(
                &mut transport,
                HttpResponse::error_json(503, "node network partitioned"),
                false,
                None,
            );
            return;
        }
        // Match socket write timeout to the client's proposal wait window (+ 2s slack) so long
        // quorum proposals (up to 30s) never hit a stale 2s ingress write timeout (Audit #9)!
        let timeout_ms = parse_json_bytes(&req.body)
            .ok()
            .and_then(|v| v.get("timeout_ms").and_then(|x| x.as_u64()))
            .unwrap_or(3000)
            .clamp(50, 30_000);
        let _ = transport.set_write_timeout(Some(Duration::from_millis(timeout_ms + 2_000)));
        let delay_ms = self.test_delay_next_propose_ms.swap(0, Ordering::AcqRel);
        if delay_ms > 0 {
            thread::sleep(Duration::from_millis(delay_ms));
        }
        let resp = MultiRaftTransport::dispatch_http_request(&self.manager, &req);
        if self
            .test_drop_next_propose_reply
            .swap(false, Ordering::AcqRel)
        {
            return;
        }
        let _ = write_http_response(&mut transport, resp, false, None);
    }

    pub fn shard_group(&self, shard_id: u32) -> Option<Arc<ShardRaftGroup>> {
        self.manager.get_group(shard_id)
    }

    pub fn shard_status(&self, shard_id: u32) -> Result<ShardGroupStatus> {
        let g = self
            .manager
            .get_group(shard_id)
            .ok_or_else(|| DbError::NotFound(format!("shard {shard_id} not hosted")))?;
        g.status()
    }

    pub fn propose_span_batch_quorum(
        &self,
        shard_id: u32,
        spans: Vec<Span>,
        timeout: Duration,
    ) -> Result<ProposeOutcome> {
        self.manager
            .propose_span_batch_quorum(shard_id, spans, timeout)
    }

    pub fn propose_score_batch_quorum(
        &self,
        shard_id: u32,
        scores: Vec<EvalScore>,
        timeout: Duration,
    ) -> Result<ProposeOutcome> {
        self.manager
            .propose_score_batch_quorum(shard_id, scores, timeout)
    }

    pub fn force_compact_snapshot(&self, shard_id: u32) -> Result<u64> {
        self.manager.force_compact_snapshot(shard_id)
    }

    pub fn max_append_entries_body_bytes(&self) -> usize {
        self.transport.max_append_entries_body_bytes()
    }

    pub fn append_entries_rpcs_sent(&self) -> u64 {
        self.transport.append_entries_rpcs_sent()
    }

    /// Fault-injection toggle simulating a symmetric network partition isolating this node.
    pub fn set_partitioned(&self, partitioned: bool) {
        let prev = self.partitioned.swap(partitioned, Ordering::SeqCst);
        if prev && !partitioned {
            self.manager.wake_peers();
        }
    }

    pub fn is_partitioned(&self) -> bool {
        self.partitioned.load(Ordering::Acquire)
    }

    #[doc(hidden)]
    pub fn set_test_delay_next_propose_ms(&self, ms: u64) {
        self.test_delay_next_propose_ms.store(ms, Ordering::Release);
    }

    #[doc(hidden)]
    pub fn set_test_drop_next_propose_reply(&self, drop_once: bool) {
        self.test_drop_next_propose_reply
            .store(drop_once, Ordering::Release);
    }

    /// Gracefully transfer leadership of EVERY Raft shard group currently led by this node
    /// to its highest-`match_index` healthy follower via Raft §3.10 `TimeoutNow`, waiting up to
    /// `timeout` for the transferee to assume leadership so rolling restarts avoid election-timeout
    /// write stalls!
    ///
    /// Returns the number of shard groups whose leadership transferred cleanly.
    pub fn transfer_all_leaderships_gracefully(&self, timeout: Duration) -> usize {
        if self.partitioned.load(Ordering::Acquire) || self.shutdown.load(Ordering::Acquire) {
            return 0;
        }
        type LeaderTransferGroup = (Arc<ShardRaftGroup>, u64, u64, Vec<TransferCandidate>);
        let leader_groups: Vec<LeaderTransferGroup> = self
            .manager
            .all_groups()
            .into_iter()
            .filter_map(|g| {
                let (term, commit_idx, cands) = g.transfer_readiness()?;
                if cands.is_empty() {
                    None
                } else {
                    Some((g, term, commit_idx, cands))
                }
            })
            .collect();
        if leader_groups.is_empty() {
            return 0;
        }

        // Trigger immediate AppendEntries replication flush across all peers before transfer.
        self.manager.wake_peers();

        let deadline = Instant::now() + timeout;
        let transferred = std::sync::atomic::AtomicUsize::new(0);
        thread::scope(|scope| {
            for (group, _prev_term, _prev_commit, _candidates) in &leader_groups {
                let tr = &transferred;
                scope.spawn(move || {
                    // Wait (bounded by `deadline`) for at least one healthy follower to catch up
                    // to `commit_index` BEFORE stepping down or sending `TimeoutNow` (`TRA-155`).
                    let mut ready_targets: Option<(u64, Vec<TransferCandidate>)> = None;
                    while Instant::now() < deadline
                        && !self.shutdown.load(Ordering::Acquire)
                    {
                        let Some((cur_term, _cur_commit, targets)) =
                            group.healthy_caught_up_transfer_targets()
                        else {
                            // No longer leader
                            return;
                        };
                        if !targets.is_empty() {
                            ready_targets = Some((cur_term, targets));
                            break;
                        }
                        self.manager.wake_peers();
                        thread::sleep(Duration::from_millis(10));
                    }

                    if Instant::now() >= deadline || self.shutdown.load(Ordering::Acquire) {
                        return;
                    }

                    // Final readiness refresh right before stepping down
                    let Some((term, caught_up_targets)) = group
                        .healthy_caught_up_transfer_targets()
                        .map(|(t, _, c)| (t, c))
                        .or(ready_targets)
                    else {
                        return;
                    };
                    if caught_up_targets.is_empty() {
                        // No healthy follower has caught up to `commit_index`: abort transfer and remain leader.
                        return;
                    }

                    // Step down voluntarily now that at least one target is caught up to `commit_index`
                    // so this leader stops accepting new writes and immediately grants its vote!
                    group.step_down_for_transfer();

                    let mut accepted_target: Option<(u64, String)> = None;
                    for (peer_id, peer_addr, _match_idx) in &caught_up_targets {
                        let now = Instant::now();
                        if now >= deadline || self.shutdown.load(Ordering::Acquire) {
                            return;
                        }
                        let rem = deadline
                            .saturating_duration_since(now)
                            .min(Duration::from_millis(500));
                        if self
                            .transport
                            .send_timeout_now_with_timeout(
                                peer_addr,
                                group.shard_id,
                                term,
                                self.node_id,
                                *peer_id,
                                rem,
                            )
                            .unwrap_or(false)
                        {
                            accepted_target = Some((*peer_id, peer_addr.clone()));
                            break;
                        }
                    }

                    let Some((_target_id, target_addr)) = accepted_target else {
                        // All peers unreachable (e.g., final node stopping during cluster teardown)
                        return;
                    };

                    while Instant::now() < deadline && !self.shutdown.load(Ordering::Acquire) {
                        if group.observed_new_leader(term).is_some() {
                            tr.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                        if let Ok(st) = self.transport.send_status(&target_addr, group.shard_id)
                            && st.role == RaftRole::Leader
                            && st.current_term > term
                            && st.node_id != self.node_id
                        {
                            tr.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                        thread::sleep(Duration::from_millis(15));
                    }
                    // Final status probe at deadline
                    if group.observed_new_leader(term).is_some()
                        || self
                            .transport
                            .send_status(&target_addr, group.shard_id)
                            .is_ok_and(|st| {
                                st.role == RaftRole::Leader
                                    && st.current_term > term
                                    && st.node_id != self.node_id
                            })
                    {
                        tr.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
        });
        transferred.load(Ordering::Relaxed)
    }

    /// Gracefully transfer leadership of any led shard groups, then shut down listener, RPC
    /// workers, peer replication threads, applier, and election timer, draining all remaining
    /// committed entries before releasing group handles.
    pub fn stop(&self) {
        if !self.stopping.swap(true, Ordering::SeqCst) {
            let _ = self.transfer_all_leaderships_gracefully(Duration::from_millis(800));
        }
        if !self.shutdown.swap(true, Ordering::SeqCst) {
            let _ = TcpStream::connect(&self.addr);
            self.manager.wake_peers();
            self.manager.notify_applier();
            self.manager.mark_all_shutdown();
            if let Ok(mut g) = self.joins.lock() {
                for j in g.drain(..) {
                    let _ = j.join();
                }
            }
            // Drain all committed Raft log entries into local `TrajectDb` state machines BEFORE
            // clearing group handles so shutdown never leaves committed entries unapplied!
            for group in self.manager.all_groups() {
                let _ = group.apply_committed();
            }
            // Drop all ShardRaftGroup handles immediately after worker threads exit so
            // stopped nodes release their `TrajectDb` and exclusive `.trajectdb.lock` handles!
            self.manager.clear_groups();
        }
    }
}

impl Drop for MultiRaftClusterNode {
    fn drop(&mut self) {
        self.stop();
    }
}

// ── Leader Cache (`ShardLeaderTracker`) & Failover Router (`ShardLeaderRouter`) ───────────────────

struct ShardLeaderEntry {
    replicas: Vec<ShardReplicaEndpoint>,
    cached_leader_node_id: Option<u64>,
    cached_leader_raft_addr: Option<String>,
    cached_term: u64,
    replica_supported_ops: HashMap<String, Vec<String>>,
}

#[derive(Default)]
struct EndpointHealth {
    consecutive_failures: u32,
    unhealthy_until: Option<Instant>,
}

/// Thread-safe per-shard leader & replica health cache.
pub struct ShardLeaderTracker {
    shards: RwLock<HashMap<u32, ShardLeaderEntry>>,
    health: Mutex<HashMap<String, EndpointHealth>>,
}

impl Default for ShardLeaderTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardLeaderTracker {
    pub fn new() -> Self {
        Self {
            shards: RwLock::new(HashMap::new()),
            health: Mutex::new(HashMap::new()),
        }
    }

    pub fn register_shard(&self, shard_id: u32, replicas: Vec<ShardReplicaEndpoint>) {
        if let Ok(mut g) = self.shards.write() {
            let entry = g.entry(shard_id).or_insert_with(|| ShardLeaderEntry {
                replicas: Vec::new(),
                cached_leader_node_id: None,
                cached_leader_raft_addr: None,
                cached_term: 0,
                replica_supported_ops: HashMap::new(),
            });
            entry.replicas = replicas;
            entry.replica_supported_ops.clear();
        }
    }

    pub fn update_replica_supported_ops(
        &self,
        shard_id: u32,
        raft_addr: &str,
        ops: Vec<String>,
    ) {
        let resolved = if ops.is_empty() {
            LEGACY_MULTI_RAFT_OPS
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            ops
        };
        if let Ok(mut g) = self.shards.write()
            && let Some(entry) = g.get_mut(&shard_id)
        {
            entry
                .replica_supported_ops
                .insert(raft_addr.to_string(), resolved);
        }
    }

    pub fn invalidate_replica_supported_ops(&self, shard_id: u32) {
        if let Ok(mut g) = self.shards.write()
            && let Some(entry) = g.get_mut(&shard_id)
        {
            entry.replica_supported_ops.clear();
        }
    }

    /// Return `Ok(())` if `op` is a legacy op, or if no reachable/known replica explicitly omits
    /// `op` and at least a quorum of registered replicas have confirmed support for `op`.
    /// Returns `Err(replicas_needing_probe_or_unsupported)` otherwise.
    pub fn check_op_support(
        &self,
        shard_id: u32,
        op: &str,
    ) -> std::result::Result<(), Vec<ShardReplicaEndpoint>> {
        if MultiRaftCmd::is_legacy_op(op) {
            return Ok(());
        }
        let Ok(g) = self.shards.read() else {
            return Err(Vec::new());
        };
        let Some(entry) = g.get(&shard_id) else {
            return Err(Vec::new());
        };
        if entry.replicas.is_empty() {
            return Ok(());
        }
        let quorum = (entry.replicas.len() / 2) + 1;
        let mut confirmed = 0usize;
        let mut incompatible = Vec::new();
        let mut unknown = Vec::new();
        for ep in &entry.replicas {
            match entry.replica_supported_ops.get(&ep.raft_addr) {
                Some(ops) if ops.iter().any(|s| s == op) => {
                    confirmed += 1;
                }
                Some(_) => incompatible.push(ep.clone()),
                None => unknown.push(ep.clone()),
            }
        }
        if !incompatible.is_empty() {
            return Err(incompatible);
        }
        if confirmed < quorum {
            return Err(unknown);
        }
        Ok(())
    }

    pub fn shard_ids(&self) -> Vec<u32> {
        self.shards
            .read()
            .map(|g| g.keys().copied().collect())
            .unwrap_or_default()
    }

    pub fn replicas(&self, shard_id: u32) -> Vec<ShardReplicaEndpoint> {
        self.shards
            .read()
            .ok()
            .and_then(|g| g.get(&shard_id).map(|e| e.replicas.clone()))
            .unwrap_or_default()
    }

    pub fn cached_leader(&self, shard_id: u32) -> Option<(ShardReplicaEndpoint, u64)> {
        let g = self.shards.read().ok()?;
        let entry = g.get(&shard_id)?;
        let addr = entry.cached_leader_raft_addr.as_deref()?;
        let ep = entry
            .replicas
            .iter()
            .find(|r| r.raft_addr == addr)
            .cloned()
            .or_else(|| {
                entry
                    .cached_leader_node_id
                    .and_then(|nid| entry.replicas.iter().find(|r| r.node_id == nid).cloned())
            })?;
        Some((ep, entry.cached_term))
    }

    pub fn cached_leader_addr(&self, shard_id: u32) -> Option<(String, u64)> {
        let g = self.shards.read().ok()?;
        let entry = g.get(&shard_id)?;
        entry
            .cached_leader_raft_addr
            .clone()
            .map(|a| (a, entry.cached_term))
    }

    /// Return the canonical registered `raft_addr` if `candidate_addr` matches a registered replica
    /// of `shard_id` (prevents untrusted `NotLeader.leader_hint` SSRF redirection, Audit #9!).
    pub fn resolve_registered_replica(
        &self,
        shard_id: u32,
        candidate_addr: &str,
    ) -> Option<String> {
        let needle = strip_addr_scheme(candidate_addr);
        let g = self.shards.read().ok()?;
        let entry = g.get(&shard_id)?;
        entry
            .replicas
            .iter()
            .find(|r| strip_addr_scheme(&r.raft_addr) == needle)
            .map(|r| r.raft_addr.clone())
    }

    pub fn is_registered_replica(&self, shard_id: u32, candidate_addr: &str) -> bool {
        self.resolve_registered_replica(shard_id, candidate_addr)
            .is_some()
    }

    pub fn update_leader(&self, shard_id: u32, node_id: u64, raft_addr: &str, term: u64) {
        let needle = strip_addr_scheme(raft_addr);
        if let Ok(mut g) = self.shards.write()
            && let Some(entry) = g.get_mut(&shard_id)
            && term >= entry.cached_term
            && let Some(ep) = entry
                .replicas
                .iter()
                .find(|r| strip_addr_scheme(&r.raft_addr) == needle)
                .cloned()
        {
            entry.cached_term = term;
            entry.cached_leader_node_id = Some(if node_id != 0 { node_id } else { ep.node_id });
            entry.cached_leader_raft_addr = Some(ep.raft_addr);
        }
    }

    pub fn apply_not_leader_hint(&self, shard_id: u32, hint: &NotLeader) {
        if let Ok(mut g) = self.shards.write()
            && let Some(entry) = g.get_mut(&shard_id)
            && hint.current_term >= entry.cached_term
        {
            // Strictly validate `leader_hint` against registered shard `replicas` (Audit #9)!
            if let Some(ref addr) = hint.leader_hint {
                let needle = strip_addr_scheme(addr);
                if let Some(ep) = entry
                    .replicas
                    .iter()
                    .find(|r| strip_addr_scheme(&r.raft_addr) == needle)
                    .cloned()
                {
                    entry.cached_term = hint.current_term;
                    entry.cached_leader_raft_addr = Some(ep.raft_addr);
                    entry.cached_leader_node_id = Some(ep.node_id);
                }
                // Untrusted / unregistered `leader_hint` is silently ignored!
            } else if let Some(lid) = hint.leader_id
                && let Some(ep) = entry.replicas.iter().find(|r| r.node_id == lid).cloned()
            {
                entry.cached_term = hint.current_term;
                entry.cached_leader_node_id = Some(ep.node_id);
                entry.cached_leader_raft_addr = Some(ep.raft_addr);
            }
        }
    }

    pub fn invalidate_leader(&self, shard_id: u32, failed_raft_addr: &str) {
        if let Ok(mut g) = self.shards.write()
            && let Some(entry) = g.get_mut(&shard_id)
            && entry.cached_leader_raft_addr.as_deref() == Some(failed_raft_addr)
        {
            entry.cached_leader_raft_addr = None;
            entry.cached_leader_node_id = None;
        }
    }

    pub fn record_success(&self, raft_addr: &str) {
        if let Ok(mut h) = self.health.lock() {
            let e = h.entry(raft_addr.to_string()).or_default();
            e.consecutive_failures = 0;
            e.unhealthy_until = None;
        }
    }

    pub fn record_failure(&self, raft_addr: &str) {
        if let Ok(mut h) = self.health.lock() {
            let e = h.entry(raft_addr.to_string()).or_default();
            e.consecutive_failures = e.consecutive_failures.saturating_add(1);
            e.unhealthy_until = Some(Instant::now() + UNHEALTHY_COOLDOWN);
        }
    }

    pub fn is_unhealthy(&self, raft_addr: &str) -> bool {
        let Ok(h) = self.health.lock() else {
            return false;
        };
        h.get(raft_addr)
            .and_then(|e| e.unhealthy_until)
            .is_some_and(|until| Instant::now() < until)
    }

    /// Return replicas ordered for routing: healthy cached leader first, then other healthy
    /// replicas, then recently-failed replicas last as fallback.
    pub fn candidate_replicas(&self, shard_id: u32) -> Vec<ShardReplicaEndpoint> {
        let Ok(g) = self.shards.read() else {
            return Vec::new();
        };
        let Some(entry) = g.get(&shard_id) else {
            return Vec::new();
        };
        let cached = entry.cached_leader_raft_addr.as_deref();
        let mut healthy_cached = Vec::new();
        let mut healthy_others = Vec::new();
        let mut unhealthy = Vec::new();

        for ep in &entry.replicas {
            let is_bad = self.is_unhealthy(&ep.raft_addr);
            if !is_bad && Some(ep.raft_addr.as_str()) == cached {
                healthy_cached.push(ep.clone());
            } else if !is_bad {
                healthy_others.push(ep.clone());
            } else {
                unhealthy.push(ep.clone());
            }
        }
        healthy_cached.extend(healthy_others);
        healthy_cached.extend(unhealthy);
        healthy_cached
    }
}

/// Leader-aware, automatic-failover Multi-Raft write router (reusable by Coordinator in Wave 2!).
///
/// Routes writes to each shard's cached Raft leader, transparently follows `NotLeader` redirects,
/// detects dead/partitioned leaders on failure, probes replicas during re-election, and retries
/// idempotently until strict quorum commit succeeds!
pub struct ShardLeaderRouter {
    tracker: Arc<ShardLeaderTracker>,
    transport: Arc<MultiRaftTransport>,
    retry_backoff: Duration,
}

impl ShardLeaderRouter {
    pub fn new(tracker: Arc<ShardLeaderTracker>, transport: Arc<MultiRaftTransport>) -> Self {
        Self {
            tracker,
            transport,
            retry_backoff: Duration::from_millis(25),
        }
    }

    pub fn with_replicas(
        replicas_by_shard: HashMap<u32, Vec<ShardReplicaEndpoint>>,
        tls_client: Option<TlsClientConfig>,
        tls_server_name: impl Into<String>,
    ) -> Self {
        let tracker = Arc::new(ShardLeaderTracker::new());
        for (sid, eps) in replicas_by_shard {
            tracker.register_shard(sid, eps);
        }
        let transport = Arc::new(MultiRaftTransport::new(tls_client, tls_server_name));
        Self::new(tracker, transport)
    }

    pub fn with_peer_auth_token(mut self, token: Option<String>) -> Self {
        let transport = (*self.transport).clone().with_peer_auth_token(token);
        self.transport = Arc::new(transport);
        self
    }

    pub fn tracker(&self) -> &Arc<ShardLeaderTracker> {
        &self.tracker
    }

    pub fn transport(&self) -> &Arc<MultiRaftTransport> {
        &self.transport
    }

    pub fn register_shard(&self, shard_id: u32, replicas: Vec<ShardReplicaEndpoint>) {
        self.tracker.register_shard(shard_id, replicas);
    }

    /// Probe replicas of `shard_id` via `/status` to discover the active leader and refresh cache.
    pub fn discover_leader(
        &self,
        shard_id: u32,
    ) -> Option<(ShardReplicaEndpoint, ShardGroupStatus)> {
        let replicas = self.tracker.candidate_replicas(shard_id);
        let mut best: Option<(ShardReplicaEndpoint, ShardGroupStatus)> = None;
        for ep in replicas {
            match self.transport.send_status(&ep.raft_addr, shard_id) {
                Ok(st) => {
                    self.tracker.record_success(&ep.raft_addr);
                    self.tracker.update_replica_supported_ops(
                        shard_id,
                        &ep.raft_addr,
                        st.supported_ops.clone(),
                    );
                    if st.role == RaftRole::Leader {
                        let replace = best
                            .as_ref()
                            .is_none_or(|(_, prev)| st.current_term > prev.current_term);
                        if replace {
                            best = Some((ep.clone(), st));
                        }
                    } else if let Some(ref hint_addr) = st.leader_addr {
                        self.tracker.apply_not_leader_hint(
                            shard_id,
                            &NotLeader {
                                shard_id,
                                leader_id: st.leader_id,
                                leader_hint: Some(hint_addr.clone()),
                                current_term: st.current_term,
                            },
                        );
                    }
                }
                Err(_) => {
                    self.tracker.record_failure(&ep.raft_addr);
                    self.tracker.invalidate_leader(shard_id, &ep.raft_addr);
                }
            }
        }
        if let Some((ref ep, ref st)) = best {
            self.tracker
                .update_leader(shard_id, st.node_id, &ep.raft_addr, st.current_term);
        }
        best
    }

    /// Fetch live `ShardGroupStatus` from a specific replica.
    pub fn shard_status(&self, shard_id: u32, raft_addr: &str) -> Result<ShardGroupStatus> {
        self.transport.send_status(raft_addr, shard_id)
    }

    /// Route a batch of `Span`s to `shard_id`'s Raft leader, automatically following `NotLeader`
    /// hints and failing over on leader death/timeout with idempotent retry until quorum commit!
    pub fn propose_span_batch_quorum(
        &self,
        shard_id: u32,
        spans: Vec<Span>,
        timeout: Duration,
    ) -> Result<ProposeReceipt> {
        let normalized = normalize_spans_for_replication(spans);
        let cmd = MultiRaftCmd::from_spans(0, &normalized);
        self.propose_cmd_with_failover(shard_id, &cmd, None, timeout)
    }

    /// Route a batch of `EvalScore`s to `shard_id`'s Raft leader with automatic failover & quorum HA!
    pub fn propose_score_batch_quorum(
        &self,
        shard_id: u32,
        scores: Vec<EvalScore>,
        timeout: Duration,
    ) -> Result<ProposeReceipt> {
        self.propose_score_batch_quorum_scoped(shard_id, scores, None, None, timeout)
    }

    /// Route a tenant-scoped batch of `EvalScore`s carrying caller `caller_role` & `tenant_scope`
    /// so every Raft replica enforces tenant isolation & scoped score keys!
    pub fn propose_score_batch_quorum_scoped(
        &self,
        shard_id: u32,
        scores: Vec<EvalScore>,
        caller_role: Option<String>,
        tenant_scope: Option<String>,
        timeout: Duration,
    ) -> Result<ProposeReceipt> {
        let normalized = normalize_scores_for_replication(scores);
        let cmd = MultiRaftCmd::from_scores_scoped(0, &normalized, caller_role, tenant_scope);
        self.propose_cmd_with_failover(shard_id, &cmd, None, timeout)
    }

    /// Route a tenant-scoped batch of `(EvalScore, is_deleted)` LWW items carrying caller
    /// `caller_role` & `tenant_scope` so every Raft replica applies tombstones and upserts identically.
    pub fn propose_score_batch_lww_quorum_scoped(
        &self,
        shard_id: u32,
        items: Vec<(EvalScore, bool)>,
        caller_role: Option<String>,
        tenant_scope: Option<String>,
        timeout: Duration,
    ) -> Result<ProposeReceipt> {
        let normalized = normalize_scores_lww_for_replication(items);
        let cmd = MultiRaftCmd::from_scores_lww_scoped(0, &normalized, caller_role, tenant_scope);
        self.propose_cmd_with_failover(shard_id, &cmd, None, timeout)
    }

    /// Replicate a ClickHouse/SQL DDL statement across all replicas of `shard_id` via Multi-Raft.
    pub fn propose_ddl_quorum(
        &self,
        shard_id: u32,
        sql: String,
        caller_role: Option<String>,
        timeout: Duration,
    ) -> Result<ProposeReceipt> {
        let cmd = MultiRaftCmd::execute_ddl(0, sql, caller_role);
        self.propose_cmd_with_failover(shard_id, &cmd, None, timeout)
    }

    /// Replicate a custom user-defined table row batch across all replicas of `shard_id` via Multi-Raft.
    pub fn propose_custom_rows_quorum(
        &self,
        shard_id: u32,
        table: String,
        rows_json: String,
        caller_role: Option<String>,
        timeout: Duration,
    ) -> Result<ProposeReceipt> {
        let op_id = format!("op:{shard_id}:{}", SpanId::new_random().to_hex());
        self.propose_custom_rows_quorum_with_op_id(
            shard_id,
            table,
            rows_json,
            caller_role,
            Some(op_id),
            timeout,
        )
    }

    /// Replicate a custom user-defined table row batch with an explicit stable `op_id`
    /// reused across all failover retries.
    pub fn propose_custom_rows_quorum_with_op_id(
        &self,
        shard_id: u32,
        table: String,
        rows_json: String,
        caller_role: Option<String>,
        op_id: Option<String>,
        timeout: Duration,
    ) -> Result<ProposeReceipt> {
        let cmd = MultiRaftCmd::insert_custom_rows_with_op_id(
            0,
            table,
            rows_json,
            caller_role,
            op_id,
        );
        self.propose_cmd_with_failover(shard_id, &cmd, None, timeout)
    }

    /// Route a batch of `Span`s carrying an explicit caller `expected_fencing_term` check
    /// (hard-fails immediately with `"stale leader fencing token rejected"` if stale!).
    pub fn propose_span_batch_quorum_fenced(
        &self,
        shard_id: u32,
        spans: Vec<Span>,
        expected_fencing_term: u64,
        timeout: Duration,
    ) -> Result<ProposeReceipt> {
        let normalized = normalize_spans_for_replication(spans);
        let cmd = MultiRaftCmd::from_spans(expected_fencing_term, &normalized);
        self.propose_cmd_with_failover(shard_id, &cmd, Some(expected_fencing_term), timeout)
    }

    /// Route a `DeleteByFilter` command to `shard_id`'s Raft leader with automatic failover.
    pub fn propose_delete_by_filter_quorum(
        &self,
        shard_id: u32,
        trace_id: Option<String>,
        user_id: Option<String>,
        timeout: Duration,
    ) -> Result<ProposeReceipt> {
        let cmd = MultiRaftCmd::DeleteByFilter {
            fencing_term: 0,
            trace_id,
            user_id,
        };
        self.propose_cmd_with_failover(shard_id, &cmd, None, timeout)
    }

    /// Route an `EpochFence` command to `shard_id`'s Raft leader with automatic failover.
    pub fn propose_epoch_fence_quorum(
        &self,
        shard_id: u32,
        new_term: u64,
        timeout: Duration,
    ) -> Result<ProposeReceipt> {
        let cmd = MultiRaftCmd::EpochFence { new_term };
        self.propose_cmd_with_failover(shard_id, &cmd, Some(new_term), timeout)
    }

    /// Replicate any deterministic local HTTP write (keyed writes, OIDC-authenticated SQL/OTLP,
    /// trace deletes, migrations, rebalance imports/prunes) through `shard_id`'s Raft quorum
    /// (`TRA-15`). Leader verifies `auth_token` before appending and strips credentials from the log.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_local_http_write_quorum(
        &self,
        shard_id: u32,
        method: String,
        path: String,
        query: String,
        body: &[u8],
        headers: BTreeMap<String, String>,
        auth_token: Option<String>,
        timeout: Duration,
    ) -> Result<ProposeReceipt> {
        let body_b64 = if body.is_empty() {
            String::new()
        } else {
            crate::codec::base64::base64_encode(body)
        };
        let cmd = MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method,
            path,
            query,
            body_b64,
            headers,
            auth_token,
            principal: None,
        };
        self.propose_cmd_with_failover(shard_id, &cmd, None, timeout)
    }

    /// Core routing loop: tries cached leader, follows `NotLeader` hints immediately,
    /// invalidates dead leaders, probes replicas during re-election, and retries idempotently.
    pub fn propose_cmd_with_failover(
        &self,
        shard_id: u32,
        cmd: &MultiRaftCmd,
        expected_fencing_term: Option<u64>,
        timeout: Duration,
    ) -> Result<ProposeReceipt> {
        let op_name = cmd.op_name();
        if !MultiRaftCmd::is_legacy_op(op_name)
            && let Err(to_probe) = self.tracker.check_op_support(shard_id, op_name)
        {
            for ep in &to_probe {
                if let Ok(st) = self.transport.send_status(&ep.raft_addr, shard_id) {
                    self.tracker.update_replica_supported_ops(
                        shard_id,
                        &ep.raft_addr,
                        st.supported_ops,
                    );
                }
            }
            if let Err(unsupported) = self.tracker.check_op_support(shard_id, op_name) {
                let addrs: Vec<&str> = unsupported.iter().map(|e| e.raft_addr.as_str()).collect();
                return Err(DbError::ResourceExhausted(format!(
                    "shard {shard_id} mixed-version gate: replica(s) {:?} do not advertise support for Multi-Raft op '{op_name}'",
                    addrs
                )));
            }
        }

        let deadline = Instant::now() + timeout;
        let mut last_err = String::from("no leader elected yet");
        let mut had_ambiguous_attempt = false;

        let mut round_idx: u32 = 0;
        loop {
            let candidates = self.tracker.candidate_replicas(shard_id);
            if candidates.is_empty() {
                return Err(DbError::NotFound(format!(
                    "no replicas registered for shard {shard_id}"
                )));
            }

            let attempt_cap = propose_attempt_cap(round_idx);
            round_idx = round_idx.saturating_add(1);

            let mut tried_this_round: HashSet<String> = HashSet::new();
            for ep in candidates {
                if Instant::now() >= deadline {
                    break;
                }
                let mut target_addr = ep.raft_addr.clone();
                // Follow at most 2 NotLeader redirect hops immediately per candidate!
                for _hop in 0..3 {
                    if !tried_this_round.insert(target_addr.clone()) {
                        break;
                    }
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let per_attempt = rem.min(attempt_cap);
                    match self.transport.send_propose(
                        &target_addr,
                        shard_id,
                        cmd,
                        expected_fencing_term,
                        per_attempt,
                    ) {
                        Ok(ProposeOutcome::Committed(mut receipt)) => {
                            self.tracker.record_success(&target_addr);
                            self.tracker.update_leader(
                                shard_id,
                                receipt.leader_id,
                                &target_addr,
                                receipt.term,
                            );
                            if had_ambiguous_attempt {
                                receipt.idempotency_replayed = false;
                            }
                            return Ok(receipt);
                        }
                        Ok(ProposeOutcome::NotLeader(nl)) => {
                            self.tracker.record_success(&target_addr);
                            self.tracker.apply_not_leader_hint(shard_id, &nl);
                            last_err = format!(
                                "replica {target_addr} not leader (term={}, hint={:?})",
                                nl.current_term, nl.leader_hint
                            );
                            if let Some(hint_addr) = nl.leader_hint
                                && let Some(canonical_addr) = self
                                    .tracker
                                    .resolve_registered_replica(shard_id, &hint_addr)
                                && canonical_addr != target_addr
                            {
                                target_addr = canonical_addr;
                                continue;
                            }
                            break;
                        }
                        Err(e) if FencingGuard::is_stale_fencing_error(&e) => {
                            // Never retry or mask a hard split-brain fencing rejection!
                            return Err(e);
                        }
                        Err(
                            e @ (DbError::PermissionDenied(_)
                            | DbError::InvalidArgument(_)
                            | DbError::Conflict(_)
                            | DbError::PayloadTooLarge(_)
                            | DbError::QueryParse(_)
                            | DbError::QueryExec(_)),
                        ) => {
                            // Deterministic auth/validation error from the leader: return
                            // immediately without marking the replica unhealthy or retrying!
                            self.tracker.record_success(&target_addr);
                            return Err(e);
                        }
                        Err(e @ DbError::ResourceExhausted(_)) => {
                            self.tracker.invalidate_replica_supported_ops(shard_id);
                            return Err(e);
                        }
                        Err(e) => {
                            had_ambiguous_attempt = true;
                            self.tracker.record_failure(&target_addr);
                            self.tracker.invalidate_leader(shard_id, &target_addr);
                            last_err = format!("{target_addr}: {e}");
                            break;
                        }
                    }
                }
            }

            if Instant::now() >= deadline {
                return Err(DbError::Timeout(format!(
                    "Multi-Raft quorum propose timed out for shard {shard_id} (last error: {last_err})"
                )));
            }
            // Refresh leader cache via lightweight /status probe while new leader elects
            let _ = self.discover_leader(shard_id);
            let rem = deadline.saturating_duration_since(Instant::now());
            if !rem.is_zero() {
                thread::sleep(self.retry_backoff.min(rem));
            }
        }
    }
}

// ── Internal Wire & Persistence Helpers ───────────────────────────────────────────────────────────

/// Lower bound on the client TLS handshake budget for one Multi-Raft peer RPC.
const RAFT_TLS_HANDSHAKE_FLOOR: Duration = Duration::from_millis(700);

/// Overall client TLS handshake deadline for one Multi-Raft peer RPC dial (`TRA-179`).
///
/// The budget follows the RPC's own I/O timeout (`rpc_timeout`, 1.5 s by default, for votes and
/// appends), never drops below the TCP connect timeout, and never drops below
/// [`RAFT_TLS_HANDSHAKE_FLOOR`]. Earlier builds capped it at 700 ms, so a handshake that took
/// longer than that failed even when the RPC deadline still had time left.
///
/// Why this matters (a reading of the code, not a measured profile): peer RPCs reuse pooled
/// keep-alive connections (see [`MultiRaftTransport::send_http_request`]), but `/propose` and
/// every pool miss dial a new TCP connection and run a full TLS 1.3 mTLS handshake. Under CPU
/// contention a handshake can exceed 700 ms. A failed heartbeat or vote is a transport error. The
/// per-peer worker then backs off for up to 400 ms, and followers that miss leader contact start
/// pre-votes and elections, so terms climb. The wider budget only stops handshakes between
/// 700 ms and the RPC timeout from failing. A handshake that outlasts the election timeout still
/// delays the heartbeat past it.
fn raft_tls_handshake_budget(io_timeout: Duration, connect_timeout: Duration) -> Duration {
    io_timeout.max(connect_timeout).max(RAFT_TLS_HANDSHAKE_FLOOR)
}

/// Per-attempt cap for one `propose` RPC in round `round_idx` (0-based) of
/// [`ShardLeaderRouter::propose_cmd_with_failover`]: 800 ms, then 1.6 s, then 2.5 s for every later
/// round. Every attempt is also clamped to the caller's remaining deadline.
fn propose_attempt_cap(round_idx: u32) -> Duration {
    Duration::from_millis(800u64.saturating_mul(1u64 << round_idx.min(2)))
        .min(Duration::from_millis(2_500))
}

/// SQL dialect a replica's `handle_query` uses for a replayed request: ClickHouse when the
/// (lowercased) `x-trajectdb-sql-dialect` header says `clickhouse`, otherwise Standard.
fn replicated_request_sql_dialect(req: &HttpRequest) -> crate::query::lexer::SqlDialect {
    if req
        .headers
        .get("x-trajectdb-sql-dialect")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("clickhouse"))
    {
        crate::query::lexer::SqlDialect::ClickHouse
    } else {
        crate::query::lexer::SqlDialect::Standard
    }
}

/// SQL text and dialect of a replayed `POST /api/v1/query` body, read the way `handle_query`
/// reads it: a JSON `query`/`sql` field, otherwise the raw text. `None` when there is no SQL.
fn replicated_query_body_sql(
    req: &HttpRequest,
) -> Option<(String, crate::query::lexer::SqlDialect)> {
    let text = std::str::from_utf8(&req.body).ok()?;
    let sql = match json::parse(text) {
        Ok(v) => v
            .get("query")
            .or_else(|| v.get("sql"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        Err(_) => text.trim().to_string(),
    };
    if sql.trim().is_empty() {
        return None;
    }
    Some((sql, replicated_request_sql_dialect(req)))
}

/// `true` when a replayed `POST /api/v1/query` body is SQL that every replica would evaluate
/// with its own clock or random generator (TRA-290), after the leader materializes the calls
/// `rewrite_volatile_sql_calls` covers. Reads the body the way `handle_query` does: a JSON
/// `query`/`sql` field, otherwise the raw text. SQL that does not parse here is left to the
/// replica handler, which rejects it the same way on every replica.
fn replicated_query_body_evaluates_volatile_function(req: &HttpRequest) -> bool {
    let Some((sql, dialect)) = replicated_query_body_sql(req) else {
        return false;
    };
    crate::query::parser::parse_query_with_dialect(
        &rewrite_volatile_sql_calls_with_dialect(&sql, dialect),
        dialect,
    )
    .is_ok_and(|stmt| crate::query::executor::replicated_write_evaluates_volatile_function(&stmt))
}

/// Columns a replicated SQL `INSERT ... VALUES` into a custom table leaves out although their
/// DEFAULT is a stored expression (`generateUUIDv4()`, `now()`, `now64(...)`,
/// `toUnixTimestamp64*(...)`), in schema order (TRA-290). Every replica that runs the statement
/// fills such a column itself, with its own clock and random generator, so one committed entry
/// would store a different value on each replica. A column counts as supplied when the column
/// list names it exactly (apply matches names exactly), or, with no column list, when every
/// VALUES row reaches its position. Columns whose DEFAULT is a constant are never listed; another
/// statement, or a table that is not a custom table, gives an empty list.
fn insert_omitted_dynamic_default_columns(
    db: &TrajectDb,
    stmt: &crate::query::ast::Statement,
) -> Vec<String> {
    let crate::query::ast::Statement::InsertInto {
        table,
        columns,
        values,
        ..
    } = stmt
    else {
        return Vec::new();
    };
    if values.is_empty() {
        return Vec::new();
    }
    let Some(actual) = db.custom_tables().sql_table_name(table) else {
        return Vec::new();
    };
    let Ok(schema) = db.custom_tables().describe_table(&actual) else {
        return Vec::new();
    };
    let mut omitted = Vec::new();
    for (pos, col) in schema.columns.iter().enumerate() {
        if col
            .default_expr
            .as_deref()
            .is_none_or(|e| e.trim().is_empty())
        {
            continue;
        }
        let supplied = if columns.is_empty() {
            values.iter().all(|row| row.len() > pos)
        } else {
            columns.contains(&col.name)
        };
        if !supplied {
            omitted.push(col.name.clone());
        }
    }
    omitted
}

/// [`insert_omitted_dynamic_default_columns`] for a replayed `POST /api/v1/query` body, parsed
/// with the request's dialect; a body that does not parse as one statement is checked statement
/// by statement. SQL that does not parse here is left to the replica handler.
fn replicated_query_body_omitted_dynamic_defaults(
    db: &TrajectDb,
    req: &HttpRequest,
) -> Vec<String> {
    let Some((sql, dialect)) = replicated_query_body_sql(req) else {
        return Vec::new();
    };
    let stmts: Vec<crate::query::ast::Statement> =
        match crate::query::parser::parse_query_with_dialect(&sql, dialect) {
            Ok(stmt) => vec![stmt],
            Err(_) => crate::storage::migrations::split_sql_statements(&sql)
                .iter()
                .filter_map(|piece| {
                    crate::query::parser::parse_query_with_dialect(piece, dialect).ok()
                })
                .collect(),
        };
    let mut omitted: Vec<String> = Vec::new();
    for stmt in &stmts {
        for col in insert_omitted_dynamic_default_columns(db, stmt) {
            if !omitted.contains(&col) {
                omitted.push(col);
            }
        }
    }
    omitted
}

/// Count how many statements in `sql_text` are `PROMOTE TRACES ... TO DATASET <target_name>`.
fn count_sql_promotes_for_dataset(sql_text: &str, target_name: &str) -> usize {
    if !sql_text.to_ascii_lowercase().contains("promote") {
        return 0;
    }
    let mut count = 0usize;
    let mut start = 0usize;
    let bytes = sql_text.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    let mut check_piece = |piece: &str| {
        let trimmed = piece.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Ok(crate::query::ast::Statement::PromoteDataset { dataset_name, .. }) =
            crate::query::parser::parse_query(trimmed)
            && dataset_name == target_name
        {
            count += 1;
        }
    };
    while i < bytes.len() {
        match bytes[i] {
            b'\'' if !in_double => {
                if in_single && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = !in_single;
            }
            b'"' if !in_single => {
                if in_double && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = !in_double;
            }
            b';' if !in_single && !in_double => {
                check_piece(&sql_text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < sql_text.len() {
        check_piece(&sql_text[start..]);
    }
    count
}

/// End (exclusive) of the quoted literal or quoted identifier that starts at byte `i` of `s`,
/// and whether it is closed, scanned the way `tokenize_query_with_dialect` scans it (TRA-290):
/// - `E'...'` at a token start, in either dialect: backslash escapes and `''`;
/// - `'...'`: `''` always, plus backslash escapes under [`SqlDialect::ClickHouse`]
///   (`scan_clickhouse_quoted_literal`), so `'it\'s now()'` stays one literal there;
/// - `"..."` and `` `...` ``: doubled quotes.
///
/// `None` when `i` does not start one of these.
///
/// [`SqlDialect::ClickHouse`]: crate::query::lexer::SqlDialect::ClickHouse
fn sql_quoted_span_end(
    s: &str,
    i: usize,
    dialect: crate::query::lexer::SqlDialect,
) -> Option<(usize, bool)> {
    let bytes = s.as_bytes();
    let b = *bytes.get(i)?;
    let at_token_start = i == 0 || {
        let p = bytes[i - 1];
        !(p.is_ascii_alphanumeric() || p == b'_' || p == b'$')
    };
    if matches!(b, b'E' | b'e') && bytes.get(i + 1) == Some(&b'\'') && at_token_start {
        let mut j = i + 2;
        while j < bytes.len() {
            if bytes[j] == b'\\' && j + 1 < bytes.len() {
                j += 1;
                j += s[j..].chars().next().map_or(1, char::len_utf8);
            } else if bytes[j] == b'\'' {
                if bytes.get(j + 1) == Some(&b'\'') {
                    j += 2;
                } else {
                    return Some((j + 1, true));
                }
            } else {
                j += s[j..].chars().next().map_or(1, char::len_utf8);
            }
        }
        return Some((bytes.len(), false));
    }
    if !matches!(b, b'\'' | b'"' | b'`') {
        return None;
    }
    if b == b'\'' && dialect == crate::query::lexer::SqlDialect::ClickHouse {
        return Some(crate::query::lexer::scan_clickhouse_quoted_literal(s, i, b));
    }
    let mut j = i + 1;
    while j < bytes.len() {
        if bytes[j] == b {
            if bytes.get(j + 1) == Some(&b) {
                j += 2;
            } else {
                return Some((j + 1, true));
            }
        } else {
            j += 1;
        }
    }
    Some((bytes.len(), false))
}

fn find_matching_close_paren(
    s: &str,
    open_pos: usize,
    dialect: crate::query::lexer::SqlDialect,
) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = open_pos;
    while i < bytes.len() {
        if let Some((end, _)) = sql_quoted_span_end(s, i, dialect) {
            i = end;
            continue;
        }
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_single_quoted_literal(s: &str, dialect: crate::query::lexer::SqlDialect) -> bool {
    let t = s.trim();
    t.starts_with('\'') && sql_quoted_span_end(t, 0, dialect) == Some((t.len(), true))
}

/// Byte offset just past the first `UPDATE` keyword of `sql` that is outside quoted text and
/// comments (scanned as in [`sql_quoted_span_end`]), or `None`.
fn find_update_keyword_end(sql: &str, dialect: crate::query::lexer::SqlDialect) -> Option<usize> {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some((end, _)) = sql_quoted_span_end(sql, i, dialect) {
            i = end;
            continue;
        }
        match bytes[i] {
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
            }
            b if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                if sql[start..i].eq_ignore_ascii_case("update")
                    && (start == 0 || bytes[start - 1] != b'.')
                {
                    return Some(i);
                }
            }
            _ => i += 1,
        }
    }
    None
}

/// [`rewrite_volatile_sql_calls_with_dialect`] for Standard-dialect SQL (the `ExecuteDdl` path).
pub(crate) fn rewrite_volatile_sql_calls(sql: &str) -> String {
    rewrite_volatile_sql_calls_with_dialect(sql, crate::query::lexer::SqlDialect::Standard)
}

/// Materialize volatile SQL calls (`generateUUIDv4()`, `now()`, `now('TZ')`, `now64(...)`)
/// inside `INSERT`, `UPDATE`, and `ALTER TABLE ... UPDATE` statements once on the leader or
/// coordinator before Raft replication so every replica stores identical deterministic values.
/// Leaves `CREATE TABLE` / `ALTER TABLE ADD|MODIFY COLUMN` schema `DEFAULT` definitions intact.
/// Quoted literals and identifiers are skipped as `dialect` lexes them, so a call spelled inside
/// a string (`'it\'s now()'` under ClickHouse, `E'...'` in either dialect) is never rewritten.
pub(crate) fn rewrite_volatile_sql_calls_with_dialect(
    sql: &str,
    dialect: crate::query::lexer::SqlDialect,
) -> String {
    let trimmed = sql.trim_start();
    let lead = trimmed
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("");
    let rewrite_from = if lead.eq_ignore_ascii_case("insert")
        || lead.eq_ignore_ascii_case("update")
    {
        0usize
    } else if lead.eq_ignore_ascii_case("alter") {
        // Only rewrite the mutation body after `UPDATE` in `ALTER TABLE ... UPDATE ...`.
        let Some(pos) = find_update_keyword_end(sql, dialect) else {
            return sql.to_string();
        };
        pos
    } else {
        return sql.to_string();
    };

    let mut out = String::with_capacity(sql.len() + 64);
    out.push_str(&sql[..rewrite_from]);
    let s = &sql[rewrite_from..];
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some((end, _)) = sql_quoted_span_end(s, i, dialect) {
            out.push_str(&s[i..end]);
            i = end;
            continue;
        }
        match bytes[i] {
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                let start = i;
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                out.push_str(&s[start..i]);
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                let start = i;
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                if i + 1 < bytes.len() {
                    i += 2;
                }
                out.push_str(&s[start..i]);
            }
            b if b.is_ascii_alphabetic() || b == b'_' => {
                let prev_is_dot = i > 0 && bytes[i - 1] == b'.';
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &s[start..i];
                let mut ws = i;
                while ws < bytes.len() && bytes[ws].is_ascii_whitespace() {
                    ws += 1;
                }
                if !prev_is_dot
                    && ws < bytes.len()
                    && bytes[ws] == b'('
                    && let Some(close_pos) = find_matching_close_paren(s, ws, dialect)
                {
                    let inner = s[ws + 1..close_pos].trim();
                    let low_ident = ident.to_ascii_lowercase();
                    if low_ident == "generateuuidv4" && inner.is_empty() {
                        let hex = TraceId::new_random().to_hex();
                        out.push('\'');
                        out.push_str(&hex[0..8]);
                        out.push('-');
                        out.push_str(&hex[8..12]);
                        out.push('-');
                        out.push_str(&hex[12..16]);
                        out.push('-');
                        out.push_str(&hex[16..20]);
                        out.push('-');
                        out.push_str(&hex[20..32]);
                        out.push('\'');
                        i = close_pos + 1;
                        continue;
                    }
                    if low_ident == "now"
                        && (inner.is_empty() || is_single_quoted_literal(inner, dialect))
                    {
                        out.push_str(&(now_unix_nanos() as i64).to_string());
                        i = close_pos + 1;
                        continue;
                    }
                    if low_ident == "now64" {
                        let mut parts = inner.splitn(2, ',');
                        let p0 = parts.next().map(str::trim).unwrap_or("");
                        let p1 = parts.next().map(str::trim);
                        let valid_tz = p1.is_none_or(|tz| is_single_quoted_literal(tz, dialect));
                        let prec_opt = if p0.is_empty() {
                            Some(9u32)
                        } else {
                            p0.parse::<u32>().ok().map(|p| p.min(9))
                        };
                        if valid_tz && let Some(prec) = prec_opt {
                            let step = 10i64.pow(9 - prec);
                            let ns = now_unix_nanos() as i64;
                            out.push_str(&((ns / step) * step).to_string());
                            i = close_pos + 1;
                            continue;
                        }
                    }
                }
                out.push_str(ident);
            }
            _ => {
                // Safe UTF-8 char boundary copy.
                let ch = s[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

/// Body of a replayed ClickHouse `INSERT INTO <custom table> FORMAT JSONEachRow` with every
/// omitted dynamic-DEFAULT column filled once (TRA-290); `Ok(None)` when the request is not such
/// an insert or nothing was omitted. A failure to fill is returned, so the leader refuses the
/// write instead of proposing the sparse body that each replica would fill differently.
fn materialize_ch_jsoneachrow_body(
    db: &TrajectDb,
    query: &str,
    body: &[u8],
) -> Result<Option<Vec<u8>>> {
    let Some((header_opt, table_name, mut rows)) = parse_ch_jsoneachrow_insert(db, query, body)
    else {
        return Ok(None);
    };
    let changed = db
        .custom_tables()
        .materialize_row_defaults(&table_name, &mut rows)?;
    if !changed {
        return Ok(None);
    }
    let mut out = String::new();
    if let Some(h) = header_opt {
        out.push_str(&h);
        out.push('\n');
    }
    for r in rows {
        out.push_str(&JsonValue::Object(r).to_canonical_string());
        out.push('\n');
    }
    Ok(Some(out.into_bytes()))
}

/// Parse a replicated ClickHouse HTTP `INSERT INTO <custom table> FORMAT JSONEachRow` write into
/// `(header line, table name, rows)`; `None` for anything else.
#[allow(clippy::type_complexity)]
fn parse_ch_jsoneachrow_insert(
    db: &TrajectDb,
    query: &str,
    body: &[u8],
) -> Option<(Option<String>, String, Vec<BTreeMap<String, JsonValue>>)> {
    let body_str = std::str::from_utf8(body).ok()?;
    let trimmed_body = body_str.trim_start();
    let (header_opt, ndjson) = if trimmed_body
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("INSERT"))
    {
        let (first_line, rest) = match trimmed_body.split_once('\n') {
            Some((h, r)) => (h.trim_end_matches('\r'), r),
            None => (trimmed_body, ""),
        };
        (Some(first_line.to_string()), rest)
    } else {
        let q_decoded =
            crate::server::routes::parse_query_param(query, "query").unwrap_or_default();
        if q_decoded
            .trim_start()
            .get(..6)
            .is_some_and(|p| p.eq_ignore_ascii_case("INSERT"))
        {
            (None, body_str)
        } else {
            return None;
        }
    };

    let header_src = header_opt.as_deref().unwrap_or("");
    let effective_header = if !header_src.is_empty() {
        header_src.to_string()
    } else {
        crate::server::routes::parse_query_param(query, "query").unwrap_or_default()
    };
    let upper = effective_header.to_ascii_uppercase();
    if !upper.contains("FORMAT JSONEACHROW") {
        return None;
    }
    let after_insert = effective_header.trim_start().get(6..)?.trim_start();
    let after_into = if after_insert
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("INTO"))
    {
        after_insert[4..].trim_start()
    } else {
        return None;
    };
    let raw_target = after_into
        .split(|c: char| c.is_ascii_whitespace() || c == '(')
        .next()?
        .trim_matches(|c| c == '`' || c == '"' || c == ';');
    let table_name = raw_target
        .rsplit('.')
        .next()
        .unwrap_or(raw_target)
        .trim_matches(|c| c == '`' || c == '"');
    if table_name.is_empty() || db.custom_tables().describe_table(table_name).is_err() {
        return None;
    }

    let mut rows = Vec::new();
    for line in ndjson.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let Ok(JsonValue::Object(map)) = json::parse(l) else {
            return None;
        };
        rows.push(map);
    }
    if rows.is_empty() {
        return None;
    }
    Some((header_opt, table_name.to_string(), rows))
}

/// TRA-308: the SQL text of a replicated HTTP write, either the `query`/`sql` field of a
/// `POST /api/v1/query` JSON body or a ClickHouse `POST /` statement (from the `query`
/// parameter, else the body). `None` when the write carries no SQL text.
fn replicated_http_write_sql(path: &str, query: &str, body: &[u8]) -> Option<String> {
    let body_str = std::str::from_utf8(body).ok()?;
    if path == "/api/v1/query" {
        let parsed = json::parse(body_str).ok()?;
        return parsed
            .get("query")
            .or_else(|| parsed.get("sql"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
    }
    if path == "/" {
        let from_param = crate::server::routes::parse_query_param(query, "query");
        return Some(from_param.unwrap_or_else(|| body_str.to_string()));
    }
    None
}

/// TRA-308: refuse a replicated HTTP write that would store an undecodable string in an
/// `Array`/`Tuple`/`Map` column, before it is proposed. Committed entries keep the earlier
/// coercion at apply, so this leader-side check is where such writes are refused on Multi-Raft
/// shards. Writes this cannot parse are left to the apply path unchanged.
fn pre_check_http_write_container_text(
    db: &TrajectDb,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
) -> Result<()> {
    if !method.eq_ignore_ascii_case("POST") {
        return Ok(());
    }
    if path == "/"
        && let Some((_, table_name, rows)) = parse_ch_jsoneachrow_insert(db, query, body)
    {
        return db
            .custom_tables()
            .reject_undecodable_container_rows(&table_name, &rows);
    }
    if path == "/api/v1/admin/migrations/record" {
        return pre_check_migration_container_text(db, body);
    }
    let Some(sql) = replicated_http_write_sql(path, query, body) else {
        return Ok(());
    };
    match crate::query::parser::parse_query(&sql) {
        Ok(stmt) => {
            crate::query::executor::pre_check_container_text(db, &stmt)?;
            // TRA-276: an incremental view body sent over HTTP gets the same leader-side check
            // as `ExecuteDdl`; apply skips it so committed entries keep applying the same way.
            crate::query::executor::pre_check_incremental_mv_create(&stmt)?;
            // Likewise for function names in `MATERIALIZED` / `ALIAS` column expressions.
            crate::query::executor::pre_check_computed_column_functions(&stmt)
        }
        Err(_) => Ok(()),
    }
}

/// TRA-238: the leader-side `pre_check_container_text` for a migration recorded through the
/// coordinator (`POST /api/v1/admin/migrations/record`). Its statements are logged as one
/// replicated HTTP entry and applied with the permissive coercion, so they are checked before
/// the proposal, read as the migration handler reads them: `statements: [...]`, else `sql` split
/// into statements. The check reads the current schema, so it stops at the first statement
/// other than `INSERT`, `UPDATE` or `ALTER TABLE ... UPDATE`, which may change that schema for
/// the statements after it; those are left to the apply path. A body the handler answers
/// without running any statement (no JSON, no version, a version already recorded, a statement
/// that does not parse) is left to the handler unchanged.
fn pre_check_migration_container_text(db: &TrajectDb, body: &[u8]) -> Result<()> {
    use crate::query::ast::{AlterTableAction, Statement};
    let Some(parsed) = std::str::from_utf8(body)
        .ok()
        .and_then(|s| json::parse(s).ok())
    else {
        return Ok(());
    };
    let Some(version) = parsed
        .get("version")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(());
    };
    if matches!(db.migrations().get_applied(version), Ok(Some(_))) {
        return Ok(());
    }
    let sqls: Vec<String> = if let Some(arr) = parsed.get("statements").and_then(|v| v.as_array())
    {
        arr.iter()
            .filter_map(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    } else if let Some(sql) = parsed.get("sql").and_then(|v| v.as_str()) {
        crate::storage::migrations::split_sql_statements(sql)
    } else {
        return Ok(());
    };
    let mut stmts = Vec::with_capacity(sqls.len());
    for sql in &sqls {
        match crate::query::parser::parse_query(sql) {
            Ok(stmt) => stmts.push(stmt),
            Err(_) => return Ok(()),
        }
    }
    for stmt in &stmts {
        let keeps_schema = match stmt {
            Statement::InsertInto { .. } | Statement::UpdateTable { .. } => true,
            Statement::AlterTable { actions, .. } => actions
                .iter()
                .all(|action| matches!(action, AlterTableAction::Update { .. })),
            _ => false,
        };
        if !keeps_schema {
            break;
        }
        crate::query::executor::pre_check_container_text(db, stmt)?;
    }
    Ok(())
}

fn parse_group_route(path: &str) -> Option<(u32, &str)> {
    let rest = path.strip_prefix("/raft/group/")?;
    let (sid_str, action) = rest.split_once('/')?;
    let sid = sid_str.parse::<u32>().ok()?;
    Some((sid, action))
}

fn strip_addr_scheme(addr: &str) -> &str {
    let s = addr
        .trim()
        .strip_prefix("http://")
        .or_else(|| addr.trim().strip_prefix("https://"))
        .unwrap_or(addr.trim());
    s.trim_end_matches('/')
}

fn parse_json_bytes(bytes: &[u8]) -> Result<JsonValue> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| DbError::Json("non-utf8 JSON payload".into()))?;
    json::parse(s)
}

fn atomic_write_file(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp = path.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_data()?;
    }
    fs::rename(&tmp, path)?;
    crate::storage::kernel_io::sync_dir(parent)?;
    Ok(())
}

fn persist_applied_index(path: &Path, index: u64) -> Result<()> {
    let content = format!("applied_index={index}\n");
    atomic_write_file(path, content.as_bytes())
}

fn load_applied_index(path: &Path) -> Result<u64> {
    if !path.exists() {
        return Ok(0);
    }
    let text = fs::read_to_string(path)?;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("applied_index=") {
            return v.trim().parse::<u64>().map_err(|_| {
                DbError::Corruption(format!("corrupt applied_index.state value '{v}'"))
            });
        }
    }
    Ok(0)
}

#[inline]
fn owned_traces_aad(shard_id: u32) -> [u8; 22] {
    let mut aad = [0u8; 22];
    aad[0..18].copy_from_slice(b"raft:owned_traces:");
    aad[18..22].copy_from_slice(&shard_id.to_le_bytes());
    aad
}

fn persist_owned_traces(
    path: &Path,
    shard_id: u32,
    owned: &HashSet<TraceId>,
    key_ring: Option<&KeyRing>,
) -> Result<()> {
    let mut hexes: Vec<String> = owned.iter().map(|t| t.to_hex()).collect();
    hexes.sort();
    let mut content = String::with_capacity(hexes.len() * 33);
    for h in hexes {
        content.push_str(&h);
        content.push('\n');
    }
    if let Some(kr) = key_ring.filter(|k| k.has_master_key()) {
        let aad = owned_traces_aad(shard_id);
        let mut plain = content.into_bytes();
        let sealed_res = kr.encrypt(&aad, &plain);
        crate::crypto::aead::zeroize_bytes(&mut plain);
        let sealed = sealed_res?;
        atomic_write_file(path, &sealed)
    } else {
        atomic_write_file(path, content.as_bytes())
    }
}

/// Append O(batch_delta) `+hex` / `-hex` entries to `owned_traces.state` without rewriting the
/// entire file on every applied batch; compacted atomically into a clean sorted file on snapshot!
fn append_owned_traces_delta(path: &Path, added: &[TraceId], removed: &[TraceId]) -> Result<()> {
    if added.is_empty() && removed.is_empty() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut buf = String::with_capacity((added.len() + removed.len()) * 34);
    for t in added {
        buf.push('+');
        buf.push_str(&t.to_hex());
        buf.push('\n');
    }
    for t in removed {
        buf.push('-');
        buf.push_str(&t.to_hex());
        buf.push('\n');
    }
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(buf.as_bytes())?;
    f.sync_data()?;
    Ok(())
}

fn load_owned_traces(
    path: &Path,
    shard_id: u32,
    key_ring: Option<&KeyRing>,
) -> Result<Option<HashSet<TraceId>>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read(path)?;
    let active_kr = key_ring.filter(|k| k.has_master_key());
    let mut plain_owned: Option<Vec<u8>> = None;
    let text_bytes: &[u8] = if is_aead_envelope(&raw) {
        let kr = active_kr.ok_or_else(|| {
            DbError::Corruption(format!(
                "multi-raft shard {shard_id} owned_traces.state is AEAD-encrypted but no KMS KeyRing was provided"
            ))
        })?;
        let aad = owned_traces_aad(shard_id);
        plain_owned = Some(kr.decrypt(&aad, &raw)?);
        plain_owned.as_deref().unwrap()
    } else if active_kr.is_some() {
        return Err(DbError::Corruption(format!(
            "plaintext multi-raft shard {shard_id} owned_traces.state rejected while KMS KeyRing is configured"
        )));
    } else {
        &raw
    };
    let res = (|| -> Result<Option<HashSet<TraceId>>> {
        let text = std::str::from_utf8(text_bytes).map_err(|e| {
            DbError::Corruption(format!("corrupt UTF-8 in owned_traces.state: {e}"))
        })?;
        let mut set = HashSet::new();
        for line in text.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            if let Some(hex) = t.strip_prefix('+') {
                if !hex.is_empty() {
                    set.insert(TraceId::parse_flexible(hex)?);
                }
            } else if let Some(hex) = t.strip_prefix('-') {
                if !hex.is_empty() {
                    set.remove(&TraceId::parse_flexible(hex)?);
                }
            } else {
                set.insert(TraceId::parse_flexible(t)?);
            }
        }
        Ok(Some(set))
    })();
    if let Some(ref mut p) = plain_owned {
        crate::crypto::aead::zeroize_bytes(p);
    }
    res
}

/// Extract all `TraceId`s touched by a successful `ApplyLocalHttpWrite` (OTLP JSON/Protobuf,
/// `/api/v1/spans*`, `/api/v1/internal/shard/import`, `/api/v1/scores`, `/api/v1/annotations`,
/// ClickHouse HTTP `POST /`) so `rt.owned_traces` stays complete for snapshots (`TRA-15`).
fn extract_trace_ids_from_local_http_write(
    path: &str,
    req_body: &[u8],
    resp_body: &[u8],
) -> Vec<TraceId> {
    let mut out: HashSet<TraceId> = HashSet::new();
    let mut push_tid = |s: &str| {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            let (tid, _) = TraceId::parse_lossless(trimmed);
            if !tid.is_zero() {
                out.insert(tid);
            }
        }
    };
    if let Ok(rs) = std::str::from_utf8(resp_body)
        && let Ok(rv) = json::parse(rs)
    {
        if let Some(t) = rv.get("trace_id").and_then(|v| v.as_str()) {
            push_tid(t);
        }
        if let Some(ids) = rv.get("ids").and_then(|v| v.as_array()) {
            for item in ids {
                if let Some(t) = item.get("trace_id").and_then(|v| v.as_str()) {
                    push_tid(t);
                }
            }
        }
    }
    let clean_path = path.trim_end_matches('/');
    let is_span_or_score = matches!(
        clean_path,
        "" | "/v1/traces"
            | "/api/v1/spans"
            | "/api/v1/spans/batch"
            | "/api/v1/internal/shard/import"
            | "/api/v1/scores"
            | "/api/v1/annotations"
    );
    if is_span_or_score && !req_body.is_empty() {
        let trimmed = req_body
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .map(|i| &req_body[i..])
            .unwrap_or(&[]);
        if clean_path == "/v1/traces" && !trimmed.starts_with(b"{") && !trimmed.starts_with(b"[") {
            if let Ok(spans) = crate::ingest::otlp::parse_otlp_protobuf(req_body) {
                for sp in spans {
                    if !sp.trace_id.is_zero() {
                        out.insert(sp.trace_id);
                    }
                }
            }
        } else if let Ok(text) = std::str::from_utf8(trimmed) {
            let mut collect_json = |val: &JsonValue| {
                if let Some(t) = val.get("trace_id").and_then(|v| v.as_str()) {
                    push_tid(t);
                }
                if let Some(arr) = val.as_array() {
                    for item in arr {
                        if let Some(t) = item.get("trace_id").and_then(|v| v.as_str()) {
                            push_tid(t);
                        }
                    }
                }
                if let Some(arr) = val
                    .get("spans")
                    .or_else(|| val.get("scores"))
                    .and_then(|v| v.as_array())
                {
                    for item in arr {
                        if let Some(t) = item.get("trace_id").and_then(|v| v.as_str()) {
                            push_tid(t);
                        }
                    }
                }
                if let Some(rs_arr) = val.get("resourceSpans").and_then(|v| v.as_array()) {
                    for rs in rs_arr {
                        if let Some(ss_arr) = rs.get("scopeSpans").and_then(|v| v.as_array()) {
                            for ss in ss_arr {
                                if let Some(sp_arr) = ss.get("spans").and_then(|v| v.as_array()) {
                                    for sp in sp_arr {
                                        if let Some(t) =
                                            sp.get("traceId").and_then(|v| v.as_str())
                                        {
                                            push_tid(t);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            };
            if let Ok(jv) = json::parse(text) {
                collect_json(&jv);
            } else {
                for line in text.lines() {
                    let l = line.trim();
                    if l.starts_with('{')
                        && let Ok(jv) = json::parse(l)
                    {
                        collect_json(&jv);
                    }
                }
            }
        }
    }
    out.into_iter().collect()
}

fn export_all_hydrated_spans(db: &TrajectDb) -> Result<Vec<Span>> {
    struct ExportKeyGuard<'a> {
        db: &'a TrajectDb,
        key: String,
    }
    impl Drop for ExportKeyGuard<'_> {
        fn drop(&mut self) {
            self.db.release_export_snapshot(&self.key);
        }
    }
    let key = format!("raft-install-{}", SpanId::new_random().to_hex());
    let _guard = ExportKeyGuard {
        db,
        key: key.clone(),
    };
    let mut all = Vec::new();
    let mut offset = 0usize;
    let page_size = 1000usize;
    loop {
        let page = db.export_hydrated_spans_page_for_key(&key, offset, page_size)?;
        let n = page.len();
        all.extend(page);
        if n < page_size {
            break;
        }
        offset = offset.saturating_add(n);
    }
    Ok(all)
}

fn encrypt_snapshot_chunk_for_disk(
    shard_id: u32,
    snapshot_index: u64,
    chunk_seq: usize,
    plain_bytes: &[u8],
    key_ring: Option<&KeyRing>,
) -> Result<Vec<u8>> {
    if let Some(kr) = key_ring.filter(|k| k.has_master_key()) {
        let aad = raft_snapshot_aad(shard_id, snapshot_index, chunk_seq as u32);
        kr.encrypt(&aad, plain_bytes)
    } else {
        Ok(plain_bytes.to_vec())
    }
}

fn decrypt_snapshot_chunk_from_disk(
    shard_id: u32,
    snapshot_index: u64,
    chunk_seq: usize,
    disk_bytes: &[u8],
    key_ring: Option<&KeyRing>,
) -> Result<Vec<u8>> {
    let active_kr = key_ring.filter(|k| k.has_master_key());
    if is_aead_envelope(disk_bytes) {
        let kr = active_kr.ok_or_else(|| {
            DbError::Corruption(format!(
                "multi-raft shard {shard_id} snapshot chunk {chunk_seq} is AEAD-encrypted but no KMS KeyRing was provided"
            ))
        })?;
        let aad = raft_snapshot_aad(shard_id, snapshot_index, chunk_seq as u32);
        kr.decrypt(&aad, disk_bytes)
    } else if active_kr.is_some() {
        Err(DbError::Corruption(format!(
            "plaintext multi-raft shard {shard_id} snapshot chunk {chunk_seq} rejected while KMS KeyRing is configured"
        )))
    } else {
        Ok(disk_bytes.to_vec())
    }
}

/// Log a failed background snapshot compaction. A refusal (for example while a custom table is
/// unavailable, `TRA-40`) or an I/O error leaves the Raft log uncompacted, so it keeps growing.
/// The background compaction is retried after every apply batch over the threshold, so each
/// `(shard, node)` logs a given message at most once a minute.
fn log_bg_snapshot_compaction_error(shard_id: u32, node_id: u64, err: &DbError) {
    static LAST_LOGGED: Mutex<BTreeMap<(u32, u64), (String, Instant)>> =
        Mutex::new(BTreeMap::new());
    let msg = err.to_string();
    let emit = match LAST_LOGGED.lock() {
        Ok(mut last) => {
            let fresh = last.get(&(shard_id, node_id)).is_none_or(|(prev, at)| {
                *prev != msg || at.elapsed() >= Duration::from_secs(60)
            });
            if fresh {
                last.insert((shard_id, node_id), (msg.clone(), Instant::now()));
            }
            fresh
        }
        Err(_) => true,
    };
    if emit {
        eprintln!(
            "[trajectdb][multi-raft][shard={shard_id}][node={node_id}] background snapshot compaction failed; the Raft log is not compacted and keeps growing until it succeeds: {msg}"
        );
    }
}

/// Export all `EvalScore` records in `db` whose `trace_id` belongs to `owned_traces`
/// so per-shard Multi-Raft snapshots replicate ONLY this shard's scores!
#[allow(clippy::too_many_arguments)]
fn compact_snapshot_io(
    shard_id: u32,
    node_id: u64,
    persist_dir: &Path,
    db: &TrajectDb,
    apply_lock: &Mutex<()>,
    runtime: &Mutex<ShardRaftRuntime>,
    snapshot_io_lock: &Mutex<()>,
    shutdown: &AtomicBool,
    election_timeout_ms: u64,
    key_ring: Option<&KeyRing>,
) -> Result<u64> {
    let _io_guard = snapshot_io_lock
        .lock()
        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

    let (target_idx, snap_idx, cur_term, leader_id, owned_traces) = {
        let rt = runtime
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        (
            rt.persisted_applied_index.min(rt.node.commit_index),
            rt.node.snapshot_index,
            rt.node.current_term,
            rt.node.leader_id.unwrap_or(node_id),
            rt.owned_traces.clone(),
        )
    };
    if target_idx <= snap_idx {
        return Ok(snap_idx);
    }
    // Refuse before exporting any spans: a custom table held unavailable (corrupt catalog
    // entry) cannot be put in the authoritative reset header, and followers would delete it
    // (`TRA-40`). `stream_snapshot_chunks` re-checks this for any other caller.
    db.custom_tables()
        .ensure_no_unavailable_tables("Multi-Raft snapshot export")?;

    struct ExportKeyGuard<'a> {
        db: &'a TrajectDb,
        key: String,
    }
    impl Drop for ExportKeyGuard<'_> {
        fn drop(&mut self) {
            self.db.release_export_snapshot(&self.key);
        }
    }
    let export_key = format!("raft-snap-{shard_id}-{target_idx}");
    let _export_guard = ExportKeyGuard {
        db,
        key: export_key.clone(),
    };

    let tmp_dir = persist_dir.join("snapshot_stream_v2.tmp");
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)?;

    let mut chunk_count = 0usize;
    let mut cur_spans: Vec<Span> = Vec::new();
    let mut cur_scores: Vec<EvalScore> = Vec::new();
    let mut cur_est_bytes: usize = 0;

    let write_chunk_file_with_catalog =
        |spans: Vec<Span>,
         scores: Vec<EvalScore>,
         custom_tables_json: Option<String>,
         custom_tables_chunk_json: Option<String>,
         keyed_tables_json: Option<String>,
         builtin_schema_extensions_json: Option<String>,
         databases_json: Option<String>,
         mv_catalog_json: Option<String>,
         dictionaries_json: Option<String>,
         seq: usize|
         -> Result<()> {
            let chunk = SnapshotStreamChunk {
                snapshot_format_version: 2,
                shard_id,
                chunk_seq: seq,
                // Receiver uses `manifest.chunk_count` (`total_chunks_hint`) & `done` from RPC envelope,
                // eliminating the catastrophic double read/parse/re-serialize/rewrite pass!
                total_chunks: 0,
                applied_index: target_idx,
                fencing_term: cur_term,
                fencing_leader_id: leader_id,
                spans,
                scores,
                custom_tables_json,
                custom_tables_chunk_json,
                keyed_tables_json,
                builtin_schema_extensions_json,
                databases_json,
                mv_catalog_json,
                dictionaries_json,
        };
        let bytes = chunk.to_bytes();
        let disk_bytes =
            encrypt_snapshot_chunk_for_disk(shard_id, target_idx, seq, &bytes, key_ring)?;
        let path = tmp_dir.join(format!("chunk_{seq:06}.bin"));
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&path)?;
        f.write_all(&disk_bytes)?;
            // No per-chunk fsync here (`TRA-64`). Custom-table chunks are emitted while the
            // export holds pinned snapshots of every table from `Registry::read`, which releases
            // its locks before returning. Pins never block appends, edits or rewrites. A DDL
            // that replaces or drops a table waits for that table's pins while it holds the DDL
            // latch, and a whole-store `Registry::write` (remote refresh, key-ring change, key
            // purge) waits for every pin while it holds the maintenance write gate, which blocks
            // table lookups, leases and DDL until the export ends. A sync per chunk lengthened
            // that wait. This fd now closes unsynced, so a write-back error surfaces only
            // through `promote_snapshot_stream_dir`, which reopens and fsyncs every chunk file
            // and the staging directory before the rename and strictly before `compact_log`; a
            // failure there aborts the snapshot, and a crash before it leaves only this
            // discarded staging dir.
            Ok(())
        };

    let write_chunk_file = |spans: Vec<Span>,
                            scores: Vec<EvalScore>,
                            custom_tables_json: Option<String>,
                            custom_tables_chunk_json: Option<String>,
                            keyed_tables_json: Option<String>,
                            seq: usize|
     -> Result<()> {
        write_chunk_file_with_catalog(
            spans,
            scores,
            custom_tables_json,
            custom_tables_chunk_json,
            keyed_tables_json,
            None,
            None,
            None,
            None,
            seq,
        )
    };

    let mut offset = 0usize;
    let page_size = 256usize;
    loop {
        if shutdown.load(Ordering::Relaxed) {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Ok(snap_idx);
        }
        let page = db.export_hydrated_spans_page_for_key(&export_key, offset, page_size)?;
        let n = page.len();
        for sp in page {
            if !owned_traces.contains(&sp.trace_id) {
                continue;
            }
            let mut est = 512usize
                .saturating_add(sp.output_text.len())
                .saturating_add(sp.tool_args.len())
                .saturating_add(sp.tool_result.len());
            for m in &sp.input_messages {
                est = est
                    .saturating_add(m.content.len())
                    .saturating_add(32)
                    .saturating_add(m.estimated_parts_bytes());
            }
            for (k, v) in &sp.attributes {
                est = est.saturating_add(k.len()).saturating_add(16);
                match v {
                    JsonValue::String(s) => est = est.saturating_add(s.len()),
                    JsonValue::Object(_) | JsonValue::Array(_) => {
                        est = est.saturating_add(v.to_canonical_string().len());
                    }
                    _ => est = est.saturating_add(32),
                }
            }
            if cur_est_bytes.saturating_add(est) > SNAPSHOT_STREAM_TARGET_RAW_BYTES
                && !cur_spans.is_empty()
            {
                write_chunk_file(
                    std::mem::take(&mut cur_spans),
                    Vec::new(),
                    None,
                    None,
                    None,
                    chunk_count,
                )?;
                chunk_count += 1;
                cur_est_bytes = 0;
            }
            cur_est_bytes = cur_est_bytes.saturating_add(est);
            cur_spans.push(sp);
        }
        if n < page_size {
            break;
        }
        offset = offset.saturating_add(n);
    }

    // Stream eval scores per owned trace in bounded raw chunks (the keyed-table export below
    // also covers non-trace-scoped eval_lsm records including roles, RLS policies, and views).
    let mut sorted_traces: Vec<TraceId> = owned_traces.iter().copied().collect();
    sorted_traces.sort_by_key(|t| t.to_hex());
    for tid in &sorted_traces {
        let trace_scores = db.export_scores_for_trace(tid)?;
        for sc in trace_scores {
        let est = 256usize.saturating_add(sc.rationale.len());
        if cur_est_bytes.saturating_add(est) > SNAPSHOT_STREAM_TARGET_RAW_BYTES
            && (!cur_spans.is_empty() || !cur_scores.is_empty())
        {
            write_chunk_file(
                std::mem::take(&mut cur_spans),
                std::mem::take(&mut cur_scores),
                None,
                None,
                    None,
                chunk_count,
            )?;
            chunk_count += 1;
            cur_est_bytes = 0;
        }
        cur_est_bytes = cur_est_bytes.saturating_add(est);
        cur_scores.push(sc);
    }
    }

    // Flush any buffered spans/scores before streaming custom-table chunks.
    if !cur_spans.is_empty() || !cur_scores.is_empty() {
        write_chunk_file(
            std::mem::take(&mut cur_spans),
            std::mem::take(&mut cur_scores),
            None,
            None,
            None,
            chunk_count,
        )?;
        chunk_count += 1;
    }

    // Stream the custom-table schema header, then row batches of about 1 MiB JSON (a larger row
    // gets its own chunk). Export decodes one whole segment at a time (`TRA-64`).
    const SNAPSHOT_STREAM_CUSTOM_CHUNK_RAW_BYTES: usize = 1024 * 1024;
    let tables = db.custom_tables().list_tables()?;
    if !tables.is_empty() && !key_ring.is_some_and(|k| k.has_master_key()) {
                for tbl in &tables {
                    if let Some(col) =
                        tbl.columns.iter().find(|c| {
                            matches!(
                            c.encryption,
                            Some(crate::storage::custom_tables::ColumnEncryption::NamedKey(_))
                                | Some(crate::storage::custom_tables::ColumnEncryption::DatabaseKey)
                        )
                        })
                    {
                        let _ = fs::remove_dir_all(&tmp_dir);
                        return Err(DbError::PermissionDenied(format!(
                            "refusing to export custom table '{}' with encrypted column '{}' into an unencrypted Multi-Raft snapshot (configure a master KMS KeyRing)",
                            tbl.name, col.name
                        )));
                    }
                }
            }
    db.custom_tables().stream_snapshot_chunks(
        SNAPSHOT_STREAM_CUSTOM_CHUNK_RAW_BYTES,
        |ct_chunk_json| {
            write_chunk_file(
                Vec::new(),
                Vec::new(),
                None,
                Some(ct_chunk_json),
                None,
                chunk_count,
            )?;
            chunk_count += 1;
            Ok(())
        },
    )?;

    // Stream `eval_lsm` keyed tables (scores, memories, media chunks, checkpoints, etc.) in
    // chunks of about 1 MiB raw JSON (`TRA-64`). Limits: each keyed namespace is still read
    // whole into leader memory before it is chunked, and a single entry larger than the target
    // travels in its own chunk, which a follower rejects above the 96 MiB raw chunk cap.
    const SNAPSHOT_STREAM_KEYED_CHUNK_RAW_BYTES: usize = 1024 * 1024;
    db.stream_keyed_tables_chunks(SNAPSHOT_STREAM_KEYED_CHUNK_RAW_BYTES, |kt_chunk_json| {
        write_chunk_file(
            Vec::new(),
            Vec::new(),
            None,
            None,
            Some(kt_chunk_json),
            chunk_count,
        )?;
        chunk_count += 1;
        Ok(())
    })?;

    // Emit each catalog component in its own dedicated chunk so large MV state, dictionaries,
    // databases, and built-in schema extensions never share a single combined chunk budget.
    let builtin_ext_json = db.export_builtin_schema_extensions_json()?;
    let databases_json = db.export_databases_json()?;
    write_chunk_file_with_catalog(
        Vec::new(),
        Vec::new(),
        None,
        None,
        None,
        Some(builtin_ext_json),
        Some(databases_json),
        None,
        None,
        chunk_count,
    )?;
    chunk_count += 1;

    let mv_catalog_json = String::from_utf8(db.mv_catalog().export_state_bytes()?)
        .map_err(|e| DbError::Corruption(e.to_string()))?;
    write_chunk_file_with_catalog(
        Vec::new(),
        Vec::new(),
        None,
        None,
        None,
        None,
        None,
        Some(mv_catalog_json),
        None,
        chunk_count,
    )?;
    chunk_count += 1;

    let dictionaries_json = String::from_utf8(db.dictionaries().export_state_bytes()?)
        .map_err(|e| DbError::Corruption(e.to_string()))?;
    write_chunk_file_with_catalog(
        Vec::new(),
        Vec::new(),
        None,
        None,
        None,
        None,
        None,
        None,
        Some(dictionaries_json),
        chunk_count,
    )?;
    chunk_count += 1;

    let chunks_dir = promote_snapshot_stream_dir(persist_dir, &tmp_dir, target_idx)?;
    let manifest = SnapshotStreamManifest {
        shard_id,
        applied_index: target_idx,
        fencing_term: cur_term,
        fencing_leader_id: leader_id,
        chunk_count,
        chunks_dir: chunks_dir.to_string_lossy().into_owned(),
    };
    let snap_bytes = manifest.to_bytes();
    // Strict lock ordering: `snapshot_io_lock -> apply_lock -> runtime`.
    // Holding `_apply_guard` across reading fresh `rt.owned_traces` AND `persist_owned_traces`
    // eliminates the race where `apply_committed` appends a new trace delta and gets clobbered
    // by a stale `owned_traces` snapshot!
    let _apply_guard = apply_lock
        .lock()
        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
    let final_owned = {
        let mut rt = runtime
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if target_idx <= rt.node.snapshot_index {
            return Ok(rt.node.snapshot_index);
        }
        rt.node.compact_log(target_idx, snap_bytes)?;
        rt.compaction_grace_until =
            Some(Instant::now() + Duration::from_millis(election_timeout_ms.max(250)));
        let mut merged = rt.owned_traces.clone();
        // Ensure any trace captured in this snapshot that wasn't explicitly removed stays tracked.
        for tid in &owned_traces {
            if rt.owned_traces.contains(tid) {
                merged.insert(*tid);
            }
        }
        merged
    };
    persist_owned_traces(
        &persist_dir.join("owned_traces.state"),
        shard_id,
        &final_owned,
        key_ring,
    )?;
    Ok(target_idx)
}

/// Atomically promote a staged streaming snapshot chunk directory into an immutable versioned
/// subdirectory `<persist_dir>/snapshot_stream_v2/snap_<applied_index:012>_<nonce>/`, pruning
/// older snapshot generations while keeping the 2 most recent so concurrent peer readers never
/// hit `ENOENT` during snapshot rotation.
fn promote_snapshot_stream_dir(
    persist_dir: &Path,
    src_dir: &Path,
    applied_index: u64,
) -> Result<PathBuf> {
    // Crash durability barrier STRICTLY BEFORE `raft.compact_log(...)`:
    // fsync every chunk file + `src_dir` -> rename -> fsync `dst_dir` + `base_dir` + `persist_dir`!
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_file() {
            crate::storage::kernel_io::open_file_for_sync(&p)?.sync_all()?;
        }
    }
    crate::storage::kernel_io::sync_dir(src_dir)?;

    let base_dir = persist_dir.join("snapshot_stream_v2");
    fs::create_dir_all(&base_dir)?;
    let nonce = SpanId::new_random().to_hex();
    let dst_dir = base_dir.join(format!("snap_{applied_index:012}_{nonce}"));
    fs::rename(src_dir, &dst_dir)?;
    crate::storage::kernel_io::sync_dir(&dst_dir)?;
    crate::storage::kernel_io::sync_dir(&base_dir)?;
    crate::storage::kernel_io::sync_dir(persist_dir)?;

    // Prune legacy flat chunk files and older snapshot dirs, retaining the 2 newest generations.
    if let Ok(entries) = fs::read_dir(&base_dir) {
        let mut snap_dirs: Vec<(String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() && name.starts_with("snap_") {
                snap_dirs.push((name, path));
            } else if path.is_file() {
                let _ = fs::remove_file(&path);
            }
        }
        snap_dirs.sort_by(|a, b| a.0.cmp(&b.0));
        if snap_dirs.len() > 2 {
            for (_, old_path) in &snap_dirs[..snap_dirs.len() - 2] {
                if old_path != &dst_dir {
                    let _ = fs::remove_dir_all(old_path);
                }
            }
        }
    }
    Ok(dst_dir)
}

fn encode_request_vote_req_json(r: &RequestVoteReq) -> Result<JsonValue> {
    let mut m = BTreeMap::new();
    m.insert("term".into(), encode_checked_raft_term(r.term, "term", "RequestVoteReq")?);
    m.insert(
        "candidate_id".into(),
        encode_checked_raft_u64(r.candidate_id, "candidate_id", "RequestVoteReq")?,
    );
    m.insert(
        "last_log_index".into(),
        encode_checked_raft_u64(r.last_log_index, "last_log_index", "RequestVoteReq")?,
    );
    m.insert(
        "last_log_term".into(),
        encode_checked_raft_term(r.last_log_term, "last_log_term", "RequestVoteReq")?,
    );
    Ok(JsonValue::Object(m))
}

fn encode_pre_vote_req_json(r: &RequestVoteReq) -> Result<JsonValue> {
    let mut m = BTreeMap::new();
    m.insert("term".into(), encode_checked_raft_term(r.term, "term", "PreVoteReq")?);
    m.insert(
        "candidate_id".into(),
        encode_checked_raft_u64(r.candidate_id, "candidate_id", "PreVoteReq")?,
    );
    m.insert(
        "last_log_index".into(),
        encode_checked_raft_u64(r.last_log_index, "last_log_index", "PreVoteReq")?,
    );
    m.insert(
        "last_log_term".into(),
        encode_checked_raft_term(r.last_log_term, "last_log_term", "PreVoteReq")?,
    );
    m.insert("pre_vote".into(), JsonValue::Bool(true));
    Ok(JsonValue::Object(m))
}

fn decode_request_vote_req_json(v: &JsonValue) -> Result<RequestVoteReq> {
    Ok(RequestVoteReq {
        term: parse_required_strict_raft_term(v, "term", "RequestVoteReq")?,
        candidate_id: parse_required_strict_raft_u64(v, "candidate_id", "RequestVoteReq")?,
        last_log_index: parse_optional_strict_raft_u64(v, "last_log_index", "RequestVoteReq")?,
        last_log_term: parse_optional_strict_raft_term(v, "last_log_term", "RequestVoteReq")?,
    })
}

fn insert_supported_ops_fields(m: &mut BTreeMap<String, JsonValue>) {
    m.insert(
        "protocol_version".into(),
        JsonValue::Int(MULTI_RAFT_PROTOCOL_VERSION as i64),
    );
    m.insert(
        "supported_ops".into(),
        JsonValue::Array(
            MULTI_RAFT_SUPPORTED_OPS
                .iter()
                .map(|s| JsonValue::String((*s).to_string()))
                .collect(),
        ),
    );
}

fn encode_request_vote_resp_json(r: &RequestVoteResp) -> Result<JsonValue> {
    let mut m = BTreeMap::new();
    m.insert("term".into(), encode_checked_raft_term(r.term, "term", "RequestVoteResp")?);
    m.insert("vote_granted".into(), JsonValue::Bool(r.vote_granted));
    insert_supported_ops_fields(&mut m);
    Ok(JsonValue::Object(m))
}

fn decode_request_vote_resp_json(v: &JsonValue) -> Result<RequestVoteResp> {
    Ok(RequestVoteResp {
        term: parse_required_strict_raft_term(v, "term", "RequestVoteResp")?,
        vote_granted: v
            .get("vote_granted")
            .and_then(|x| x.as_bool())
            .unwrap_or(false),
    })
}

fn try_encode_append_entries_req_json(r: &AppendEntriesReq) -> Result<JsonValue> {
    let mut m = BTreeMap::new();
    m.insert("term".into(), encode_checked_raft_term(r.term, "term", "AppendEntriesReq")?);
    m.insert(
        "leader_id".into(),
        encode_checked_raft_u64(r.leader_id, "leader_id", "AppendEntriesReq")?,
    );
    m.insert(
        "prev_log_index".into(),
        encode_checked_raft_u64(r.prev_log_index, "prev_log_index", "AppendEntriesReq")?,
    );
    m.insert(
        "prev_log_term".into(),
        encode_checked_raft_term(r.prev_log_term, "prev_log_term", "AppendEntriesReq")?,
    );
    m.insert(
        "leader_commit".into(),
        encode_checked_raft_u64(r.leader_commit, "leader_commit", "AppendEntriesReq")?,
    );
    let mut entries = Vec::with_capacity(r.entries.len());
    for e in &r.entries {
        let mut em = BTreeMap::new();
        em.insert(
            "index".into(),
            encode_checked_raft_u64(e.index, "index", "AppendEntriesReq.entry")?,
        );
        em.insert(
            "term".into(),
            encode_checked_raft_term(e.term, "term", "AppendEntriesReq.entry")?,
        );
        em.insert(
            "command_b64".into(),
            JsonValue::String(base64_encode(&e.command)),
        );
        entries.push(JsonValue::Object(em));
    }
    m.insert("entries".into(), JsonValue::Array(entries));
    Ok(JsonValue::Object(m))
}

pub fn encode_append_entries_req_json(r: &AppendEntriesReq) -> JsonValue {
    try_encode_append_entries_req_json(r)
        .expect("AppendEntriesReq contains out-of-range Raft term or index")
}

fn decode_append_entries_req_json(v: &JsonValue) -> Result<AppendEntriesReq> {
    let term = parse_required_strict_raft_term(v, "term", "AppendEntriesReq")?;
    let leader_id = parse_required_strict_raft_u64(v, "leader_id", "AppendEntriesReq")?;
    let prev_log_index = parse_optional_strict_raft_u64(v, "prev_log_index", "AppendEntriesReq")?;
    let prev_log_term = parse_optional_strict_raft_term(v, "prev_log_term", "AppendEntriesReq")?;
    let leader_commit = parse_optional_strict_raft_u64(v, "leader_commit", "AppendEntriesReq")?;
    let mut entries = Vec::new();
    if let Some(arr) = v.get("entries").and_then(|x| x.as_array()) {
        entries.reserve(arr.len());
        for item in arr {
            let index = parse_required_strict_raft_u64(item, "index", "log entry")?;
            let eterm = parse_required_strict_raft_term(item, "term", "log entry")?;
            let b64 = item
                .get("command_b64")
                .and_then(|x| x.as_str())
                .unwrap_or("");
            let command = base64_decode(b64)?;
            entries.push(RaftLogEntry {
                index,
                term: eterm,
                command,
            });
        }
    }
    Ok(AppendEntriesReq {
        term,
        leader_id,
        prev_log_index,
        prev_log_term,
        entries,
        leader_commit,
    })
}

fn encode_append_entries_resp_json(r: &AppendEntriesResp) -> Result<JsonValue> {
    let mut m = BTreeMap::new();
    m.insert(
        "term".into(),
        encode_checked_raft_term(r.term, "term", "AppendEntriesResp")?,
    );
    m.insert("success".into(), JsonValue::Bool(r.success));
    m.insert(
        "match_index".into(),
        encode_checked_raft_u64(r.match_index, "match_index", "AppendEntriesResp")?,
    );
    insert_supported_ops_fields(&mut m);
    Ok(JsonValue::Object(m))
}

fn decode_append_entries_resp_json(v: &JsonValue) -> Result<AppendEntriesResp> {
    Ok(AppendEntriesResp {
        term: parse_required_strict_raft_term(v, "term", "AppendEntriesResp")?,
        success: v.get("success").and_then(|x| x.as_bool()).unwrap_or(false),
        match_index: parse_optional_strict_raft_u64(v, "match_index", "AppendEntriesResp")?,
    })
}

fn encode_install_snapshot_chunk_req_json(
    r: &InstallSnapshotReq,
    offset: usize,
    total_len: usize,
    done: bool,
    chunk: &[u8],
) -> Result<JsonValue> {
    let mut m = BTreeMap::new();
    m.insert(
        "term".into(),
        encode_checked_raft_term(r.term, "term", "InstallSnapshotReq")?,
    );
    m.insert(
        "leader_id".into(),
        encode_checked_raft_u64(r.leader_id, "leader_id", "InstallSnapshotReq")?,
    );
    m.insert(
        "last_included_index".into(),
        encode_checked_raft_u64(
            r.last_included_index,
            "last_included_index",
            "InstallSnapshotReq",
        )?,
    );
    m.insert(
        "last_included_term".into(),
        encode_checked_raft_term(
            r.last_included_term,
            "last_included_term",
            "InstallSnapshotReq",
        )?,
    );
    m.insert(
        "offset".into(),
        encode_checked_raft_u64(offset as u64, "offset", "InstallSnapshotReq")?,
    );
    m.insert(
        "total_len".into(),
        encode_checked_raft_u64(total_len as u64, "total_len", "InstallSnapshotReq")?,
    );
    m.insert("done".into(), JsonValue::Bool(done));
    m.insert("data_b64".into(), JsonValue::String(base64_encode(chunk)));
    Ok(JsonValue::Object(m))
}

fn decode_install_snapshot_chunk_req_json(
    v: &JsonValue,
) -> Result<(InstallSnapshotReq, usize, usize, bool)> {
    let term = parse_required_strict_raft_term(v, "term", "InstallSnapshotReq")?;
    let leader_id = parse_required_strict_raft_u64(v, "leader_id", "InstallSnapshotReq")?;
    let last_included_index =
        parse_optional_strict_raft_u64(v, "last_included_index", "InstallSnapshotReq")?;
    let last_included_term =
        parse_optional_strict_raft_term(v, "last_included_term", "InstallSnapshotReq")?;
    let b64 = v.get("data_b64").and_then(|x| x.as_str()).unwrap_or("");
    let data = base64_decode(b64)?;
    let offset = parse_optional_strict_raft_u64(v, "offset", "InstallSnapshotReq")? as usize;
    let total_len = match v.get("total_len") {
        None | Some(JsonValue::Null) => data.len(),
        Some(val) => parse_strict_raft_u64(val, "total_len", "InstallSnapshotReq")? as usize,
    };
    let done = v.get("done").and_then(|x| x.as_bool()).unwrap_or(true);
    Ok((
        InstallSnapshotReq {
            term,
            leader_id,
            last_included_index,
            last_included_term,
            data,
        },
        offset,
        total_len,
        done,
    ))
}

fn encode_install_snapshot_resp_json(r: &InstallSnapshotResp) -> Result<JsonValue> {
    let mut m = BTreeMap::new();
    m.insert(
        "term".into(),
        encode_checked_raft_term(r.term, "term", "InstallSnapshotResp")?,
    );
    m.insert("success".into(), JsonValue::Bool(r.success));
    insert_supported_ops_fields(&mut m);
    Ok(JsonValue::Object(m))
}

fn decode_install_snapshot_resp_json(v: &JsonValue) -> Result<InstallSnapshotResp> {
    Ok(InstallSnapshotResp {
        term: parse_required_strict_raft_term(v, "term", "InstallSnapshotResp")?,
        success: v.get("success").and_then(|x| x.as_bool()).unwrap_or(false),
    })
}

// ── Unit Tests ────────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::DbConfig;
    use crate::model::span::SpanKind;

    fn temp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "trajectdb_multiraft_unit_{label}_{}",
            SpanId::new_random().to_hex()
        ))
    }

    fn purge_test_group(dir: &std::path::Path) -> Result<Arc<ShardRaftGroup>> {
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db")))?);
        ShardRaftGroup::open(ShardRaftConfig::new(
            7, 1, "127.0.0.1:0", HashMap::new(), dir, db,
        ))
    }

    /// TRA-364: the leader pre-checks find the ClickHouse `query` parameter the way the apply-time
    /// handler does, by decoding the name once and comparing it case-sensitively.
    #[test]
    fn tra364_leader_finds_the_query_parameter_by_its_decoded_name() {
        let encoded = "INSERT+INTO+t+VALUES+%281%29";
        let sql = "INSERT INTO t VALUES (1)";
        // `%71uery` decodes to `query`: the handler runs this SQL, so the leader must see it.
        let name_encoded = format!("%71uery={encoded}");
        assert_eq!(
            crate::server::routes::parse_query_param(&name_encoded, "query").as_deref(),
            Some(sql)
        );
        assert_eq!(
            replicated_http_write_sql("/", &name_encoded, b""),
            Some(sql.to_string())
        );
        // `QUERY` is not the handler's parameter: the handler reads the body, and so must the leader.
        let upper = format!("QUERY={encoded}");
        assert_eq!(crate::server::routes::parse_query_param(&upper, "query"), None);
        assert_eq!(
            replicated_http_write_sql("/", &upper, b"SELECT 1"),
            Some("SELECT 1".to_string())
        );
        // Positive control: the plain name, with the value decoded once.
        assert_eq!(
            replicated_http_write_sql("/", "query=SELECT%20%2541", b""),
            Some("SELECT %41".to_string())
        );
    }

    #[test]
    fn replicated_purges_use_the_logged_floor_for_filter_sql_and_http() -> Result<()> {
        let tid = TraceId::new_random();
        let commands = [
            MultiRaftCmd::DeleteByFilter {
                fencing_term: 1, trace_id: Some(tid.to_hex()), user_id: None,
            },
            MultiRaftCmd::ExecuteDdl {
                fencing_term: 1, sql: "DELETE USER 'u1'".into(), caller_role: None,
            },
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 1,
                method: "DELETE".into(),
                path: format!("/api/v1/traces/{}", tid.to_hex()),
                query: String::new(),
                body_b64: String::new(),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: Some(ReplicatedPrincipal {
                    actor: "admin".into(), resolved_role: None, is_admin: true,
                    is_superuser: true, can_write: true, tenant_scopes: Vec::new(),
                    unscoped_single_tenant: true, auth_method: "open_dev".into(),
                }),
            },
        ];
        for cmd in commands {
            let dir = temp_dir("purge_floor");
            let group = purge_test_group(&dir)?;
            let db = &group.db;
            let mut m = crate::memory::MemoryRecord::from_json(&json::parse(
                r#"{"memory_id":"linked","user_id":"u1","content":"tea","recorded_ns":1}"#,
            )?)?;
            m.source_trace_id = Some(tid);
            db.put_memory(m.clone())?;
            let mut value = cmd.to_json();
            if let JsonValue::Object(fields) = &mut value {
                fields.insert("purge_floor_ns".into(), JsonValue::Int(100));
            }
            let outcome = group.apply_single_entry(
                &RaftLogEntry {
                    index: 1, term: 1, command: value.to_canonical_string().into_bytes(),
                },
                false,
            )?;
            assert!(outcome.apply_error.is_none());
            // A zero floor admits the stale write; a replica-local clock rejects both.
            m.recorded_ns = 99;
            db.put_memory(m.clone())?;
            assert!(db.recall_memories("tea", Some("u1"), None, 10)?.is_empty());
            m.recorded_ns = 101;
            db.put_memory(m)?;
            assert_eq!(db.recall_memories("tea", Some("u1"), None, 10)?.len(), 1);
            drop(group);
            let _ = fs::remove_dir_all(dir);
        }
        Ok(())
    }

    /// TRA-207: a GDPR erasure that fails only because of this replica's own state (here,
    /// detached cold segments) must halt apply on every replica, proposer included. It
    /// must never be recorded as a deterministic apply error, which would advance
    /// `applied_index` and let this replica skip an erasure the others complete.
    #[test]
    fn node_local_erasure_blocker_halts_apply_instead_of_skipping() -> Result<()> {
        use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
        let dir = temp_dir("gdpr_detached_cold");
        let cold: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let tid = TraceId::new_random();
        let old_ns = 1_700_000_000_000_000_000u64;
        {
            let mut cfg = DbConfig::new(dir.join("db"));
            cfg.cold_store = Some(cold.clone());
            let db = TrajectDb::open(cfg)?;
            db.ingest_span(Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                user_id: "u-cold".into(),
                name: "call".into(),
                start_ns: old_ns,
                end_ns: old_ns + 1000,
                ..Span::default()
            })?;
            db.flush()?;
            db.set_retention_policy(crate::storage::tiering::RetentionPolicy {
                policy_id: "tra207_cold".into(),
                warm_after_secs: Some(60),
                cold_after_secs: Some(3600),
                tape_after_secs: None,
                expire_after_secs: None,
                keep_eval_scores_forever: true,
                rules: Vec::new(),
                created_ns: old_ns,
            })?;
            let moved = db.apply_retention(None, None, Some(old_ns + 7200 * 1_000_000_000))?;
            assert_eq!(moved.get("moved_cold").and_then(|v| v.as_i64()), Some(1));
        }
        // Reopen without the cold store: the cold segment is now detached on this node only.
        let group = purge_test_group(&dir)?;
        // Direct (non-replicated) callers keep their client error.
        assert!(matches!(
            group.db.delete_user_data("u-cold"),
            Err(DbError::InvalidArgument(ref m)) if m.contains("detached")
        ));
        assert!(matches!(
            group.db.purge_trace(&tid),
            Err(DbError::InvalidArgument(ref m)) if m.contains("detached")
        ));

        let admin = ReplicatedPrincipal {
            actor: "admin".into(), resolved_role: None, is_admin: true,
            is_superuser: true, can_write: true, tenant_scopes: Vec::new(),
            unscoped_single_tenant: true, auth_method: "open_dev".into(),
        };
        let commands = [
            MultiRaftCmd::DeleteByFilter {
                fencing_term: 1, trace_id: None, user_id: Some("u-cold".into()),
            },
            MultiRaftCmd::DeleteByFilter {
                fencing_term: 1, trace_id: Some(tid.to_hex()), user_id: None,
            },
            MultiRaftCmd::ExecuteDdl {
                fencing_term: 1, sql: "DELETE USER 'u-cold'".into(), caller_role: None,
            },
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 1,
                method: "DELETE".into(),
                path: format!("/api/v1/traces/{}", tid.to_hex()),
                query: String::new(),
                body_b64: String::new(),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: Some(admin),
            },
        ];
        for (i, cmd) in commands.iter().enumerate() {
            for locally_proposed in [false, true] {
                let entry = RaftLogEntry {
                    index: i as u64 + 1,
                    term: 1,
                    command: cmd.to_json().to_canonical_string().into_bytes(),
                };
                match group.apply_single_entry(&entry, locally_proposed) {
                    Ok(outcome) => panic!(
                        "command {i} (proposer={locally_proposed}) advanced apply on a \
                         node-local erasure blocker: apply_error={:?} http={:?}",
                        outcome.apply_error,
                        outcome.http_response.map(|(status, _)| status)
                    ),
                    Err(err) => assert!(
                        matches!(err, DbError::Storage(_)),
                        "command {i} (proposer={locally_proposed}) must halt with Storage: {err}"
                    ),
                }
            }
        }
        // Once the operator attaches the cold store, the same committed entry applies.
        let count = || -> Result<Option<i64>> {
            Ok(group.db.query("SELECT COUNT(*) FROM spans")?.rows[0][0].as_i64())
        };
        group.db.attach_cold_object_store(cold.clone())?;
        assert_eq!(count()?, Some(1), "the halted erasure must not have run");
        let outcome = group.apply_single_entry(
            &RaftLogEntry {
                index: 1, term: 1, command: commands[0].to_json().to_canonical_string().into_bytes(),
            },
            false,
        )?;
        assert!(outcome.apply_error.is_none(), "{:?}", outcome.apply_error);
        assert_eq!(count()?, Some(0), "the user's cold span must be erased");
        drop(group);
        let _ = fs::remove_dir_all(dir);
        Ok(())
    }

    /// TRA-207: the same node-local blocker through the follower apply loop. A committed DELETE
    /// USER that this replica cannot run halts the shard with `applied_index` unchanged, and the
    /// same committed entry applies once the operator attaches the cold store.
    #[test]
    fn follower_erasure_blocker_halts_shard_until_cold_store_is_attached() -> Result<()> {
        use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
        let dir = temp_dir("gdpr_detached_cold_follower");
        let cold: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let old_ns = 1_700_000_000_000_000_000u64;
        {
            let mut cfg = DbConfig::new(dir.join("db"));
            cfg.cold_store = Some(cold.clone());
            let db = TrajectDb::open(cfg)?;
            db.ingest_span(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                user_id: "u-cold".into(),
                name: "call".into(),
                start_ns: old_ns,
                end_ns: old_ns + 1000,
                ..Span::default()
            })?;
            db.flush()?;
            db.set_retention_policy(crate::storage::tiering::RetentionPolicy {
                policy_id: "tra207_cold_follower".into(),
                warm_after_secs: Some(60),
                cold_after_secs: Some(3600),
                tape_after_secs: None,
                expire_after_secs: None,
                keep_eval_scores_forever: true,
                rules: Vec::new(),
                created_ns: old_ns,
            })?;
            let moved = db.apply_retention(None, None, Some(old_ns + 7200 * 1_000_000_000))?;
            assert_eq!(moved.get("moved_cold").and_then(|v| v.as_i64()), Some(1));
        }
        // Reopen without the cold store: the cold segment is now detached on this node only.
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db")))?);
        let mut peers = HashMap::new();
        peers.insert(1u64, "127.0.0.1:1".to_string());
        let follower = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            2,
            "127.0.0.1:0",
            peers,
            dir.join("follower_raft"),
            db.clone(),
        ))?;
        let ae = AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![RaftLogEntry {
                index: 1,
                term: 1,
                command: MultiRaftCmd::DeleteByFilter {
                    fencing_term: 1,
                    trace_id: None,
                    user_id: Some("u-cold".into()),
                }
                .to_bytes(),
            }],
            leader_commit: 1,
        };
        let (resp, should_apply) = follower.handle_append_entries_deferred(&ae)?;
        assert!(resp.success && should_apply);
        for attempt in 0..2 {
            let err = follower
                .apply_committed()
                .expect_err("a node-local erasure blocker must halt follower apply");
            assert!(matches!(err, DbError::Storage(_)), "attempt {attempt}: {err:?}");
            assert_eq!(
                follower.last_applied_index(),
                0,
                "attempt {attempt}: applied_index must not move past the erasure"
            );
            assert!(db.is_multi_raft_apply_halted(), "attempt {attempt}: the shard must report halted");
        }
        let count = || -> Result<Option<i64>> {
            Ok(db.query("SELECT COUNT(*) FROM spans")?.rows[0][0].as_i64())
        };
        db.attach_cold_object_store(cold.clone())?;
        assert_eq!(count()?, Some(1), "the halted erasure must not have run");
        follower.apply_committed()?;
        assert_eq!(follower.last_applied_index(), 1);
        assert!(!db.is_multi_raft_apply_halted());
        assert_eq!(count()?, Some(0), "the user's cold span must be erased after the store is attached");
        drop(follower);
        drop(db);
        let _ = fs::remove_dir_all(dir);
        Ok(())
    }

    /// TRA-207: the detached remote Eval SST blocker through the follower apply loop. A score
    /// published to an object-store-primary prefix leaves only a `remote_sst` entry on local
    /// disk. Reopened without the store, the replica cannot plan a user erasure: a committed
    /// DELETE USER halts the shard with `applied_index` unchanged, and the same committed entry
    /// applies once the operator attaches the store.
    #[test]
    fn follower_erasure_blocker_halts_shard_until_remote_eval_ssts_are_attached() -> Result<()> {
        use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
        let dir = temp_dir("gdpr_detached_eval_follower");
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let primary_cfg = |cold_store: Option<Arc<dyn ObjectStore>>| {
            let mut cfg = DbConfig::new(dir.join("db"));
            cfg.object_store_primary = true;
            cfg.object_store_prefix = "tra207_eval".into();
            cfg.cold_store = cold_store;
            cfg
        };
        {
            // Scores only: a span would also leave a detached cold segment, and that blocker
            // fires first.
            let db = TrajectDb::open(primary_cfg(Some(store.clone())))?;
            let now = now_unix_nanos();
            db.put_score(EvalScore {
                score_id: "sc-tra207-eval".into(),
                trace_id: TraceId::new_random(),
                span_id: None,
                name: "accuracy".into(),
                value_num: Some(0.9),
                value_bool: None,
                value_cat: None,
                source: crate::model::eval::ScoreSource::LlmJudge,
                evaluator_version: "v1".into(),
                rationale: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: now,
                version_ns: now,
            })?;
            db.flush()?;
        }
        let lsm_manifest = fs::read_to_string(dir.join("db").join("eval_lsm").join("LSM_MANIFEST"))?;
        assert!(
            lsm_manifest.contains("remote_sst="),
            "the flush must publish the score SST and keep only its remote entry: {lsm_manifest}"
        );
        // Reopen without the store: the Eval SSTs are now detached on this node only.
        let db = Arc::new(TrajectDb::open(primary_cfg(None))?);
        // A direct caller sees the Eval SST blocker, not the cold-segment one.
        assert!(matches!(
            db.delete_user_data("u-eval"),
            Err(DbError::Storage(ref m)) if m.contains("remote Eval SSTs")
        ));
        let mut peers = HashMap::new();
        peers.insert(1u64, "127.0.0.1:1".to_string());
        let follower = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            2,
            "127.0.0.1:0",
            peers,
            dir.join("follower_raft"),
            db.clone(),
        ))?;
        let ae = AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![RaftLogEntry {
                index: 1,
                term: 1,
                command: MultiRaftCmd::DeleteByFilter {
                    fencing_term: 1,
                    trace_id: None,
                    user_id: Some("u-eval".into()),
                }
                .to_bytes(),
            }],
            leader_commit: 1,
        };
        let (resp, should_apply) = follower.handle_append_entries_deferred(&ae)?;
        assert!(resp.success && should_apply);
        for attempt in 0..2 {
            let err = follower
                .apply_committed()
                .expect_err("detached remote Eval SSTs must halt follower apply");
            assert!(
                matches!(err, DbError::Storage(ref m) if m.contains("remote Eval SSTs")),
                "attempt {attempt}: {err:?}"
            );
            assert_eq!(
                follower.last_applied_index(),
                0,
                "attempt {attempt}: applied_index must not move past the erasure"
            );
            assert!(db.is_multi_raft_apply_halted(), "attempt {attempt}: the shard must report halted");
        }
        db.attach_cold_object_store(store.clone())?;
        follower.apply_committed()?;
        assert_eq!(follower.last_applied_index(), 1);
        assert!(!db.is_multi_raft_apply_halted());
        drop(follower);
        drop(db);
        let _ = fs::remove_dir_all(dir);
        Ok(())
    }

    #[test]
    fn snapshot_install_preserves_zero_and_historical_span_costs() -> Result<()> {
        for streamed in [false, true] {
            let dir = temp_dir("snapshot_cost");
            let group = purge_test_group(&dir)?;
            let tid = TraceId::new_random();
            let billable = |name: &str, cost_usd| Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: name.into(),
                model: "claude-sonnet-4".into(),
                input_tokens: 10_000,
                cache_write_tokens: 8_000,
                output_tokens: 1_000,
                cost_usd,
                ..Span::default()
            };
            let spans = normalize_spans_for_replication(vec![
                billable("a-unpriced", 0.0),
                billable("b-historical", 0.075),
            ]);
            if streamed {
                let chunk = SnapshotStreamChunk {
                    snapshot_format_version: 2,
                    shard_id: 7, chunk_seq: 0, total_chunks: 1, applied_index: 2,
                    fencing_term: 1, fencing_leader_id: 2, spans, scores: Vec::new(),
                    custom_tables_chunk_json: None,
                    custom_tables_json: None, keyed_tables_json: None,
                    builtin_schema_extensions_json: None, databases_json: None,
                    mv_catalog_json: None, dictionaries_json: None,
                };
                let req = InstallSnapshotReq {
                    term: 1, leader_id: 2, last_included_index: 2, last_included_term: 1,
                    data: chunk.to_bytes(),
                };
                assert!(group.handle_install_snapshot_chunk(&req, 0, 1, true)?.success);
            } else {
                let snap = ShardSnapshotPayload {
                    shard_id: 7, applied_index: 2, fencing_term: 1, fencing_leader_id: 2,
                    spans, scores: Vec::new(),
                    custom_tables_json: None, keyed_tables_json: None,
                    builtin_schema_extensions_json: None, databases_json: None,
                    mv_catalog_json: None, dictionaries_json: None,
                };
                group.install_snapshot_into_db(&snap, &HashSet::new())?;
            }
            // A new span with identical token counts must still be priced.
            group.db.ingest_spans_lww(vec![billable("c-fresh", 0.0)])?;
            let result = group.db.query("SELECT cost_usd FROM spans ORDER BY name")?;
            assert_eq!(result.rows.len(), 3);
            for (row, expected) in result.rows.iter().zip([0.0, 0.075, 0.051]) {
                assert!((row[0].as_f64().unwrap() - expected).abs() < 1e-9, "{row:?}");
            }
            drop(group);
            let _ = fs::remove_dir_all(dir);
        }
        Ok(())
    }

    #[test]
    fn snapshot_trace_reconciliation_preserves_exported_future_overlays() -> Result<()> {
        for streamed in [false, true] {
            let dir = temp_dir("purge_snapshot");
            let group = purge_test_group(&dir)?;
            let db = &group.db;
            let tid = TraceId::new_random();
            let span = || Span { trace_id: tid, span_id: SpanId::new_random(), ..Span::default() };
            let mut spans = normalize_spans_for_replication(vec![span(), span()]);
            db.ingest_spans_lww(spans.clone())?;
            let mut m = crate::memory::MemoryRecord::from_json(&json::parse(
                r#"{"memory_id":"keep","content":"tea","recorded_ns":4102444800000000000}"#,
            )?)?;
            m.source_trace_id = Some(tid);
            db.put_memory(m.clone())?;
            let keyed_tables_json = db.export_keyed_tables_json()?;
            m.memory_id = "stale".into();
            db.put_memory(m)?;
            if streamed {
                spans.truncate(1);
                let chunk = SnapshotStreamChunk {
                    snapshot_format_version: 2,
                    shard_id: 7, chunk_seq: 0, total_chunks: 1, applied_index: 2,
                    fencing_term: 1, fencing_leader_id: 2, spans, scores: Vec::new(),
                    custom_tables_json: None, custom_tables_chunk_json: None, keyed_tables_json,
                    builtin_schema_extensions_json: None, databases_json: None,
                    mv_catalog_json: None, dictionaries_json: None,
                };
                let req = InstallSnapshotReq {
                    term: 1, leader_id: 2, last_included_index: 2, last_included_term: 1,
                    data: chunk.to_bytes(),
                };
                assert!(group.handle_install_snapshot_chunk(&req, 0, 1, true)?.success);
                assert_eq!(db.get_trace_spans(&tid)?.len(), 1);
            } else {
                let snap = ShardSnapshotPayload {
                    shard_id: 7, applied_index: 2, fencing_term: 1, fencing_leader_id: 2,
                    spans: Vec::new(), scores: Vec::new(), custom_tables_json: None, keyed_tables_json,
                    builtin_schema_extensions_json: None, databases_json: None,
                    mv_catalog_json: None, dictionaries_json: None,
                };
                group.install_snapshot_into_db(&snap, &HashSet::from([tid]))?;
                assert!(db.get_trace_spans(&tid)?.is_empty());
            }
            let rows = db.query("SELECT memory_id FROM memories")?.rows;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0][0].as_str(), Some("keep"));
            drop(group);
            let _ = fs::remove_dir_all(dir);
        }
        Ok(())
    }

    /// TRA-15: spans, scores and keyed tables of a streamed snapshot stay staged on disk, out of
    /// every read, until the last chunk arrives. Then they all install together.
    #[test]
    fn streamed_snapshot_stages_every_payload_until_the_last_chunk() -> Result<()> {
        let dir = temp_dir("stream_staged_payload");
        let src_dir = temp_dir("stream_staged_payload_src");
        let keyed_tables_json = {
            let src = TrajectDb::open(DbConfig::new(src_dir.join("db")))?;
            src.put_memory(crate::memory::MemoryRecord::from_json(&json::parse(
                r#"{"memory_id":"staged","content":"tea","recorded_ns":1760000000000000000}"#,
            )?)?)?;
            src.export_keyed_tables_json()?
        };
        let _ = fs::remove_dir_all(&src_dir);
        assert!(keyed_tables_json.is_some(), "the source must export its memory");

        let group = purge_test_group(&dir)?;
        let db = &group.db;
        let tid = TraceId::new_random();
        let spans = normalize_spans_for_replication(vec![Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            ..Span::default()
        }]);
        let scores = normalize_scores_for_replication(vec![EvalScore::from_json(&json::parse(
            &format!(
                r#"{{"score_id":"staged","trace_id":"{}","name":"acc","value":0.5}}"#,
                tid.to_hex()
            ),
        )?)?]);
        // Chunk 0 carries rows, chunk 1 keyed tables, chunk 2 closes the stream. As a current
        // leader writes them, in-chunk `total_chunks` is 0 so the envelope count applies.
        let req = |seq: usize,
                   spans: Vec<Span>,
                   scores: Vec<EvalScore>,
                   keyed_tables_json: Option<String>| {
            let chunk = SnapshotStreamChunk {
                snapshot_format_version: 2,
                shard_id: 7, chunk_seq: seq, total_chunks: 0, applied_index: 2,
                fencing_term: 1, fencing_leader_id: 2, spans, scores,
                custom_tables_json: None, custom_tables_chunk_json: None, keyed_tables_json,
                builtin_schema_extensions_json: None, databases_json: None,
                mv_catalog_json: None, dictionaries_json: None,
            };
            InstallSnapshotReq {
                term: 1, leader_id: 2, last_included_index: 2, last_included_term: 1,
                data: chunk.to_bytes(),
            }
        };
        let count = |table: &str| -> Result<Option<i64>> {
            Ok(db.query(&format!("SELECT count() FROM {table}"))?.rows[0][0].as_i64())
        };

        let first = req(0, spans, scores, None);
        assert!(group.handle_install_snapshot_chunk(&first, 0, 3, false)?.success);
        let second = req(1, Vec::new(), Vec::new(), keyed_tables_json);
        assert!(group.handle_install_snapshot_chunk(&second, 1, 3, false)?.success);
        for table in ["spans", "scores", "memories"] {
            assert_eq!(count(table)?, Some(0), "{table} visible before the last chunk");
        }
        assert_eq!(group.status()?.snapshot_index, 0);

        let last = req(2, Vec::new(), Vec::new(), None);
        assert!(group.handle_install_snapshot_chunk(&last, 2, 3, true)?.success);
        for table in ["spans", "scores", "memories"] {
            assert_eq!(count(table)?, Some(1), "{table} not installed by the last chunk");
        }
        assert_eq!(group.status()?.snapshot_index, 2);
        drop(group);
        let _ = fs::remove_dir_all(dir);
        Ok(())
    }

    #[test]
    fn test_fencing_guard_monotonic_persistence_and_stale_rejection() {
        let dir = temp_dir("fence");
        let path = dir.join("fencing_guard.json");

        let guard = FencingGuard::open(Some(path.clone())).unwrap();
        let tok1 = guard.observe_leader(0, 3, 10, 42).unwrap();
        assert_eq!(tok1, FencingToken::new(3, 10, 42));
        // Current term + matching leader succeeds
        assert!(guard.validate_write(0, 3, Some(10)).is_ok());
        // Higher term succeeds
        assert!(guard.validate_write(0, 4, Some(11)).is_ok());
        // Lower term is HARD-REJECTED
        let err = guard.validate_write(0, 2, Some(9)).unwrap_err();
        assert!(FencingGuard::is_stale_fencing_error(&err));
        // Conflicting leader in same term is HARD-REJECTED
        let err2 = guard.validate_write(0, 3, Some(99)).unwrap_err();
        assert!(FencingGuard::is_stale_fencing_error(&err2));

        // Reopen from disk -> monotonic state survives restart!
        drop(guard);
        let reopened = FencingGuard::open(Some(path)).unwrap();
        assert_eq!(reopened.highest_term(0), 3);
        let err3 = reopened
            .validate_and_advance(0, FencingToken::new(2, 10, 100))
            .unwrap_err();
        assert!(FencingGuard::is_stale_fencing_error(&err3));
        let tok2 = reopened
            .validate_and_advance(0, FencingToken::new(5, 20, 88))
            .unwrap();
        assert_eq!(tok2, FencingToken::new(5, 20, 88));
        assert_eq!(reopened.highest_term(0), 5);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cmd_roundtrip_and_single_node_idempotent_replay() {
        let dir = temp_dir("single");
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());

        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "agent_step".into(),
            kind: SpanKind::Llm,
            model: "claude-3-7-sonnet".into(),
            user_id: "user-alpha".into(),
            output_text: "quorum committed output".into(),
            ..Span::default()
        };
        let spans = normalize_spans_for_replication(vec![sp]);
        let cmd = MultiRaftCmd::from_spans(2, &spans);
        let decoded = MultiRaftCmd::from_bytes(&cmd.to_bytes()).unwrap();
        assert_eq!(cmd, decoded);

        // Single-node shard group commits and applies immediately, surviving restart with 0 duplicates!
        let cfg = ShardRaftConfig::new(7, 1, "127.0.0.1:0", HashMap::new(), dir.clone(), db.clone());
        let group = ShardRaftGroup::open(cfg).unwrap();
        assert!(group.trigger_election().unwrap().is_none()); // immediately wins quorum=1
        let (idx, term, count) = group
            .propose_cmd_local(cmd.clone(), None)
            .unwrap()
            .expect("single-node leader should accept proposal");
        assert_eq!(count, 1);
        let receipt = group
            .wait_for_commit(idx, term, count, Duration::from_secs(2))
            .unwrap();
        assert_eq!(receipt.shard_id, 7);
        assert_eq!(db.stats().unwrap().total_spans, 1);
        let saved_applied = group.last_applied_index();
        assert!(saved_applied >= idx);
        drop(group);

        // Restart shard group from disk: applied_index preserved, zero duplicate spans!
        let cfg2 = ShardRaftConfig::new(7, 1, "127.0.0.1:0", HashMap::new(), dir.clone(), db.clone());
        let group2 = ShardRaftGroup::open(cfg2).unwrap();
        assert_eq!(group2.last_applied_index(), saved_applied);
        assert_eq!(group2.apply_committed().unwrap(), 0);
        assert_eq!(db.stats().unwrap().total_spans, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_leader_tracker_hints_and_health_ordering() {
        let tracker = ShardLeaderTracker::new();
        let r1 = ShardReplicaEndpoint::new(1, 0, "http://127.0.0.1:8001", "127.0.0.1:19001");
        let r2 = ShardReplicaEndpoint::new(2, 0, "http://127.0.0.1:8002", "127.0.0.1:19002");
        let r3 = ShardReplicaEndpoint::new(3, 0, "http://127.0.0.1:8003", "127.0.0.1:19003");
        tracker.register_shard(0, vec![r1.clone(), r2.clone(), r3.clone()]);

        tracker.apply_not_leader_hint(
            0,
            &NotLeader {
                shard_id: 0,
                leader_id: Some(2),
                leader_hint: Some(r2.raft_addr.clone()),
                current_term: 4,
            },
        );
        let ordered = tracker.candidate_replicas(0);
        assert_eq!(ordered[0].node_id, 2);

        // Stale lower-term hint must NOT overwrite newer cached leader!
        tracker.apply_not_leader_hint(
            0,
            &NotLeader {
                shard_id: 0,
                leader_id: Some(1),
                leader_hint: Some(r1.raft_addr.clone()),
                current_term: 2,
            },
        );
        assert_eq!(tracker.cached_leader(0).unwrap().0.node_id, 2);

        // Failing leader 2 moves it to the back and invalidates cache
        tracker.record_failure(&r2.raft_addr);
        tracker.invalidate_leader(0, &r2.raft_addr);
        let ordered2 = tracker.candidate_replicas(0);
        assert_ne!(ordered2[0].node_id, 2);
        assert_eq!(ordered2.last().unwrap().node_id, 2);
    }

    #[test]
    fn test_mtls_multi_raft_quorum_replication() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

        let dir = temp_dir("mtls_3node");
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "MultiRaft Test CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem().into_bytes();

        let sign_leaf = |cn: &str| -> (Vec<u8>, Vec<u8>) {
            let mut p = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            p.distinguished_name.push(DnType::CommonName, cn);
            let k = KeyPair::generate().unwrap();
            let c = p.signed_by(&k, &ca_cert, &ca_key).unwrap();
            (c.pem().into_bytes(), k.serialize_pem().into_bytes())
        };

        let mut nodes = Vec::new();
        let mut dbs = Vec::new();
        let (coord_cert, coord_key) = sign_leaf("trajectdb-coordinator");
        let client_tls_opt = Some(
            TlsClientConfig::from_pem_bytes(&ca_pem, Some((&coord_cert, &coord_key))).unwrap(),
        );
        let allowed_peers = vec![
            "1=multi-raft-node-1".to_string(),
            "2=multi-raft-node-2".to_string(),
            "3=multi-raft-node-3".to_string(),
            "trajectdb-coordinator".to_string(),
        ];
        for nid in 1..=3u64 {
            let (cert, key) = sign_leaf(&format!("multi-raft-node-{nid}"));
            let srv = TlsServerConfig::from_pem_bytes(&cert, &key, Some(&ca_pem)).unwrap();
            let cli = TlsClientConfig::from_pem_bytes(&ca_pem, Some((&cert, &key))).unwrap();
            let mut ncfg =
                MultiRaftNodeConfig::new(nid, "127.0.0.1:0", dir.join(format!("node_{nid}")));
            ncfg.tls_server = Some(srv);
            ncfg.tls_client = Some(cli);
            ncfg.tls_server_name = "localhost".into();
            ncfg.allowed_peer_identities = allowed_peers.clone();
            // Contention-resilient Raft timers; HTTP/1.1 keep-alive pooling in `MultiRaftTransport`
            // avoids repeated mTLS 1.3 handshakes under heavy CPU load.
            ncfg.heartbeat_ms = 60;
            ncfg.election_timeout_ms = 450;
            nodes.push(MultiRaftClusterNode::spawn(ncfg).unwrap());
        }

        for n in &nodes {
            let peers: HashMap<u64, String> = nodes
                .iter()
                .filter(|p| p.node_id() != n.node_id())
                .map(|p| (p.node_id(), p.addr().to_string()))
                .collect();
            let mut db_cfg = DbConfig::new(dir.join(format!("db_{}", n.node_id())));
            db_cfg.auto_sketch_embeddings = false;
            db_cfg.async_secondary_indexing = false;
            let db = Arc::new(TrajectDb::open(db_cfg).unwrap());
            n.add_shard(0, peers, db.clone(), None).unwrap();
            dbs.push(db);
        }

        // Wait for a stable leader to be elected across the 3 mTLS replicas before proposing,
        // scaling the propose budget by the observed election time under CPU contention.
        let election_start = Instant::now();
        let election_deadline = election_start + Duration::from_secs(15);
        let mut leader_elected = false;
        while Instant::now() < election_deadline {
            let leader_id = nodes.iter().find_map(|n| {
                n.shard_status(0)
                    .ok()
                    .filter(|st| st.role == RaftRole::Leader)
                    .map(|st| st.node_id)
            });
            if let Some(lid) = leader_id {
                let followers_aware = nodes
                    .iter()
                    .filter(|n| n.node_id() != lid)
                    .filter(|n| n.shard_status(0).ok().and_then(|st| st.leader_id) == Some(lid))
                    .count();
                if followers_aware >= 1 {
                    leader_elected = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            leader_elected,
            "3-node mTLS Multi-Raft cluster must elect a stable leader within 15s"
        );

        let replicas: Vec<ShardReplicaEndpoint> = nodes
            .iter()
            .map(|n| {
                ShardReplicaEndpoint::new(
                    n.node_id(),
                    0,
                    format!("https://{}", n.addr()),
                    n.addr().to_string(),
                )
            })
            .collect();
        let mut rmap = HashMap::new();
        rmap.insert(0u32, replicas);
        let router = ShardLeaderRouter::with_replicas(rmap, client_tls_opt, "localhost");

        let dump_cluster_state = || -> String {
            nodes
                .iter()
                .map(|n| match n.shard_status(0) {
                    Ok(st) => format!(
                        "node={} role={:?} term={} leader_id={:?} commit={} applied={}",
                        st.node_id, st.role, st.current_term, st.leader_id, st.commit_index, st.last_applied
                    ),
                    Err(e) => format!("node={} err={e}", n.node_id()),
                })
                .collect::<Vec<_>>()
                .join("; ")
        };

        // Wait for a stable, quorum-agreed leader within a bounded setup deadline before proposing.
        let leader_deadline = Instant::now() + Duration::from_secs(15);
        let mut leader_ready = false;
        while Instant::now() < leader_deadline {
            let statuses: Vec<ShardGroupStatus> = nodes
                .iter()
                .filter_map(|n| n.shard_status(0).ok())
                .collect();
            if let Some(leader) = statuses
                .iter()
                .filter(|st| st.role == RaftRole::Leader && st.current_term >= 1)
                .max_by_key(|st| st.current_term)
            {
                let matching = statuses
                    .iter()
                    .filter(|st| {
                        st.current_term == leader.current_term
                            && (st.node_id == leader.node_id || st.leader_id == Some(leader.node_id))
                    })
                    .count();
                if matching >= 2 {
                    let _ = router.discover_leader(0);
                    leader_ready = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(30));
        }
        assert!(
            leader_ready,
            "mTLS shard 0 failed to elect a stable quorum leader within 15s: {}",
            dump_cluster_state()
        );

        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "mtls_quorum_span".into(),
            kind: SpanKind::Llm,
            model: "claude-3-7-sonnet".into(),
            ..Span::default()
        };

        let propose_deadline = Instant::now() + Duration::from_secs(25);
        let mut last_propose_err = String::new();
        let receipt = loop {
            let rem = propose_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                panic!(
                    "mTLS quorum commit must succeed within 25s (last_err={last_propose_err}): {}",
                    dump_cluster_state()
                );
            }
            let per_attempt = rem.min(Duration::from_secs(10));
            match router.propose_span_batch_quorum(0, vec![sp.clone()], per_attempt) {
                Ok(r) => break r,
                Err(e @ (DbError::Timeout(_) | DbError::Http(_))) => {
                    last_propose_err = e.to_string();
                    let _ = router.discover_leader(0);
                    thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    panic!(
                        "mTLS quorum commit unexpected failure ({e}): {}",
                        dump_cluster_state()
                    );
                }
            }
        };
        assert_eq!(receipt.applied_spans, 1);

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if dbs.iter().all(|d| d.stats().unwrap().total_spans == 1) {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        for d in &dbs {
            assert_eq!(d.stats().unwrap().total_spans, 1);
        }

        for n in &nodes {
            n.stop();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// `TRA-179`: the Raft peer TLS handshake budget follows the RPC's I/O timeout (no 700 ms
    /// cap), and the propose per-attempt cap grows 800 ms -> 1.6 s -> 2.5 s.
    #[test]
    fn tra179_raft_tls_budget_follows_rpc_timeout_and_attempt_cap_schedule() {
        let ms = Duration::from_millis;
        // Default transport: votes and appends use rpc_timeout = 1.5 s, so the handshake budget
        // is 1.5 s, not the old 700 ms cap.
        let t = MultiRaftTransport::plain();
        assert_eq!(
            raft_tls_handshake_budget(t.rpc_timeout, t.connect_timeout),
            ms(1_500)
        );
        // Longer I/O timeouts (propose, install_snapshot) are followed without a cap ...
        assert_eq!(raft_tls_handshake_budget(ms(15_000), ms(500)), ms(15_000));
        // ... and the budget never drops below the connect timeout or the 700 ms floor.
        assert_eq!(raft_tls_handshake_budget(ms(500), ms(500)), ms(700));
        assert_eq!(raft_tls_handshake_budget(ms(200), ms(900)), ms(900));
        assert_eq!(
            raft_tls_handshake_budget(Duration::ZERO, Duration::ZERO),
            RAFT_TLS_HANDSHAKE_FLOOR
        );

        assert_eq!(propose_attempt_cap(0), ms(800));
        assert_eq!(propose_attempt_cap(1), ms(1_600));
        assert_eq!(propose_attempt_cap(2), ms(2_500));
        assert_eq!(propose_attempt_cap(3), ms(2_500));
        assert_eq!(propose_attempt_cap(u32::MAX), ms(2_500));
    }

    /// CA plus one `localhost` leaf, used as both the server and the client certificate.
    fn tra179_mtls_pair() -> (TlsServerConfig, TlsClientConfig) {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "TRA-179 Test CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem().into_bytes();

        let mut leaf_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "multi-raft-node-1");
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
        let cert = leaf_cert.pem().into_bytes();
        let key = leaf_key.serialize_pem().into_bytes();

        let srv = TlsServerConfig::from_pem_bytes(&cert, &key, Some(&ca_pem)).unwrap();
        let cli = TlsClientConfig::from_pem_bytes(&ca_pem, Some((&cert, &key))).unwrap();
        (srv, cli)
    }

    /// `TRA-179`: a Raft peer mTLS handshake that takes longer than the old 700 ms cap, but less
    /// than the RPC timeout, must succeed. The server holds its handshake flight back for 1.2 s.
    /// The RPC timeout is 8 s, so CPU contention cannot fail this case; only a reintroduced cap
    /// below 1.2 s can.
    #[test]
    fn tra179_raft_mtls_handshake_slower_than_700ms_succeeds_within_rpc_timeout() {
        let (srv, cli) = tra179_mtls_pair();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server_delay = Duration::from_millis(1_200);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept the raft dial");
            thread::sleep(server_delay);
            srv.accept_with_deadline(stream, Instant::now() + Duration::from_secs(20))
                .is_ok()
        });

        let rpc_timeout = Duration::from_secs(8);
        let transport = MultiRaftTransport::new(Some(cli), "localhost")
            .with_timeouts(Duration::from_millis(500), rpc_timeout);
        let started = Instant::now();
        let dialed = transport.dial(&addr, rpc_timeout);
        let elapsed = started.elapsed();
        assert!(
            dialed.is_ok(),
            "an mTLS handshake slower than 700 ms but within rpc_timeout must succeed (took {elapsed:?})"
        );
        // Keep the client side open until the server has finished its side of the handshake.
        let server_ok = server.join().expect("delayed TLS server thread");
        drop(dialed);
        assert!(server_ok, "the server side of the delayed handshake must complete");
        assert!(
            elapsed >= server_delay,
            "the delayed server must hold the client handshake past {server_delay:?} (took {elapsed:?})"
        );
    }

    /// `TRA-179`: the handshake deadline still bounds the dial. A handshake that outlasts its
    /// budget fails instead of hanging or succeeding late. The peer accepts the TCP connection
    /// and never answers the ClientHello, so the result does not depend on scheduling.
    #[test]
    fn tra179_raft_mtls_handshake_past_its_budget_fails_closed() {
        let (_srv, cli) = tra179_mtls_pair();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        // Holds the raw socket open, silent, until the sender is dropped; then it exits by itself.
        let _silent_peer = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let _ = release_rx.recv();
                drop(stream);
            }
        });

        // Budget = max(1 s, 0.5 s connect, 0.7 s floor) = 1 s; the silent peer never answers.
        let rpc_timeout = Duration::from_secs(1);
        let transport = MultiRaftTransport::new(Some(cli), "localhost")
            .with_timeouts(Duration::from_millis(500), rpc_timeout);
        assert_eq!(
            raft_tls_handshake_budget(rpc_timeout, transport.connect_timeout),
            rpc_timeout
        );
        let dialed = transport.dial(&addr, rpc_timeout);
        assert!(
            dialed.is_err(),
            "a Raft mTLS handshake that outlasts its budget must fail"
        );
        drop(release_tx);
    }

    /// `TRA-179` keep-alive mock Raft peer for the transport pool tests. It counts accepted TCP
    /// connections (one per dial, so one per mTLS handshake when `tls` is set) and answers every
    /// request with an AppendEntries success that leaves the connection open: a `Content-Length`
    /// body, no `Connection: close` and nothing after the body. With `close_first_after =
    /// Some(n)` it closes the first connection after `n` responses. Each handler sends its
    /// connection number on `closed` once its side of that connection is closed.
    struct Tra179KeepAlivePeer {
        addr: String,
        accepted: Arc<AtomicUsize>,
        closed: std::sync::mpsc::Receiver<usize>,
        stop: Arc<AtomicBool>,
        acceptor: thread::JoinHandle<()>,
    }

    impl Tra179KeepAlivePeer {
        fn spawn(tls: Option<TlsServerConfig>, close_first_after: Option<usize>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let accepted = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let (closed_tx, closed) = std::sync::mpsc::channel::<usize>();
            let (accepted_bg, stop_bg) = (Arc::clone(&accepted), Arc::clone(&stop));
            let acceptor = thread::spawn(move || {
                let mut handlers = Vec::new();
                for incoming in listener.incoming() {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(tcp) = incoming else { break };
                    let conn_no = accepted_bg.fetch_add(1, Ordering::AcqRel) + 1;
                    let close_after = if conn_no == 1 { close_first_after } else { None };
                    let tls = tls.clone();
                    let closed_tx = closed_tx.clone();
                    handlers.push(thread::spawn(move || {
                        let deadline = Instant::now() + Duration::from_secs(20);
                        let stream = match tls {
                            Some(srv) => match srv.accept_with_deadline(tcp, deadline) {
                                Ok(s) => s,
                                Err(_) => return,
                            },
                            None => MaybeTlsStream::Plain(tcp),
                        };
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
                        tra179_serve_keepalive(stream, close_after);
                        let _ = closed_tx.send(conn_no);
                    }));
                }
                for h in handlers {
                    let _ = h.join();
                }
            });
            Self {
                addr,
                accepted,
                closed,
                stop,
                acceptor,
            }
        }

        fn accepted(&self) -> usize {
            self.accepted.load(Ordering::Acquire)
        }

        /// Stop accepting and join every handler. Drop the client transport first, so the
        /// handlers see their pooled connections close.
        fn finish(self) {
            self.stop.store(true, Ordering::Release);
            // Wake the blocking accept so it sees `stop`.
            let _ = TcpStream::connect(&self.addr);
            let _ = self.acceptor.join();
        }
    }

    /// Serve keep-alive HTTP/1.1 requests on one connection until the client closes it, a read
    /// fails, or `close_after` responses have been sent. Returning drops (closes) the stream.
    fn tra179_serve_keepalive(stream: MaybeTlsStream, close_after: Option<usize>) {
        use std::io::BufRead;
        const REPLY: &str = r#"{"term":1,"success":true,"match_index":0}"#;
        let mut reader = BufReader::new(stream);
        let mut served = 0usize;
        loop {
            let mut request_line = String::new();
            if !matches!(reader.read_line(&mut request_line), Ok(n) if n > 0) {
                return;
            }
            let mut content_length = 0usize;
            loop {
                let mut header = String::new();
                if !matches!(reader.read_line(&mut header), Ok(n) if n > 0) {
                    return;
                }
                let header = header.trim_end();
                if header.is_empty() {
                    break;
                }
                if let Some((name, value)) = header.split_once(':')
                    && name.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = value.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; content_length];
            if reader.read_exact(&mut body).is_err() {
                return;
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{REPLY}",
                REPLY.len()
            );
            let out = reader.get_mut();
            if out
                .write_all(response.as_bytes())
                .and_then(|()| out.flush())
                .is_err()
            {
                return;
            }
            served += 1;
            if close_after == Some(served) {
                return;
            }
        }
    }

    fn tra179_heartbeat() -> AppendEntriesReq {
        AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: Vec::new(),
            leader_commit: 0,
        }
    }

    fn tra179_pooled_streams(transport: &MultiRaftTransport, addr: &str) -> usize {
        transport
            .idle_pool
            .lock()
            .unwrap()
            .get(addr)
            .map_or(0, Vec::len)
    }

    /// `TRA-179`: heartbeats to a peer reuse one pooled mTLS connection instead of dialing (and
    /// handshaking) per RPC. Two peers, interleaved: each sees exactly one connection.
    #[test]
    fn tra179_raft_keepalive_pool_reuses_one_mtls_connection_per_peer() {
        const HEARTBEATS_PER_PEER: usize = 16;
        let (srv, cli) = tra179_mtls_pair();
        let peers = [
            Tra179KeepAlivePeer::spawn(Some(srv.clone()), None),
            Tra179KeepAlivePeer::spawn(Some(srv), None),
        ];
        let transport = MultiRaftTransport::new(Some(cli), "localhost")
            .with_timeouts(Duration::from_millis(500), Duration::from_secs(8));

        for round in 0..HEARTBEATS_PER_PEER {
            for peer in &peers {
                let resp = transport
                    .send_append_entries(&peer.addr, 0, &tra179_heartbeat())
                    .unwrap_or_else(|e| panic!("heartbeat {round} to {} failed: {e}", peer.addr));
                assert!(resp.success, "heartbeat {round} to {} not acknowledged", peer.addr);
            }
        }
        assert_eq!(
            transport.append_entries_rpcs_sent(),
            (2 * HEARTBEATS_PER_PEER) as u64
        );
        for peer in &peers {
            assert_eq!(
                peer.accepted(),
                1,
                "{HEARTBEATS_PER_PEER} sequential heartbeats to {} must share one mTLS connection",
                peer.addr
            );
            assert_eq!(
                tra179_pooled_streams(&transport, &peer.addr),
                1,
                "the connection to {} must be back in the idle pool",
                peer.addr
            );
        }

        drop(transport);
        for peer in peers {
            peer.finish();
        }
    }

    /// `TRA-179`: when the peer closes a pooled connection (here without a `Connection: close`
    /// header), the next RPC finds it dead, redials once and succeeds; the new connection is
    /// then pooled and reused. Runs over plain TCP and over mTLS.
    #[test]
    fn tra179_raft_keepalive_pool_redials_after_peer_closes_pooled_stream() {
        let (srv, cli) = tra179_mtls_pair();
        for use_tls in [false, true] {
            let peer = Tra179KeepAlivePeer::spawn(use_tls.then(|| srv.clone()), Some(1));
            let base = if use_tls {
                MultiRaftTransport::new(Some(cli.clone()), "localhost")
            } else {
                MultiRaftTransport::plain()
            };
            let transport = base.with_timeouts(Duration::from_millis(500), Duration::from_secs(8));

            let first = transport
                .send_append_entries(&peer.addr, 0, &tra179_heartbeat())
                .unwrap_or_else(|e| panic!("tls={use_tls}: first heartbeat failed: {e}"));
            assert!(first.success);
            assert_eq!(peer.accepted(), 1);
            // The stream is pooled, so the next RPC takes the pooled-stream path first.
            assert_eq!(
                tra179_pooled_streams(&transport, &peer.addr),
                1,
                "tls={use_tls}: the first connection must go back to the idle pool"
            );

            // Wait until the peer has closed that pooled connection.
            assert_eq!(
                peer.closed.recv_timeout(Duration::from_secs(20)),
                Ok(1),
                "tls={use_tls}: the peer must close the first connection after one response"
            );

            let second = transport
                .send_append_entries(&peer.addr, 0, &tra179_heartbeat())
                .unwrap_or_else(|e| {
                    panic!(
                        "tls={use_tls}: the heartbeat after the peer closed the pooled stream must succeed on a fresh dial: {e}"
                    )
                });
            assert!(second.success);
            assert_eq!(
                peer.accepted(),
                2,
                "tls={use_tls}: the dead pooled stream must be replaced by exactly one new dial"
            );
            assert_eq!(tra179_pooled_streams(&transport, &peer.addr), 1);

            // The fresh connection is pooled and reused in turn.
            let third = transport
                .send_append_entries(&peer.addr, 0, &tra179_heartbeat())
                .unwrap_or_else(|e| panic!("tls={use_tls}: third heartbeat failed: {e}"));
            assert!(third.success);
            assert_eq!(peer.accepted(), 2, "tls={use_tls}: the new connection must be reused");

            drop(transport);
            peer.finish();
        }
    }

    #[test]
    fn test_pre_vote_and_leader_lease_prevent_disruptive_lagging_follower_election() {
        let dir = temp_dir("prevote_lease");
        let db1 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db_1"))).unwrap());
        let db2 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db_2"))).unwrap());

        let mut peers1 = HashMap::new();
        peers1.insert(2u64, "127.0.0.1:19902".to_string());
        peers1.insert(3u64, "127.0.0.1:19903".to_string());
        let mut peers2 = HashMap::new();
        peers2.insert(1u64, "127.0.0.1:19901".to_string());
        peers2.insert(3u64, "127.0.0.1:19903".to_string());

        let g1 = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:19901",
            peers1,
            dir.join("n1"),
            db1,
        ))
        .unwrap();
        let g2 = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            2,
            "127.0.0.1:19902",
            peers2,
            dir.join("n2"),
            db2,
        ))
        .unwrap();

        // Node 1 becomes leader in Term 1 with quorum ACK from Node 2
        let rv = g1.trigger_election().unwrap().unwrap();
        let vresp = g2.handle_request_vote(&rv).unwrap();
        assert!(vresp.vote_granted);
        assert!(g1.on_vote_response(2, &vresp));

        // Heartbeat Node 2 so Node 1 holds active quorum lease & Node 2 has recent leader contact
        let ae = match g1.next_peer_rpc(2).unwrap() {
            PeerGroupRpc::Append(req) => req,
            _ => panic!("expected AppendEntries"),
        };
        let aresp = g2.handle_append_entries(&ae).unwrap();
        assert!(aresp.success);
        let _ = g1.on_append_response(2, ae.term, Instant::now(), &aresp);

        // Disruptive lagging Node 3 sends Pre-Vote AND real RequestVote with higher term=2!
        let rogue_rv = RequestVoteReq {
            term: 2,
            candidate_id: 3,
            last_log_index: 0,
            last_log_term: 0,
        };
        let pv1 = g1.handle_pre_vote(&rogue_rv).unwrap();
        let pv2 = g2.handle_pre_vote(&rogue_rv).unwrap();
        assert!(!pv1.vote_granted, "healthy leader must deny disruptive pre-vote");
        assert!(!pv2.vote_granted, "active follower must deny disruptive pre-vote");
        assert_eq!(g1.status().unwrap().role, RaftRole::Leader);
        assert_eq!(g1.status().unwrap().current_term, 1);

        let rv1 = g1.handle_request_vote(&rogue_rv).unwrap();
        let rv2 = g2.handle_request_vote(&rogue_rv).unwrap();
        assert!(!rv1.vote_granted, "leader with active quorum lease must reject disruptive vote");
        assert!(!rv2.vote_granted, "follower with recent leader contact must reject disruptive vote");
        assert_eq!(g1.status().unwrap().role, RaftRole::Leader);
        assert_eq!(g1.status().unwrap().current_term, 1);
        assert_eq!(g2.status().unwrap().current_term, 1);

        // Verify immutable versioned snapshot dir promotion retains latest 2 generations
        let persist = dir.join("snap_rot");
        let mut dirs = Vec::new();
        for idx in 1..=3u64 {
            let tmp = persist.join(format!("tmp_{idx}"));
            fs::create_dir_all(&tmp).unwrap();
            fs::write(tmp.join("chunk_000000.bin"), format!("snap_{idx}")).unwrap();
            dirs.push(promote_snapshot_stream_dir(&persist, &tmp, idx).unwrap());
        }
        assert!(!dirs[0].exists(), "oldest snapshot dir (>2 generations) should be pruned");
        assert!(dirs[1].exists(), "previous snapshot dir must remain for concurrent readers");
        assert!(dirs[2].exists(), "latest snapshot dir must exist");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra65_raft_rpc_rejects_out_of_range_and_non_integer_u64_fields() {
        let bad_terms = [
            "\"9223372036854775808\"",
            "9223372036854775808",
            "9.223372036854776e18",
            "9223372036854775807",
            "\"9223372036854775809\"",
            "9223372036854775809",
            "\"18446744073709551615\"",
            "18446744073709551615",
            "-1",
        ];
        for raw_term in bad_terms {
            let ae_json = json::parse(&format!(
                r#"{{"term":{raw_term},"leader_id":1,"prev_log_index":0,"leader_commit":0,"entries":[]}}"#
            ))
            .unwrap();
            assert!(
                decode_append_entries_req_json(&ae_json).is_err(),
                "AppendEntriesReq must reject term={raw_term}"
            );

            let ae_resp_json = json::parse(&format!(
                r#"{{"term":{raw_term},"success":true,"match_index":0}}"#
            ))
            .unwrap();
            assert!(
                decode_append_entries_resp_json(&ae_resp_json).is_err(),
                "AppendEntriesResp must reject term={raw_term}"
            );

            let rv_json = json::parse(&format!(
                r#"{{"term":{raw_term},"candidate_id":1,"last_log_index":0,"last_log_term":0}}"#
            ))
            .unwrap();
            assert!(
                decode_request_vote_req_json(&rv_json).is_err(),
                "RequestVoteReq must reject term={raw_term}"
            );

            let rv_resp_json = json::parse(&format!(
                r#"{{"term":{raw_term},"vote_granted":true}}"#
            ))
            .unwrap();
            assert!(
                decode_request_vote_resp_json(&rv_resp_json).is_err(),
                "RequestVoteResp must reject term={raw_term}"
            );

            let is_json = json::parse(&format!(
                r#"{{"term":{raw_term},"leader_id":1,"last_included_index":0,"last_included_term":0,"data_b64":""}}"#
            ))
            .unwrap();
            assert!(
                decode_install_snapshot_chunk_req_json(&is_json).is_err(),
                "InstallSnapshotReq must reject term={raw_term}"
            );
        }

        // FencingToken + FencingGuard persist_map / open must round-trip losslessly across the
        // full u64 range including 2^63, 2^63 + 1, and u64::MAX (`TRA-65`).
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_tra65_fg_unit_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let fg_path = dir.join("fencing_guard.json");
        for val in [1u64, i64::MAX as u64, 1u64 << 63, (1u64 << 63) + 1, u64::MAX] {
            let tok = FencingToken::new(val, val, val);
            let encoded = tok.to_json();
            let decoded = FencingToken::from_json(&encoded).expect("FencingToken round-trip");
            assert_eq!(decoded, tok);

            let fg = FencingGuard::open(Some(fg_path.clone())).expect("open fg");
            fg.observe_leader(0, val, val, val).expect("observe_leader");
            drop(fg);

            let reopened = FencingGuard::open(Some(fg_path.clone()))
                .expect("FencingGuard::open must read back what persist_map wrote");
            assert_eq!(reopened.highest_term(0), val);
            assert_eq!(reopened.highest_observed(0), Some(tok));
            let _ = fs::remove_file(&fg_path);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-65: every Raft RPC encoder refuses a term the matching decoder refuses, and
    /// `MAX_RAFT_TERM` itself round-trips unchanged through each encoder/decoder pair.
    #[test]
    fn test_tra65_encoders_reject_what_decoders_reject_and_round_trip_max_term() {
        for bad in [MAX_RAFT_TERM + 1, 1u64 << 63, u64::MAX] {
            let rv = RequestVoteReq {
                term: bad,
                candidate_id: 1,
                last_log_index: 0,
                last_log_term: 0,
            };
            assert!(encode_request_vote_req_json(&rv).is_err(), "RequestVoteReq term={bad}");
            assert!(encode_pre_vote_req_json(&rv).is_err(), "PreVoteReq term={bad}");
            assert!(
                encode_request_vote_resp_json(&RequestVoteResp {
                    term: bad,
                    vote_granted: false,
                })
                .is_err(),
                "RequestVoteResp term={bad}"
            );
            let ae = AppendEntriesReq {
                term: bad,
                leader_id: 1,
                prev_log_index: 0,
                prev_log_term: 0,
                entries: Vec::new(),
                leader_commit: 0,
            };
            assert!(try_encode_append_entries_req_json(&ae).is_err(), "AppendEntriesReq term={bad}");
            assert!(
                encode_append_entries_resp_json(&AppendEntriesResp {
                    term: bad,
                    success: true,
                    match_index: 0,
                })
                .is_err(),
                "AppendEntriesResp term={bad}"
            );
            let is = InstallSnapshotReq {
                term: bad,
                leader_id: 1,
                last_included_index: 0,
                last_included_term: 0,
                data: Vec::new(),
            };
            assert!(
                encode_install_snapshot_chunk_req_json(&is, 0, 0, true, &[]).is_err(),
                "InstallSnapshotReq term={bad}"
            );
            assert!(
                encode_install_snapshot_resp_json(&InstallSnapshotResp {
                    term: bad,
                    success: true,
                })
                .is_err(),
                "InstallSnapshotResp term={bad}"
            );
        }

        let rv = RequestVoteReq {
            term: MAX_RAFT_TERM,
            candidate_id: 1,
            last_log_index: 0,
            last_log_term: MAX_RAFT_TERM,
        };
        let rv_back =
            decode_request_vote_req_json(&encode_request_vote_req_json(&rv).unwrap()).unwrap();
        assert_eq!(rv_back.term, MAX_RAFT_TERM);
        assert_eq!(rv_back.last_log_term, MAX_RAFT_TERM);
        let pv_back =
            decode_request_vote_req_json(&encode_pre_vote_req_json(&rv).unwrap()).unwrap();
        assert_eq!(pv_back.term, MAX_RAFT_TERM);
        let rv_resp = decode_request_vote_resp_json(
            &encode_request_vote_resp_json(&RequestVoteResp {
                term: MAX_RAFT_TERM,
                vote_granted: true,
            })
            .unwrap(),
        )
        .unwrap();
        assert_eq!(rv_resp.term, MAX_RAFT_TERM);
        assert!(rv_resp.vote_granted);
        let ae = AppendEntriesReq {
            term: MAX_RAFT_TERM,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: Vec::new(),
            leader_commit: 0,
        };
        let ae_back =
            decode_append_entries_req_json(&try_encode_append_entries_req_json(&ae).unwrap())
                .unwrap();
        assert_eq!(ae_back.term, MAX_RAFT_TERM);
        let ae_resp = decode_append_entries_resp_json(
            &encode_append_entries_resp_json(&AppendEntriesResp {
                term: MAX_RAFT_TERM,
                success: true,
                match_index: 7,
            })
            .unwrap(),
        )
        .unwrap();
        assert_eq!(ae_resp.term, MAX_RAFT_TERM);
        assert_eq!(ae_resp.match_index, 7);
        let is = InstallSnapshotReq {
            term: MAX_RAFT_TERM,
            leader_id: 1,
            last_included_index: 0,
            last_included_term: 0,
            data: Vec::new(),
        };
        let (is_back, _, _, _) = decode_install_snapshot_chunk_req_json(
            &encode_install_snapshot_chunk_req_json(&is, 0, 0, true, &[]).unwrap(),
        )
        .unwrap();
        assert_eq!(is_back.term, MAX_RAFT_TERM);
        let is_resp = decode_install_snapshot_resp_json(
            &encode_install_snapshot_resp_json(&InstallSnapshotResp {
                term: MAX_RAFT_TERM,
                success: true,
            })
            .unwrap(),
        )
        .unwrap();
        assert_eq!(is_resp.term, MAX_RAFT_TERM);
    }

    /// TRA-65: terms that reach a node outside the `RaftNode::handle_*` handlers (chunked and
    /// streamed `InstallSnapshot`, pre-vote / vote / append / snapshot responses, and a proposed
    /// `EpochFence`) get the same single-RPC `MAX_RAFT_TERM_JUMP` window, and a term past it is
    /// refused without moving the node's term, the fencing guard or the log.
    #[test]
    fn test_tra65_peer_terms_outside_raft_node_handlers_respect_jump_window() {
        use crate::cluster::raft::MAX_RAFT_TERM_JUMP;
        let dir = temp_dir("tra65_peer_term_window");
        let open_group = |name: &str, peers: HashMap<u64, String>| {
            let db = Arc::new(
                TrajectDb::open(DbConfig::new(dir.join(format!("db_{name}")))).unwrap(),
            );
            ShardRaftGroup::open(ShardRaftConfig::new(
                0,
                1,
                "127.0.0.1:0",
                peers,
                dir.join(format!("raft_{name}")),
                db,
            ))
            .unwrap()
        };
        let two_peers = || {
            let mut p = HashMap::new();
            p.insert(2u64, "127.0.0.1:1".to_string());
            p.insert(3u64, "127.0.0.1:1".to_string());
            p
        };

        // 1. Chunked (offset 0, done:false) and streamed InstallSnapshot chunks.
        let g = open_group("chunk", two_peers());
        let start = g.runtime.lock().unwrap().node.current_term;
        let fence_start = g.fencing_guard.highest_term(0);
        let stream_chunk = format!(
            r#"{{"format":"{SNAPSHOT_STREAM_CHUNK_TAG}","shard_id":0,"chunk_seq":0,"total_chunks":1}}"#
        )
        .into_bytes();
        for bad in [start + MAX_RAFT_TERM_JUMP + 1, MAX_RAFT_TERM] {
            for data in [Vec::new(), stream_chunk.clone()] {
                let req = InstallSnapshotReq {
                    term: bad,
                    leader_id: 2,
                    last_included_index: 1,
                    last_included_term: 1,
                    data,
                };
                let res = g.handle_install_snapshot_chunk(&req, 0, 1, false);
                assert!(
                    matches!(res, Err(DbError::InvalidArgument(_))),
                    "InstallSnapshot chunk at term={bad} must be refused: {res:?}"
                );
                assert_eq!(g.runtime.lock().unwrap().node.current_term, start);
                assert_eq!(g.fencing_guard.highest_term(0), fence_start);
            }
        }
        let edge = start + MAX_RAFT_TERM_JUMP;
        let edge_resp = g
            .handle_install_snapshot_chunk(
                &InstallSnapshotReq {
                    term: edge,
                    leader_id: 2,
                    last_included_index: 1,
                    last_included_term: 1,
                    data: Vec::new(),
                },
                0,
                1,
                false,
            )
            .expect("a chunk at the window edge is accepted");
        assert!(edge_resp.success);
        assert_eq!(g.runtime.lock().unwrap().node.current_term, edge);
        drop(g);

        // 2. Pre-vote, vote, append and snapshot responses.
        let g = open_group("resp", two_peers());
        let round = {
            let mut rt = g.runtime.lock().unwrap();
            rt.start_pre_vote(g.election_timeout_ms, 0);
            rt.pre_vote_round
        };
        let start = g.runtime.lock().unwrap().node.current_term;
        let fence_start = g.fencing_guard.highest_term(0);
        assert!(!g.on_pre_vote_response(
            2,
            round,
            &RequestVoteResp {
                term: start + MAX_RAFT_TERM_JUMP + 1,
                vote_granted: true,
            },
        ));
        {
            let rt = g.runtime.lock().unwrap();
            assert_eq!(
                rt.node.current_term, start,
                "a pre-vote response past the window must not move the term"
            );
            assert!(rt.pre_vote_active, "the pre-vote round must stay open");
            assert_eq!(
                rt.pre_votes_granted.len(),
                1,
                "an ignored pre-vote response must not count as a grant"
            );
        }
        assert_eq!(g.fencing_guard.highest_term(0), fence_start);
        // The round is still open: one in-window grant reaches quorum (2 of 3) and starts the
        // real election.
        assert!(g.on_pre_vote_response(
            2,
            round,
            &RequestVoteResp {
                term: start,
                vote_granted: true,
            },
        ));
        let cand_term = g.runtime.lock().unwrap().node.current_term;
        assert_eq!(cand_term, start + 1);
        let fence_cand = g.fencing_guard.highest_term(0);
        let too_far = cand_term + MAX_RAFT_TERM_JUMP + 1;
        assert!(!g.on_vote_response(
            3,
            &RequestVoteResp {
                term: too_far,
                vote_granted: true,
            },
        ));
        let _ = g.on_append_response(
            2,
            cand_term,
            Instant::now(),
            &AppendEntriesResp {
                term: too_far,
                success: false,
                match_index: 0,
            },
        );
        let _ = g.on_install_snapshot_response(
            2,
            cand_term,
            0,
            Instant::now(),
            &InstallSnapshotResp {
                term: too_far,
                success: false,
            },
        );
        assert_eq!(g.runtime.lock().unwrap().node.current_term, cand_term);
        assert_eq!(
            g.fencing_guard.highest_term(0),
            fence_cand,
            "a response term past the window must not reach the fencing guard"
        );
        // Positive control: a response at the window edge is adopted and recorded.
        let edge = cand_term + MAX_RAFT_TERM_JUMP;
        assert!(!g.on_vote_response(
            3,
            &RequestVoteResp {
                term: edge,
                vote_granted: false,
            },
        ));
        assert_eq!(g.runtime.lock().unwrap().node.current_term, edge);
        assert_eq!(g.fencing_guard.highest_term(0), edge);
        drop(g);

        // 3. A proposed `EpochFence` is bounded on the leader before it enters the log.
        let g = open_group("fence", HashMap::new());
        let _ = g.trigger_election().unwrap();
        let (raft_term, last_idx_before) = {
            let rt = g.runtime.lock().unwrap();
            assert_eq!(rt.node.role, RaftRole::Leader);
            (rt.node.current_term, rt.node.last_log_index())
        };
        let base = raft_term.max(g.fencing_guard.highest_term(0));
        for bad in [base + MAX_RAFT_TERM_JUMP + 1, MAX_RAFT_TERM] {
            let res = g.propose_cmd_local(MultiRaftCmd::EpochFence { new_term: bad }, None);
            assert!(
                matches!(res, Err(DbError::InvalidArgument(_))),
                "EpochFence new_term={bad} must be refused before propose: {res:?}"
            );
        }
        assert_eq!(
            g.runtime.lock().unwrap().node.last_log_index(),
            last_idx_before,
            "a refused EpochFence must not reach the log"
        );
        let accepted = g.propose_cmd_local(
            MultiRaftCmd::EpochFence {
                new_term: base + MAX_RAFT_TERM_JUMP,
            },
            None,
        );
        assert!(
            matches!(accepted, Ok(Ok(_))),
            "an EpochFence at the window edge is proposed: {accepted:?}"
        );
        drop(g);
        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-65: a snapshot payload carries its own `fencing_term`. A single-shot or streamed
    /// install with an in-window RPC term records only that RPC term in the fencing guard, even
    /// when the payload says `MAX_RAFT_TERM`, and a payload term that is not a plain JSON integer
    /// is refused before anything is installed.
    #[test]
    fn test_tra65_snapshot_payload_fencing_term_never_reaches_the_fencing_guard() -> Result<()> {
        for streamed in [false, true] {
            let dir = temp_dir("tra65_payload_fencing_term");
            let group = purge_test_group(&dir)?;
            let term = group.runtime.lock().unwrap().node.current_term + 1;
            let fence_before = group.fencing_guard.highest_term(7);
            assert!(fence_before < term, "streamed={streamed}: fixture guard {fence_before}");
            let data = if streamed {
                SnapshotStreamChunk {
                    snapshot_format_version: 2,
                    shard_id: 7, chunk_seq: 0, total_chunks: 1, applied_index: 2,
                    fencing_term: MAX_RAFT_TERM, fencing_leader_id: 2,
                    spans: Vec::new(), scores: Vec::new(),
                    custom_tables_json: None, custom_tables_chunk_json: None,
                    keyed_tables_json: None, builtin_schema_extensions_json: None,
                    databases_json: None, mv_catalog_json: None, dictionaries_json: None,
                }
                .to_bytes()
            } else {
                ShardSnapshotPayload {
                    shard_id: 7, applied_index: 2,
                    fencing_term: MAX_RAFT_TERM, fencing_leader_id: 2,
                    spans: Vec::new(), scores: Vec::new(),
                    custom_tables_json: None, keyed_tables_json: None,
                    builtin_schema_extensions_json: None, databases_json: None,
                    mv_catalog_json: None, dictionaries_json: None,
                }
                .to_bytes()
            };
            // A stream chunk names its position and count; a single-shot payload its byte length.
            let total_len = if streamed { 1 } else { data.len() };
            let req = InstallSnapshotReq {
                term, leader_id: 2, last_included_index: 2, last_included_term: term, data,
            };
            let resp = group.handle_install_snapshot_chunk(&req, 0, total_len, true)?;
            assert!(resp.success, "streamed={streamed}: the install itself is valid");
            assert_eq!(group.status()?.snapshot_index, 2, "streamed={streamed}: installed");
            assert_eq!(group.runtime.lock().unwrap().node.current_term, term);
            assert_eq!(
                group.fencing_guard.highest_term(7),
                term,
                "streamed={streamed}: only the RPC term may reach the fencing guard, never the \
                 payload's fencing_term"
            );
            drop(group);
            let _ = fs::remove_dir_all(dir);
        }

        // A payload term sent as a string is not a Raft term: both forms are refused.
        for streamed in [false, true] {
            let dir = temp_dir("tra65_payload_fencing_term_string");
            let group = purge_test_group(&dir)?;
            let term = group.runtime.lock().unwrap().node.current_term + 1;
            let fence_before = group.fencing_guard.highest_term(7);
            let tag = if streamed { SNAPSHOT_STREAM_CHUNK_TAG } else { SNAPSHOT_FORMAT_TAG };
            let data = format!(
                r#"{{"format":"{tag}","snapshot_format_version":2,"shard_id":7,"chunk_seq":0,"total_chunks":1,"applied_index":2,"fencing_term":"{MAX_RAFT_TERM}","fencing_leader_id":2,"spans":[]}}"#
            )
            .into_bytes();
            let total_len = if streamed { 1 } else { data.len() };
            let req = InstallSnapshotReq {
                term, leader_id: 2, last_included_index: 2, last_included_term: term, data,
            };
            let resp = group.handle_install_snapshot_chunk(&req, 0, total_len, true)?;
            assert!(!resp.success, "streamed={streamed}: a string fencing_term must be refused");
            assert_eq!(group.status()?.snapshot_index, 0, "streamed={streamed}: nothing installed");
            assert_eq!(group.fencing_guard.highest_term(7), fence_before);
            drop(group);
            let _ = fs::remove_dir_all(dir);
        }
        Ok(())
    }

    #[test]
    fn test_tra325_unknown_committed_op_halts_apply_without_advancing_index() {
        let dir = temp_dir("tra325_unknown_op_halt");
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());
        let mut peers = HashMap::new();
        peers.insert(1u64, "127.0.0.1:1".to_string());
        let follower = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            2,
            "127.0.0.1:2",
            peers,
            dir.join("raft"),
            db.clone(),
        ))
        .unwrap();

        let normal_span = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "ok_span".into(),
            ..Span::default()
        };
        let normal_cmd = MultiRaftCmd::from_spans(1, &[normal_span]);

        let ae = AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![
                RaftLogEntry {
                    index: 1,
                    term: 1,
                    command: br#"{"op":"future_op_x","fencing_term":0}"#.to_vec(),
                },
                RaftLogEntry {
                    index: 2,
                    term: 1,
                    command: normal_cmd.to_bytes(),
                },
            ],
            leader_commit: 2,
        };
        let (resp, should_apply) = follower.handle_append_entries_deferred(&ae).unwrap();
        assert!(resp.success);
        assert!(should_apply);

        let err = follower
            .apply_committed()
            .expect_err("unknown op must halt apply instead of advancing past it");
        assert!(
            err.to_string().contains("unknown MultiRaftCmd op"),
            "unexpected error: {err}"
        );

        let st = follower.status().unwrap();
        assert_eq!(st.last_applied, 0, "last_applied must stay below unknown entry");
        assert!(
            st.last_apply_error.is_some(),
            "halt must show in ShardGroupStatus.last_apply_error"
        );
        assert!(st.apply_error_count >= 1);
        assert!(
            db.is_multi_raft_apply_halted(),
            "TrajectDb must report apply halted so /readyz returns 503"
        );
        assert_eq!(
            db.stats().unwrap().total_spans,
            0,
            "neither unknown entry nor subsequent normal entry may be applied"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra325_propose_unknown_op_on_follower_returns_not_leader_not_400() {
        let dir = temp_dir("tra325_follower_propose");
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());
        let mut peers = HashMap::new();
        peers.insert(1u64, "127.0.0.1:1".to_string());
        let mgr = MultiRaftManager::new(2, dir.join("mgr"), "127.0.0.1:2");
        mgr.open_and_add_shard(ShardRaftConfig::new(
            0,
            2,
            "127.0.0.1:2",
            peers,
            dir.join("raft"),
            db,
        ))
        .unwrap();

        let req = HttpRequest {
            method: "POST".into(),
            path: "/raft/group/0/propose".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: br#"{"cmd":{"op":"future_op_x","fencing_term":0}}"#.to_vec(),
        };
        let resp = MultiRaftTransport::dispatch_http_request(&mgr, &req);
        assert_eq!(
            resp.status, 503,
            "non-leader must return 503 NotLeader rather than 400: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = parse_json_bytes(&resp.body).unwrap();
        assert_eq!(v.get("not_leader").and_then(|x| x.as_bool()), Some(true));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_mixed_version_gate_blocks_apply_local_http_write_and_unsupported_ops() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let dir = temp_dir("mixed_version_gate_rolling");
        // Spawn a mock legacy peer (node 3) that responds to /status and Raft RPCs WITHOUT supported_ops.
        let legacy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let legacy_addr = legacy_listener.local_addr().unwrap().to_string();
        let stop_legacy = Arc::new(AtomicBool::new(false));
        let stop_bg = stop_legacy.clone();
        let _ = legacy_listener.set_nonblocking(true);
        let legacy_thread = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match legacy_listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let req_str = String::from_utf8_lossy(&buf[..n]);
                        let body = if req_str.contains("/status") {
                            r#"{"shard_id":0,"node_id":3,"role":"FOLLOWER","current_term":1,"commit_index":0,"last_applied":0,"snapshot_index":0,"log_len":0,"fencing_term":1,"highest_observed_term":1,"total_spans":0,"apply_error_count":0}"#
                        } else if req_str.contains("/request_vote") {
                            r#"{"term":1,"vote_granted":true}"#
                        } else {
                            r#"{"term":1,"success":true,"match_index":0}"#
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes());
                        let _ = s.flush();
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let p1_sock = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr1 = p1_sock.local_addr().unwrap().to_string();
        drop(p1_sock);
        let p2_sock = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = p2_sock.local_addr().unwrap().to_string();
        drop(p2_sock);

        let mut all_peers = HashMap::new();
        all_peers.insert(1u64, addr1.clone());
        all_peers.insert(2u64, addr2.clone());
        all_peers.insert(3u64, legacy_addr.clone());

        let db1 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db1"))).unwrap());
        let db2 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db2"))).unwrap());

        let n1 = MultiRaftClusterNode::spawn(MultiRaftNodeConfig::new(1, &addr1, dir.join("n1"))).unwrap();
        let n2 = MultiRaftClusterNode::spawn(MultiRaftNodeConfig::new(2, &addr2, dir.join("n2"))).unwrap();

        let mut peers1 = all_peers.clone();
        peers1.remove(&1);
        let g1 = n1.add_shard(0, peers1, db1, None).unwrap();

        let mut peers2 = all_peers.clone();
        peers2.remove(&2);
        let g2 = n2.add_shard(0, peers2, db2, None).unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if g1.status().unwrap().role == RaftRole::Leader || g2.status().unwrap().role == RaftRole::Leader {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let leader_group = if g1.status().unwrap().role == RaftRole::Leader {
            g1.clone()
        } else {
            g2.clone()
        };
        assert_eq!(leader_group.status().unwrap().role, RaftRole::Leader);

        let mut replicas = HashMap::new();
        replicas.insert(
            0u32,
            vec![
                ShardReplicaEndpoint::new(1, 0, &addr1, &addr1),
                ShardReplicaEndpoint::new(2, 0, &addr2, &addr2),
                ShardReplicaEndpoint::new(3, 0, &legacy_addr, &legacy_addr),
            ],
        );
        let router = ShardLeaderRouter::with_replicas(replicas, None, "");

        // Rolling upgrade with a legacy peer that does not advertise `apply_local_http_write`
        // MUST be rejected with ResourceExhausted without appending any entry to the Raft log!
        let log_len_before = leader_group.status().unwrap().log_len;
        let gated_err = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/datasets".into(),
                String::new(),
                br#"{"name":"rolling_blocked","items":[]}"#,
                BTreeMap::new(),
                None,
                Duration::from_secs(5),
            )
            .expect_err("rolling upgrade with legacy peer must reject gated apply_local_http_write");
        assert!(
            matches!(gated_err, DbError::ResourceExhausted(_)),
            "expected ResourceExhausted from mixed-version gate, got {gated_err:?}"
        );
        assert_eq!(
            leader_group.status().unwrap().log_len,
            log_len_before,
            "gated proposal must not append any entry to the Raft log"
        );

        // Probing status populates router capability cache; genuinely unsupported non-legacy ops
        // MUST still be rejected on BOTH router and leader gates when legacy peer 3 is known.
        for addr in [&addr1, &addr2, &legacy_addr] {
            let st = router.transport.send_status(addr, 0).unwrap();
            router
                .tracker
                .update_replica_supported_ops(0, addr, st.supported_ops);
        }
        let unsupported = router
            .tracker
            .check_op_support(0, "future_v3_op")
            .expect_err("router gate must reject genuinely unsupported op on legacy peer");
        assert!(
            unsupported.iter().any(|ep| ep.raft_addr == legacy_addr),
            "expected legacy peer in unsupported list, got {unsupported:?}"
        );
        {
            let mut rt = leader_group.runtime.lock().unwrap();
            let full_ops: Vec<String> = MULTI_RAFT_SUPPORTED_OPS
                .iter()
                .map(|s| (*s).to_string())
                .chain(std::iter::once("future_v3_op".to_string()))
                .collect();
            let legacy_ops: Vec<String> = LEGACY_MULTI_RAFT_OPS
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            let other_new_peer = if leader_group.node_id == 1 { 2 } else { 1 };
            rt.peer_supported_ops.insert(other_new_peer, full_ops);
            rt.peer_supported_ops.insert(3, legacy_ops);
            assert!(
                ShardRaftGroup::check_all_peers_support_op_locked(&rt, "future_v3_op").is_err(),
                "leader gate must reject non-legacy op explicitly omitted by legacy peer 3"
            );
        }

        stop_legacy.store(true, Ordering::Release);
        n1.stop();
        n2.stop();
        let _ = legacy_thread.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_mixed_version_gate_allows_writes_with_one_down_replica_after_leader_restart() {
        use std::net::TcpListener;

        let dir = temp_dir("mixed_version_gate_down_peer");
        let p1_sock = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr1 = p1_sock.local_addr().unwrap().to_string();
        drop(p1_sock);
        let p2_sock = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = p2_sock.local_addr().unwrap().to_string();
        drop(p2_sock);
        // Node 3 is permanently down (unbound port).
        let p3_sock = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr3 = p3_sock.local_addr().unwrap().to_string();
        drop(p3_sock);

        let mut all_peers = HashMap::new();
        all_peers.insert(1u64, addr1.clone());
        all_peers.insert(2u64, addr2.clone());
        all_peers.insert(3u64, dead_addr3.clone());

        let db1 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db1"))).unwrap());
        let db2 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db2"))).unwrap());

        let n1 = MultiRaftClusterNode::spawn(MultiRaftNodeConfig::new(1, &addr1, dir.join("n1"))).unwrap();
        let n2 = MultiRaftClusterNode::spawn(MultiRaftNodeConfig::new(2, &addr2, dir.join("n2"))).unwrap();

        let mut peers1 = all_peers.clone();
        peers1.remove(&1);
        let g1 = n1.add_shard(0, peers1.clone(), db1.clone(), None).unwrap();

        let mut peers2 = all_peers.clone();
        peers2.remove(&2);
        let g2 = n2.add_shard(0, peers2, db2.clone(), None).unwrap();

        let wait_leader = |ga: &Arc<ShardRaftGroup>, gb: &Arc<ShardRaftGroup>| {
            let deadline = Instant::now() + Duration::from_secs(6);
            while Instant::now() < deadline {
                if ga.status().unwrap().role == RaftRole::Leader {
                    return ga.clone();
                }
                if gb.status().unwrap().role == RaftRole::Leader {
                    return gb.clone();
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            panic!("quorum of 2/3 live nodes failed to elect leader");
        };

        let _ = wait_leader(&g1, &g2);

        // Simulate leader/node restart while replica 3 remains completely down (peer_supported_ops
        // starts empty on the restarted node and router cache starts empty).
        n1.stop();
        drop(g1);
        drop(n1);
        std::thread::sleep(Duration::from_millis(100));
        let n1 = MultiRaftClusterNode::spawn(MultiRaftNodeConfig::new(1, &addr1, dir.join("n1"))).unwrap();
        let g1 = n1.add_shard(0, peers1, db1.clone(), None).unwrap();
        let leader = wait_leader(&g1, &g2);

        let mut replicas = HashMap::new();
        replicas.insert(
            0u32,
            vec![
                ShardReplicaEndpoint::new(1, 0, &addr1, &addr1),
                ShardReplicaEndpoint::new(2, 0, &addr2, &addr2),
                ShardReplicaEndpoint::new(3, 0, &dead_addr3, &dead_addr3),
            ],
        );
        let router = ShardLeaderRouter::with_replicas(replicas, None, "");
        let receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/datasets".into(),
                String::new(),
                br#"{"name":"quorum_ok","items":[]}"#,
                BTreeMap::new(),
                None,
                Duration::from_secs(5),
            )
            .expect("3-replica shard with 1 down replica must succeed on ApplyLocalHttpWrite");
        assert!(receipt.index > 0);
        assert!(db1.get_dataset("quorum_ok", Some(1)).unwrap().is_some()
            || db2.get_dataset("quorum_ok", Some(1)).unwrap().is_some());

        // Non-legacy op check: allow when quorum (2/3) is confirmed and minority peer 3 is
        // unreachable (unknown), reject when fewer than quorum are confirmed.
        let future_ops: Vec<String> = MULTI_RAFT_SUPPORTED_OPS
            .iter()
            .map(|s| (*s).to_string())
            .chain(std::iter::once("future_v3_op".to_string()))
            .collect();
        router
            .tracker
            .update_replica_supported_ops(0, &addr1, future_ops.clone());
        router
            .tracker
            .update_replica_supported_ops(0, &addr2, future_ops.clone());
        assert!(
            router.tracker.check_op_support(0, "future_v3_op").is_ok(),
            "router gate must allow non-legacy op when quorum (2/3) is confirmed and 1 peer is down"
        );
        {
            let mut rt = leader.runtime.lock().unwrap();
            let live_peer = if leader.node_id == 1 { 2 } else { 1 };
            rt.peer_supported_ops.clear();
            rt.peer_supported_ops.insert(live_peer, future_ops);
            assert!(
                ShardRaftGroup::check_all_peers_support_op_locked(&rt, "future_v3_op").is_ok(),
                "leader gate must allow non-legacy op when quorum (leader + 1 peer = 2/3) is confirmed"
            );
            rt.peer_supported_ops.clear();
            assert!(
                ShardRaftGroup::check_all_peers_support_op_locked(&rt, "future_v3_op").is_err(),
                "leader gate must reject non-legacy op when fewer than quorum peers are confirmed"
            );
        }
        router.tracker.invalidate_replica_supported_ops(0);
        router.tracker.update_replica_supported_ops(
            0,
            &addr1,
            vec!["future_v3_op".to_string()],
        );
        assert!(
            router.tracker.check_op_support(0, "future_v3_op").is_err(),
            "router gate must reject non-legacy op when only 1/3 (< quorum) is confirmed"
        );

        n1.stop();
        n2.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tra312_multiraft_leader_allocates_unapplied_versions_and_enforces_auth_first() {
        use crate::codec::base64::base64_encode;
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_tra312_raft_unit_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let mut cfg = crate::DbConfig::new(dir.join("db"));
        cfg.auto_sketch_embeddings = false;
        let db = Arc::new(TrajectDb::open(cfg).unwrap());
        let admin_token = "tra312-admin-secret-token".to_string();
        db.set_api_key(vec![admin_token.clone()]).unwrap();
        let mut peers = HashMap::new();
        peers.insert(2u64, "127.0.0.1:19992".to_string());
        peers.insert(3u64, "127.0.0.1:19993".to_string());
        let group = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            peers,
            dir.join("raft"),
            db.clone(),
        ))
        .unwrap();
        let rv = group.trigger_election().unwrap().unwrap();
        {
            let mut rt = group.runtime.lock().unwrap();
            let _ = rt.node.handle_vote_response(
                2,
                &RequestVoteResp {
                    term: rv.term,
                    vote_granted: true,
                },
            );
            assert_eq!(rt.node.role, RaftRole::Leader);
            let all_ops: Vec<String> = MULTI_RAFT_SUPPORTED_OPS
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            rt.peer_supported_ops.insert(2, all_ops.clone());
            rt.peer_supported_ops.insert(3, all_ops);
        }

        // 1. Unauthenticated request with invalid dataset JSON MUST fail with 401/PermissionDenied
        // BEFORE dataset JSON parsing or DB lookup runs.
        let unauth_cmd = MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/api/v1/datasets".into(),
            query: String::new(),
            body_b64: base64_encode(b"{not-json"),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: None,
        };
        let err = group.propose_cmd_local(unauth_cmd, None).unwrap_err();
        assert!(
            matches!(err, DbError::PermissionDenied(_)),
            "unauthenticated dataset propose must fail auth before normalization, got {err:?}"
        );

        // 2. Two omitted-version proposals while Raft log entries are unapplied (quorum=2) MUST
        // allocate distinct sequential versions (v1 and v2 with parent_version=1) in the Raft log,
        // so both commit and apply cleanly with zero false 409 Conflict.
        let mk_cmd = |item: &str| {
            let mut headers = BTreeMap::new();
            headers.insert("authorization".into(), format!("Bearer {admin_token}"));
            let body = format!(r#"{{"name":"golden","items":[{{"item_id":"{item}"}}]}}"#);
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/datasets".into(),
                query: String::new(),
                body_b64: base64_encode(body.as_bytes()),
                headers,
                auth_token: Some(admin_token.clone()),
                principal: None,
            }
        };
        let (idx1, term1, _) = group.propose_cmd_local(mk_cmd("a"), None).unwrap().unwrap();
        let (idx2, term2, _) = group.propose_cmd_local(mk_cmd("b"), None).unwrap().unwrap();
        assert_eq!(term1, term2);
        assert!(idx2 > idx1);
        assert_eq!(
            group.last_applied_index(),
            0,
            "entries must remain unapplied before follower quorum ack"
        );

        // Commit both entries by advancing commit_index as peer 2 acknowledges up to idx2.
        {
            let mut rt = group.runtime.lock().unwrap();
            rt.node
                .handle_append_response(
                    2,
                    &AppendEntriesResp {
                        term: term1,
                        success: true,
                        match_index: idx2,
                    },
                )
                .unwrap();
            assert!(rt.node.commit_index >= idx2);
        }
        group.apply_committed().unwrap();

        let v1 = db.get_dataset("golden", Some(1)).unwrap().expect("v1 applied");
        let v2 = db.get_dataset("golden", Some(2)).unwrap().expect("v2 applied");
        assert_eq!(v1.version, 1);
        assert_eq!(v1.parent_version, None);
        assert_eq!(v2.version, 2);
        assert_eq!(v2.parent_version, Some(1));
        drop(group);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Leader of a 3-node shard group (peer 2 voted) whose DB accepts `admin_token`.
    fn elected_leader_with_admin_key(
        label: &str,
        admin_token: &str,
    ) -> (PathBuf, Arc<TrajectDb>, Arc<ShardRaftGroup>) {
        let dir = temp_dir(label);
        fs::create_dir_all(&dir).unwrap();
        let mut cfg = crate::DbConfig::new(dir.join("db"));
        cfg.auto_sketch_embeddings = false;
        let db = Arc::new(TrajectDb::open(cfg).unwrap());
        db.set_api_key(vec![admin_token.to_string()]).unwrap();
        let mut peers = HashMap::new();
        peers.insert(2u64, "127.0.0.1:19962".to_string());
        peers.insert(3u64, "127.0.0.1:19963".to_string());
        let group = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            peers,
            dir.join("raft"),
            db.clone(),
        ))
        .unwrap();
        let rv = group.trigger_election().unwrap().unwrap();
        {
            let mut rt = group.runtime.lock().unwrap();
            let _ = rt.node.handle_vote_response(
                2,
                &RequestVoteResp {
                    term: rv.term,
                    vote_granted: true,
                },
            );
            assert_eq!(rt.node.role, RaftRole::Leader);
            let all_ops: Vec<String> = MULTI_RAFT_SUPPORTED_OPS
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            rt.peer_supported_ops.insert(2, all_ops.clone());
            rt.peer_supported_ops.insert(3, all_ops);
        }
        (dir, db, group)
    }

    fn admin_http_post(admin_token: &str, path: &str, body: &str) -> MultiRaftCmd {
        let mut headers = BTreeMap::new();
        headers.insert("authorization".to_string(), format!("Bearer {admin_token}"));
        MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: path.into(),
            query: String::new(),
            body_b64: crate::codec::base64::base64_encode(body.as_bytes()),
            headers,
            auth_token: Some(admin_token.to_string()),
            principal: None,
        }
    }

    /// TRA-290: SQL that every replica runs at apply must not evaluate volatile functions. The
    /// leader materializes the calls `rewrite_volatile_sql_calls` covers and refuses any that
    /// remain, on the `ExecuteDdl` path and on the replayed `POST /api/v1/query` path alike.
    /// Dynamic DEFAULTs, which are stored as text and filled once before replication, stay
    /// accepted.
    #[test]
    fn tra290_leader_refuses_replicated_sql_with_volatile_functions() {
        use crate::query::executor::replicated_write_evaluates_volatile_function;
        for (sql, volatile) in [
            ("ALTER TABLE audit UPDATE label = 'x' WHERE created_at < now()", true),
            ("ALTER TABLE audit UPDATE created_at = now64(6) WHERE label = 'x'", true),
            ("ALTER TABLE audit DELETE WHERE created_at < now()", true),
            ("DELETE FROM audit WHERE created_at < now()", true),
            ("UPDATE audit SET label = generateUUIDv4() WHERE label = 'x'", true),
            ("INSERT INTO audit (label, created_at) VALUES ('x', today())", true),
            ("PROMOTE TO DATASET 'golden' WHERE start_time > now()", true),
            (
                "CREATE TABLE frozen (d Date DEFAULT today(), label String) ENGINE = MergeTree() ORDER BY label",
                true,
            ),
            (
                "CREATE TABLE audit (event_id UUID DEFAULT generateUUIDv4(), created_at DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC'), label String) ENGINE = MergeTree() ORDER BY event_id",
                false,
            ),
            ("ALTER TABLE audit UPDATE label = 'y' WHERE label = 'x'", false),
            ("DELETE FROM audit WHERE label = 'x'", false),
            ("INSERT INTO audit (label) VALUES ('x')", false),
            ("PROMOTE TO DATASET 'golden'", false),
        ] {
            let stmt = crate::query::parser::parse_query(sql)
                .unwrap_or_else(|e| panic!("`{sql}` must parse: {e}"));
            assert_eq!(
                replicated_write_evaluates_volatile_function(&stmt),
                volatile,
                "`{sql}`"
            );
        }

        // ExecuteDdl: a volatile call the leader cannot materialize is refused before the
        // leadership check, so any replica refuses it.
        let dir = temp_dir("tra290_volatile_ddl");
        let group = purge_test_group(&dir).unwrap();
        let err = group
            .propose_cmd_local(
                MultiRaftCmd::execute_ddl(
                    0,
                    "ALTER TABLE audit DELETE WHERE created_at < now()".into(),
                    None,
                ),
                None,
            )
            .unwrap_err();
        assert!(
            matches!(err, DbError::InvalidArgument(ref m) if m.contains("non-deterministic")),
            "volatile ExecuteDdl must be refused before the log: {err:?}"
        );
        // `ALTER TABLE ... UPDATE` is materialized on the leader instead of refused.
        let materialized = group.propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "ALTER TABLE audit UPDATE label = 'x' WHERE created_at < now()".into(),
                None,
            ),
            None,
        );
        assert!(
            !matches!(materialized, Err(DbError::InvalidArgument(_))),
            "volatile calls the leader materializes must not be refused: {materialized:?}"
        );
        let dynamic_defaults = group.propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE audit (event_id UUID DEFAULT generateUUIDv4(), created_at DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC'), label String) ENGINE = MergeTree() ORDER BY event_id".into(),
                None,
            ),
            None,
        );
        assert!(
            !matches!(dynamic_defaults, Err(DbError::InvalidArgument(_))),
            "dynamic DEFAULTs are filled before replication and must stay accepted"
        );
        drop(group);
        let _ = fs::remove_dir_all(&dir);

        // Replayed HTTP SQL: refused on the leader the same way; deterministic SQL is appended.
        let token = "tra290-admin-token";
        let (dir, db, leader) = elected_leader_with_admin_key("tra290_volatile_http", token);
        // The leader pre-checks that the target table exists before proposing.
        db.query(
            "CREATE TABLE audit (id Int64, label String, created_at Int64) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        let err = leader
            .propose_cmd_local(
                admin_http_post(
                    token,
                    "/api/v1/query",
                    r#"{"query":"DELETE FROM audit WHERE created_at < now()"}"#,
                ),
                None,
            )
            .unwrap_err();
        assert!(
            matches!(err, DbError::InvalidArgument(ref m) if m.contains("non-deterministic")),
            "volatile replayed SQL must be refused before the log: {err:?}"
        );
        leader
            .propose_cmd_local(
                admin_http_post(
                    token,
                    "/api/v1/query",
                    r#"{"query":"DELETE FROM audit WHERE label = 'x'"}"#,
                ),
                None,
            )
            .unwrap()
            .unwrap();
        drop(leader);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The command the leader appended at `idx`, decoded from its Raft log.
    fn proposed_cmd_at(group: &ShardRaftGroup, idx: u64) -> MultiRaftCmd {
        let rt = group.runtime.lock().unwrap();
        let entry = rt
            .node
            .log
            .iter()
            .find(|e| e.index == idx)
            .expect("proposed entry in the leader log");
        MultiRaftCmd::from_bytes(&entry.command).expect("decode proposed entry")
    }

    /// TRA-290: a replicated SQL `INSERT ... VALUES` that leaves a dynamic-DEFAULT column to each
    /// replica (the coordinator's raw-SQL fallback for values it cannot fold) is refused on the
    /// leader before the log, on the replayed-HTTP path and on `ExecuteDdl` alike. The same insert
    /// with those columns supplied is appended. A replayed ClickHouse JSONEachRow body has its
    /// omitted dynamic-DEFAULT columns filled once on the leader before it is appended.
    #[test]
    fn tra290_leader_fills_or_refuses_omitted_dynamic_defaults() {
        let token = "tra290-defaults-token";
        let (dir, db, leader) = elected_leader_with_admin_key("tra290_omitted_defaults", token);
        db.query(
            "CREATE TABLE audit_dd (event_id UUID DEFAULT generateUUIDv4(), created_at DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC'), label String) ENGINE = MergeTree() ORDER BY event_id",
        )
        .unwrap();

        // Replayed SQL that omits event_id / created_at: refused, naming both columns.
        for body in [
            r#"{"query":"INSERT INTO audit_dd (label) VALUES (concat('a', 'b'))"}"#,
            r#"{"query":"INSERT INTO audit_dd (created_at, label) VALUES (now() - 1, 'x')"}"#,
        ] {
            let err = leader
                .propose_cmd_local(admin_http_post(token, "/api/v1/query", body), None)
                .unwrap_err();
            assert!(
                matches!(err, DbError::InvalidArgument(ref m) if m.contains("event_id")),
                "`{body}` must be refused before the log: {err:?}"
            );
        }
        let err = leader
            .propose_cmd_local(
                admin_http_post(
                    token,
                    "/api/v1/query",
                    r#"{"query":"INSERT INTO audit_dd (label) VALUES (concat('a', 'b'))"}"#,
                ),
                None,
            )
            .unwrap_err();
        assert!(
            matches!(err, DbError::InvalidArgument(ref m)
                if m.contains("event_id") && m.contains("created_at")),
            "both omitted columns must be named: {err:?}"
        );
        let err = leader
            .propose_cmd_local(
                MultiRaftCmd::execute_ddl(
                    0,
                    "INSERT INTO audit_dd (label) VALUES ('x')".into(),
                    None,
                ),
                None,
            )
            .unwrap_err();
        assert!(
            matches!(err, DbError::InvalidArgument(ref m) if m.contains("event_id")),
            "an ExecuteDdl INSERT omitting dynamic DEFAULTs must be refused: {err:?}"
        );

        // Every dynamic-DEFAULT column supplied: appended, with the volatile calls materialized.
        let (idx, _, _) = leader
            .propose_cmd_local(
                admin_http_post(
                    token,
                    "/api/v1/query",
                    r#"{"query":"INSERT INTO audit_dd (event_id, created_at, label) VALUES (generateUUIDv4(), now64(6, 'UTC'), concat('a', 'b'))"}"#,
                ),
                None,
            )
            .unwrap()
            .unwrap();
        let MultiRaftCmd::ApplyLocalHttpWrite { body_b64, .. } = proposed_cmd_at(&leader, idx)
        else {
            panic!("expected ApplyLocalHttpWrite");
        };
        let body = String::from_utf8(crate::codec::base64::base64_decode(&body_b64).unwrap())
            .unwrap();
        assert!(
            !body.contains("generateUUIDv4") && !body.contains("now64"),
            "volatile calls must be materialized before the log: {body}"
        );

        // Replayed ClickHouse JSONEachRow insert: omitted DEFAULT columns are filled on the leader.
        let mut headers = BTreeMap::new();
        headers.insert("authorization".to_string(), format!("Bearer {token}"));
        let (idx, _, _) = leader
            .propose_cmd_local(
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: 0,
                    method: "POST".into(),
                    path: "/".into(),
                    query: "query=INSERT%20INTO%20audit_dd%20FORMAT%20JSONEachRow".into(),
                    body_b64: crate::codec::base64::base64_encode(br#"{"label":"ch"}"#),
                    headers,
                    auth_token: Some(token.to_string()),
                    principal: None,
                },
                None,
            )
            .unwrap()
            .unwrap();
        let MultiRaftCmd::ApplyLocalHttpWrite { body_b64, .. } = proposed_cmd_at(&leader, idx)
        else {
            panic!("expected ApplyLocalHttpWrite");
        };
        let body = String::from_utf8(crate::codec::base64::base64_decode(&body_b64).unwrap())
            .unwrap();
        assert!(
            body.contains("\"event_id\"") && body.contains("\"created_at\""),
            "omitted DEFAULT columns must be filled before the log: {body}"
        );
        drop(leader);
        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-290: the volatile-call rewriter skips quoted text exactly as the replica's lexer reads
    /// it, so a call spelled inside a string literal is never replaced by a value.
    #[test]
    fn tra290_rewriter_skips_dialect_quoted_literals() {
        use crate::query::lexer::SqlDialect;
        // ClickHouse: `\'` does not end the literal, so `now()` is inside it.
        let ch = r"INSERT INTO t (s, ts) VALUES ('it\'s now()', now())";
        let rw = rewrite_volatile_sql_calls_with_dialect(ch, SqlDialect::ClickHouse);
        assert!(rw.contains(r"'it\'s now()'"), "literal must stay untouched: {rw}");
        assert!(!rw.contains(", now())"), "the real call must be materialized: {rw}");
        assert!(
            crate::query::parser::parse_query_with_dialect(&rw, SqlDialect::ClickHouse).is_ok(),
            "rewritten SQL must still parse: {rw}"
        );
        // `E'...'` strings take backslash escapes in either dialect.
        let e_str = r"INSERT INTO t (s) VALUES (E'a\'now()')";
        assert_eq!(
            rewrite_volatile_sql_calls_with_dialect(e_str, SqlDialect::Standard),
            e_str
        );
        // Standard: backslash is ordinary, so the literal ends at the second quote.
        let std_sql = r"INSERT INTO t (s, ts) VALUES ('C:\', now())";
        let rw = rewrite_volatile_sql_calls(std_sql);
        assert!(rw.starts_with(r"INSERT INTO t (s, ts) VALUES ('C:\', "), "{rw}");
        assert!(!rw.contains("now()"), "the real call must be materialized: {rw}");
        // `ALTER ... UPDATE`: an `update` inside a string is not the mutation keyword.
        let alt = "ALTER TABLE t UPDATE s = 'x update y', ts = now() WHERE k = 1";
        let rw = rewrite_volatile_sql_calls(alt);
        assert!(rw.contains("'x update y'") && !rw.contains("now()"), "{rw}");
    }

    #[test]
    fn test_replay_step_ordinal_deterministic_across_truncate_create_insert_rerun() {
        let dir = temp_dir("replay_step_ordinal_deterministic");
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());

        // Scenario 1: TRUNCATE IF EXISTS on absent table, CREATE IF NOT EXISTS, INSERT.
        // Re-running the same Raft entry after the table exists must NOT shift the INSERT
        // ordinal or duplicate rows, and TRUNCATE must be skipped on replay.
        let stmts = [
            "TRUNCATE TABLE IF EXISTS s_ord",
            "CREATE TABLE IF NOT EXISTS s_ord (id Int64) ENGINE=MergeTree ORDER BY id",
            "INSERT INTO s_ord (id) VALUES (1)",
        ];
        {
            let _scope = ScopedRaftApplyEntry::enter(0, 7);
            for stmt in &stmts {
                db.query_as_role_replicated_apply(stmt, None).unwrap();
            }
        }
        assert_eq!(
            db.custom_tables().count_rows_fast("s_ord", false).unwrap(),
            Some(1)
        );
        // Simulate crash/interruption before entry 7 finishes and re-run from statement 1.
        {
            let _scope = ScopedRaftApplyEntry::enter(0, 7);
            for stmt in &stmts {
                db.query_as_role_replicated_apply(stmt, None).unwrap();
            }
        }
        assert_eq!(
            db.custom_tables().count_rows_fast("s_ord", false).unwrap(),
            Some(1),
            "re-running entry after table creation must produce zero duplicate rows"
        );

        // Scenario 2: Partial apply interrupted between two INSERTs, then re-run from statement 1.
        let partial_stmts = [
            "TRUNCATE TABLE IF EXISTS s_partial",
            "CREATE TABLE IF NOT EXISTS s_partial (id Int64) ENGINE=MergeTree ORDER BY id",
            "INSERT INTO s_partial (id) VALUES (10)",
            "INSERT INTO s_partial (id) VALUES (20)",
        ];
        {
            let _scope = ScopedRaftApplyEntry::enter(0, 8);
            for stmt in &partial_stmts[..3] {
                db.query_as_role_replicated_apply(stmt, None).unwrap();
            }
        }
        assert_eq!(
            db.custom_tables()
                .count_rows_fast("s_partial", false)
                .unwrap(),
            Some(1)
        );
        {
            let _scope = ScopedRaftApplyEntry::enter(0, 8);
            for stmt in &partial_stmts {
                db.query_as_role_replicated_apply(stmt, None).unwrap();
            }
        }
        assert_eq!(
            db.custom_tables()
                .count_rows_fast("s_partial", false)
                .unwrap(),
            Some(2),
            "re-running partially applied entry must skip already-applied INSERT and apply only remaining statement"
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-405: a SELECT must take its statement slot during Raft apply even when the same text
    /// is in the query cache. A cache hit on the first apply would give the INSERT after it a
    /// lower step than the cold re-run after a crash gives it, so the re-run would insert again.
    #[test]
    fn test_tra405_cached_select_keeps_statement_slot_across_crash_rerun() {
        let dir = temp_dir("tra405_cached_select_rerun");
        let stmts = [
            "SELECT count() FROM sel_src",
            "INSERT INTO sel_dst (id) VALUES (1)",
        ];
        {
            let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());
            db.query("CREATE TABLE sel_src (id Int64) ENGINE=MergeTree ORDER BY id")
                .unwrap();
            db.query("CREATE TABLE sel_dst (id Int64) ENGINE=MergeTree ORDER BY id")
                .unwrap();
            // Warm the query cache with the entry's first statement, through the same call
            // path (and so the same cache key) the apply uses, and check it is served from it.
            db.query_as_role_replicated_apply(stmts[0], None).unwrap();
            let hits = db.stats().unwrap().query_cache_hits;
            db.query_as_role_replicated_apply(stmts[0], None).unwrap();
            assert_eq!(
                db.stats().unwrap().query_cache_hits,
                hits + 1,
                "precondition: outside Raft apply the SELECT is served from the query cache"
            );
            {
                let _scope = ScopedRaftApplyEntry::enter(0, 61);
                for stmt in &stmts {
                    db.query_as_role_replicated_apply(stmt, None).unwrap();
                }
            }
            assert_eq!(
                db.stats().unwrap().query_cache_hits,
                hits + 1,
                "the SELECT inside the apply entry must not be served from the query cache"
            );
            assert_eq!(
                db.custom_tables().count_rows_fast("sel_dst", false).unwrap(),
                Some(1)
            );
        }
        // The node crashes before entry 61 counts as applied. After the restart the cache is
        // cold and the whole entry runs again.
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());
        {
            let _scope = ScopedRaftApplyEntry::enter(0, 61);
            for stmt in &stmts {
                db.query_as_role_replicated_apply(stmt, None).unwrap();
            }
        }
        assert_eq!(
            db.custom_tables().count_rows_fast("sel_dst", false).unwrap(),
            Some(1),
            "the re-run must skip the INSERT applied before the crash"
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra308_committed_entry_keeps_legacy_container_coercion_while_ingress_rejects() {
        let dir = temp_dir("tra308_container_apply");
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());
        db.query(
            "CREATE TABLE t308 (id Int64, vals Array(Float32), note String) \
             ENGINE=MergeTree ORDER BY id",
        )
        .unwrap();
        let expect_type_error = |res: Result<()>, what: &str| match res {
            Ok(()) => panic!("{what} must be rejected"),
            Err(e) => assert!(
                e.to_string().contains("cannot store this string value"),
                "{what}: unexpected error: {e}"
            ),
        };

        // Ingress (no Raft apply in progress) rejects text that is not a JSON array.
        expect_type_error(
            db.query("INSERT INTO t308 (id, vals, note) VALUES (1, 'abc', 'n')")
                .map(|_| ()),
            "ingress INSERT",
        );

        // A committed entry (for example one proposed by an older build) applies with the
        // legacy coercion on every replica, so the apply outcome does not depend on the build.
        {
            let _scope = ScopedRaftApplyEntry::enter(0, 9);
            db.query_as_role_replicated_apply(
                "INSERT INTO t308 (id, vals, note) VALUES (2, 'abc', 'n')",
                None,
            )
            .unwrap();
        }
        assert_eq!(
            db.custom_tables().count_rows_fast("t308", false).unwrap(),
            Some(1),
            "the committed entry must apply exactly as before TRA-308"
        );

        // A committed UPDATE entry also applies with the legacy coercion. The UPDATE check is
        // gated on the Raft apply entry, as the insert path is, so only statements that are not
        // log entries (direct statements and migrations) are refused.
        {
            let _scope = ScopedRaftApplyEntry::enter(0, 10);
            db.query_as_role_replicated_apply(
                "ALTER TABLE t308 UPDATE vals = 'def' WHERE id = 2",
                None,
            )
            .unwrap();
        }
        let rows = db.query("SELECT vals FROM t308 WHERE id = 2").unwrap().rows;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(
            rows[0][0],
            JsonValue::String("def".into()),
            "the committed UPDATE entry must apply exactly as before TRA-308: {rows:?}"
        );

        // That legacy row can still be updated in another column (unchanged values are not
        // re-judged), but writing a new undecodable string into the Array column is refused.
        db.query("ALTER TABLE t308 UPDATE note = 'm' WHERE id = 2")
            .unwrap();
        let rows = db.query("SELECT note FROM t308 WHERE id = 2").unwrap().rows;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0][0], JsonValue::String("m".into()), "{rows:?}");
        expect_type_error(
            db.query("ALTER TABLE t308 UPDATE vals = 'xyz' WHERE id = 2")
                .map(|_| ()),
            "ingress ALTER UPDATE",
        );

        // Leader-side checks that run before an entry is proposed.
        let stmt = |sql: &str| crate::query::parser::parse_query(sql).unwrap();
        expect_type_error(
            crate::query::executor::pre_check_container_text(
                &db,
                &stmt("INSERT INTO t308 (id, vals) VALUES (3, '[1,2')"),
            ),
            "proposed INSERT",
        );
        expect_type_error(
            crate::query::executor::pre_check_container_text(
                &db,
                &stmt("ALTER TABLE t308 UPDATE vals = 'abc' WHERE id = 2"),
            ),
            "proposed ALTER UPDATE",
        );
        expect_type_error(
            crate::query::executor::pre_check_container_text(
                &db,
                &stmt("UPDATE t308 SET vals = 'abc' WHERE id = 2"),
            ),
            "proposed UPDATE",
        );
        crate::query::executor::pre_check_container_text(
            &db,
            &stmt("INSERT INTO t308 (id, vals, note) VALUES (3, '[1,2]', 'abc')"),
        )
        .expect("JSON array text and String columns pass the proposal check");
        expect_type_error(
            pre_check_http_write_container_text(
                &db,
                "POST",
                "/api/v1/query",
                "",
                br#"{"query":"INSERT INTO t308 (id, vals) VALUES (4, 'abc')"}"#,
            ),
            "proposed HTTP SQL write",
        );
        expect_type_error(
            pre_check_http_write_container_text(
                &db,
                "POST",
                "/",
                "",
                b"INSERT INTO t308 FORMAT JSONEachRow\n{\"id\":5,\"vals\":\"abc\"}\n",
            ),
            "proposed JSONEachRow write",
        );
        pre_check_http_write_container_text(
            &db,
            "POST",
            "/",
            "",
            b"INSERT INTO t308 FORMAT JSONEachRow\n{\"id\":5,\"vals\":[1,2],\"note\":\"abc\"}\n",
        )
        .expect("a JSON array passes the proposal check");
        let mut rows_ok = BTreeMap::new();
        rows_ok.insert("vals".to_string(), JsonValue::String("[1]".into()));
        let mut rows_bad = BTreeMap::new();
        rows_bad.insert("vals".to_string(), JsonValue::String("abc".into()));
        db.custom_tables()
            .reject_undecodable_container_rows("T308", std::slice::from_ref(&rows_ok))
            .expect("JSON array text passes");
        expect_type_error(
            db.custom_tables()
                .reject_undecodable_container_rows("T308", std::slice::from_ref(&rows_bad)),
            "case-insensitive table name",
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-238: an `UPDATE` replicated through Multi-Raft is applied with the permissive coercion
    /// on every replica, so the leader refuses a literal wrong-length vector before proposing it.
    #[test]
    fn test_tra238_leader_refuses_wrong_length_vector_update_before_propose() {
        let dir = temp_dir("tra238_vector_update_propose");
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());
        db.query(
            "CREATE TABLE t238 (id Int64, embedding Vector(4), note String) \
             ENGINE=MergeTree ORDER BY id",
        )
        .unwrap();
        db.query("INSERT INTO t238 VALUES (1, [0.1, -0.2, 0.3, 0.4], 'a')")
            .unwrap();
        let stmt = |sql: &str| crate::query::parser::parse_query(sql).unwrap();
        let expect_refused = |res: Result<()>, what: &str, why: &str| match res {
            Ok(()) => panic!("{what} must be rejected before it is proposed"),
            Err(e) => assert!(e.to_string().contains(why), "{what}: unexpected error: {e}"),
        };
        let expect_dimension_error =
            |res: Result<()>, what: &str| expect_refused(res, what, "dimension mismatch");
        for sql in [
            "UPDATE t238 SET embedding = [1, 2, 3] WHERE id = 1",
            "ALTER TABLE t238 UPDATE embedding = [1, -2, 3] WHERE id = 1",
            "UPDATE t238 SET embedding = '[1, 2, 3]' WHERE id = 1",
            // Judged from the statement alone, whether or not a row matches.
            "UPDATE t238 SET embedding = [1, 2, 3, 4, 5] WHERE id = 99",
        ] {
            expect_dimension_error(
                crate::query::executor::pre_check_container_text(&db, &stmt(sql)),
                sql,
            );
        }
        let sql = "UPDATE t238 SET embedding = [1, 2, 3, 'bad'] WHERE id = 1";
        expect_refused(
            crate::query::executor::pre_check_container_text(&db, &stmt(sql)),
            sql,
            "finite and numeric",
        );
        expect_dimension_error(
            pre_check_http_write_container_text(
                &db,
                "POST",
                "/api/v1/query",
                "",
                br#"{"query":"UPDATE t238 SET embedding = [1, 2, 3] WHERE id = 1"}"#,
            ),
            "proposed HTTP SQL update",
        );
        // A migration recorded through the coordinator is logged as a replicated HTTP entry, so
        // its statements get the same check in either body form (`statements` or `sql`).
        let migrate = |body: &str| {
            pre_check_http_write_container_text(
                &db,
                "POST",
                "/api/v1/admin/migrations/record",
                "",
                body.as_bytes(),
            )
        };
        expect_dimension_error(
            migrate(
                r#"{"version":"238a","statements":["UPDATE t238 SET note = 'b' WHERE id = 1","UPDATE t238 SET embedding = [1, 2, 3] WHERE id = 1"]}"#,
            ),
            "proposed migration statements",
        );
        expect_dimension_error(
            migrate(
                r#"{"version":"238b","sql":"UPDATE t238 SET note = 'b' WHERE id = 1; ALTER TABLE t238 UPDATE embedding = [1, -2, 3] WHERE id = 1"}"#,
            ),
            "proposed migration sql",
        );
        migrate(
            r#"{"version":"238c","statements":["UPDATE t238 SET embedding = [1, -2, 3.5, 4] WHERE id = 1"]}"#,
        )
        .expect("a 4-element vector passes the migration check");
        // A statement that can change the schema ends the check: later statements are not
        // judged against the schema it replaces, and are left to the apply path.
        migrate(
            r#"{"version":"238d","statements":["ALTER TABLE t238 MODIFY COLUMN embedding Vector(3)","UPDATE t238 SET embedding = [1, 2, 3] WHERE id = 1"]}"#,
        )
        .expect("statements after a schema change are left to the apply path");
        for sql in [
            "UPDATE t238 SET embedding = [1, -2, 3.5, 4] WHERE id = 1",
            "ALTER TABLE t238 UPDATE embedding = [0.5, 0.5, 0.5, 0.5] WHERE id = 1",
            "UPDATE t238 SET note = 'b' WHERE id = 1",
            // Not a literal, so it is left to the apply path.
            "UPDATE t238 SET embedding = embedding WHERE id = 1",
        ] {
            crate::query::executor::pre_check_container_text(&db, &stmt(sql))
                .unwrap_or_else(|e| panic!("{sql} must pass the proposal check: {e}"));
        }

        // A committed entry (for example one proposed by an older build) still applies with the
        // permissive coercion, so the apply outcome does not depend on the build.
        {
            let _scope = ScopedRaftApplyEntry::enter(0, 11);
            db.query_as_role_replicated_apply(
                "UPDATE t238 SET embedding = [1, 2, 3] WHERE id = 1",
                None,
            )
            .unwrap();
        }
        let rows = db
            .query("SELECT embedding FROM t238 WHERE id = 1")
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(
            rows[0][0].as_array().map(<[JsonValue]>::len),
            Some(3),
            "the committed entry must apply exactly as before: {rows:?}"
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_dataset_raft_rolling_upgrade_replay_and_strict_ingress() {
        let dir = temp_dir("dataset_rolling_upgrade_replay");
        let leader_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("leader_db"))).unwrap());
        let follower_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("follower_db"))).unwrap());
        let admin_token = "dataset-admin-token".to_string();
        leader_db.set_api_key(vec![admin_token.clone()]).unwrap();
        follower_db.set_api_key(vec![admin_token.clone()]).unwrap();

        let mut leader_peers = HashMap::new();
        leader_peers.insert(2u64, "127.0.0.1:19982".to_string());
        let leader = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            leader_peers,
            dir.join("leader_raft"),
            leader_db.clone(),
        ))
        .unwrap();
        let rv = leader.trigger_election().unwrap().unwrap();
        {
            let mut rt = leader.runtime.lock().unwrap();
            let _ = rt.node.handle_vote_response(
                2,
                &RequestVoteResp {
                    term: rv.term,
                    vote_granted: true,
                },
            );
            assert_eq!(rt.node.role, RaftRole::Leader);
            // A real vote reply from a current-build peer carries `supported_ops`; record it so
            // the TRA-325 mixed-version gate admits `apply_local_http_write`.
            rt.peer_supported_ops.insert(
                2,
                MULTI_RAFT_SUPPORTED_OPS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            );
        }

        let mk_post = |path: &str, body: &str| {
            let mut headers = BTreeMap::new();
            headers.insert("authorization".into(), format!("Bearer {admin_token}"));
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: path.into(),
                query: String::new(),
                body_b64: base64_encode(body.as_bytes()),
                headers,
                auth_token: Some(admin_token.clone()),
                principal: None,
            }
        };

        // 1. Strict leader pre-propose checks still reject legacy invalid names, version 0, and duplicates.
        assert!(matches!(
            leader.propose_cmd_local(mk_post("/api/v1/datasets", r#"{"name":"golden set","items":[]}"#), None),
            Err(DbError::InvalidArgument(_))
        ));
        assert!(matches!(
            leader.propose_cmd_local(mk_post("/api/v1/datasets", r#"{"name":"golden","version":0,"items":[]}"#), None),
            Err(DbError::InvalidArgument(_))
        ));
        assert!(matches!(
            leader.propose_cmd_local(mk_post("/api/v1/datasets/promote", r#"{"name":"golden set","trace_ids":[]}"#), None),
            Err(DbError::InvalidArgument(_))
        ));

        // Explicit version 1 succeeds once, and a second explicit version 1 is rejected with Conflict (409).
        let (idx_v1, term_v1, _) = leader
            .propose_cmd_local(
                mk_post("/api/v1/datasets", r#"{"name":"strict_ds","version":1,"items":[]}"#),
                None,
            )
            .unwrap()
            .unwrap();
        assert!(matches!(
            leader.propose_cmd_local(
                mk_post("/api/v1/datasets", r#"{"name":"strict_ds","version":1,"items":[]}"#),
                None,
            ),
            Err(DbError::Conflict(_))
        ));
        {
            let mut rt = leader.runtime.lock().unwrap();
            rt.node
                .handle_append_response(
                    2,
                    &AppendEntriesResp {
                        term: term_v1,
                        success: true,
                        match_index: idx_v1,
                    },
                )
                .unwrap();
        }
        leader.apply_committed().unwrap();
        assert!(leader_db.get_dataset("strict_ds", Some(1)).unwrap().is_some());
        assert!(matches!(
            leader.propose_cmd_local(
                mk_post("/api/v1/datasets", r#"{"name":"strict_ds","version":1,"items":[]}"#),
                None,
            ),
            Err(DbError::Conflict(_))
        ));

        // 2. Upgraded follower replaying committed entries produced by an older leader
        // (legacy space-containing name, omitted version -> v1, overwrite v1, explicit version 0,
        // and promote on legacy name) MUST apply all of them compatibly without dropping any.
        let mut follower_peers = HashMap::new();
        follower_peers.insert(1u64, "127.0.0.1:19981".to_string());
        let follower = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            2,
            "127.0.0.1:0",
            follower_peers,
            dir.join("follower_raft"),
            follower_db.clone(),
        ))
        .unwrap();
        let admin_rp = ReplicatedPrincipal {
            actor: "admin".into(),
            resolved_role: None,
            is_admin: true,
            is_superuser: true,
            can_write: true,
            tenant_scopes: Vec::new(),
            unscoped_single_tenant: false,
            auth_method: "api_key".into(),
        };
        let mk_legacy_entry = |index: u64, path: &str, body: &str| RaftLogEntry {
            index,
            term: 1,
            command: MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 1,
                method: "POST".into(),
                path: path.into(),
                query: String::new(),
                body_b64: base64_encode(body.as_bytes()),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: Some(admin_rp.clone()),
            }
            .to_bytes(),
        };
        let ae = AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![
                mk_legacy_entry(
                    1,
                    "/api/v1/datasets",
                    r#"{"name":"golden set","items":[{"item_id":"legacy-1"}]}"#,
                ),
                mk_legacy_entry(
                    2,
                    "/api/v1/datasets",
                    r#"{"name":"golden set","items":[{"item_id":"legacy-overwrite"}]}"#,
                ),
                mk_legacy_entry(
                    3,
                    "/api/v1/datasets",
                    r#"{"name":"legacy_v0","version":0,"items":[{"item_id":"zero"}]}"#,
                ),
                mk_legacy_entry(
                    4,
                    "/api/v1/datasets/promote",
                    r#"{"name":"golden set","trace_ids":[]}"#,
                ),
            ],
            leader_commit: 4,
        };
        let (resp, should_apply) = follower.handle_append_entries_deferred(&ae).unwrap();
        assert!(resp.success && should_apply);
        follower.apply_committed().unwrap();
        assert_eq!(follower.last_applied_index(), 4);
        assert!(!follower_db.is_multi_raft_apply_halted());

        let v1 = follower_db
            .get_dataset("golden set", Some(1))
            .unwrap()
            .expect("legacy dataset name must be stored on replay");
        assert_eq!(v1.version, 1);
        assert_eq!(v1.items.len(), 1);
        assert_eq!(
            v1.items[0].item_id, "legacy-overwrite",
            "omitted version on replay must overwrite v1 rather than auto-allocating v2"
        );
        let v0 = follower_db
            .get_dataset("legacy_v0", Some(0))
            .unwrap()
            .expect("legacy version 0 dataset must be stored on replay");
        assert_eq!(v0.version, 0);
        let promoted = follower_db
            .get_dataset("golden set", Some(2))
            .unwrap()
            .expect("promote on legacy dataset name must apply on replay");
        assert_eq!(promoted.version, 2);

        drop(leader);
        drop(follower);
        drop(leader_db);
        drop(follower_db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_local_http_write_readonly_delete_trace_preauth_and_no_follower_halt() {
        let dir = temp_dir("local_http_write_ro_delete_trace");
        let leader_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("leader_db"))).unwrap());
        let follower_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("follower_db"))).unwrap());
        let admin_token = "b2-admin-secret".to_string();
        let ro_token = "b2-readonly-secret".to_string();
        for db in [&leader_db, &follower_db] {
            db.set_api_key(vec![admin_token.clone()]).unwrap();
            db.create_role(crate::security::RoleDef {
                role_name: "ro_reader".into(),
                is_superuser: false,
                can_write: false,
                can_admin: false,
                allowed_tables: ["*".to_string()].into_iter().collect(),
                api_key: Some(ro_token.clone()),
                created_ns: now_unix_nanos(),
            })
            .unwrap();
        }

        let tid = TraceId::new_random();
        let seed_span = Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: "protected_trace".into(),
            ..Span::default()
        };
        leader_db.ingest_spans_lww(vec![seed_span.clone()]).unwrap();
        follower_db.ingest_spans_lww(vec![seed_span]).unwrap();

        let mut leader_peers = HashMap::new();
        leader_peers.insert(2u64, "127.0.0.1:19972".to_string());
        let leader = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            leader_peers,
            dir.join("leader_raft"),
            leader_db.clone(),
        ))
        .unwrap();
        let rv = leader.trigger_election().unwrap().unwrap();
        {
            let mut rt = leader.runtime.lock().unwrap();
            let _ = rt.node.handle_vote_response(
                2,
                &RequestVoteResp {
                    term: rv.term,
                    vote_granted: true,
                },
            );
            assert_eq!(rt.node.role, RaftRole::Leader);
            rt.peer_supported_ops.insert(
                2,
                MULTI_RAFT_SUPPORTED_OPS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            );
        }

        // (a) Read-only key sending DELETE /api/v1/traces/<id> MUST be rejected on the leader
        // BEFORE entering the Raft log.
        let log_len_before = leader.status().unwrap().log_len;
        let mut ro_headers = BTreeMap::new();
        ro_headers.insert("authorization".into(), format!("Bearer {ro_token}"));
        let ro_del = MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "DELETE".into(),
            path: format!("/api/v1/traces/{}", tid.to_hex()),
            query: String::new(),
            body_b64: String::new(),
            headers: ro_headers,
            auth_token: Some(ro_token.clone()),
            principal: None,
        };
        let err = leader
            .propose_cmd_local(ro_del, None)
            .expect_err("read-only key DELETE /api/v1/traces/<id> must fail pre-authorization");
        assert!(matches!(err, DbError::PermissionDenied(_)), "got: {err:?}");
        assert_eq!(
            leader.status().unwrap().log_len,
            log_len_before,
            "unauthorized DELETE must not append to Raft log"
        );

        // (b) Defense-in-depth: even if an older leader committed a read-only DELETE /api/v1/traces/<id>
        // entry, a follower applying it MUST NOT halt and MUST continue applying later writes.
        let mut follower_peers = HashMap::new();
        follower_peers.insert(1u64, "127.0.0.1:19971".to_string());
        let follower = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            2,
            "127.0.0.1:0",
            follower_peers,
            dir.join("follower_raft"),
            follower_db.clone(),
        ))
        .unwrap();
        let ro_rp = ReplicatedPrincipal {
            actor: "ro_reader".into(),
            resolved_role: Some("ro_reader".into()),
            is_admin: false,
            is_superuser: false,
            can_write: false,
            tenant_scopes: Vec::new(),
            unscoped_single_tenant: true,
            auth_method: "rbac_role".into(),
        };
        let committed_ro_del = MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 1,
            method: "DELETE".into(),
            path: format!("/api/v1/traces/{}", tid.to_hex()),
            query: String::new(),
            body_b64: String::new(),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: Some(ro_rp),
        };
        let later_span = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "after_ro_delete".into(),
            ..Span::default()
        };
        let ae = AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![
                RaftLogEntry {
                    index: 1,
                    term: 1,
                    command: committed_ro_del.to_bytes(),
                },
                RaftLogEntry {
                    index: 2,
                    term: 1,
                    command: MultiRaftCmd::from_spans(1, std::slice::from_ref(&later_span)).to_bytes(),
                },
            ],
            leader_commit: 2,
        };
        let (resp, should_apply) = follower.handle_append_entries_deferred(&ae).unwrap();
        assert!(resp.success && should_apply);
        follower
            .apply_committed()
            .expect("deterministic read-only 403 must not halt follower apply");
        assert_eq!(follower.last_applied_index(), 2);
        assert!(
            !follower_db.is_multi_raft_apply_halted(),
            "follower must remain healthy after deterministic 403"
        );
        assert!(
            !follower_db.get_trace_spans(&later_span.trace_id).unwrap().is_empty(),
            "writes committed after deterministic 403 must apply cleanly"
        );

        drop(leader);
        drop(follower);
        drop(leader_db);
        drop(follower_db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_local_http_write_follower_storage_429_and_missing_table_halts_apply() {
        let dir = temp_dir("local_http_write_follower_halt");
        let follower_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("follower_db"))).unwrap());
        let mut follower_peers = HashMap::new();
        follower_peers.insert(1u64, "127.0.0.1:19961".to_string());
        let follower = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            2,
            "127.0.0.1:0",
            follower_peers,
            dir.join("follower_raft"),
            follower_db.clone(),
        ))
        .unwrap();

        let admin_rp = ReplicatedPrincipal {
            actor: "admin".into(),
            resolved_role: None,
            is_admin: true,
            is_superuser: true,
            can_write: true,
            tenant_scopes: Vec::new(),
            unscoped_single_tenant: false,
            auth_method: "api_key".into(),
        };

        // 1. Follower missing table during committed GDPR DELETE via POST /api/v1/query MUST halt
        // apply instead of silently advancing past the 400 NotFound response.
        let delete_cmd = MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 1,
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            body_b64: base64_encode(br#"{"query":"DELETE FROM gdpr_missing_tbl WHERE user_id = 'u1'"}"#),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: Some(admin_rp),
        };
        let ae = AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![RaftLogEntry {
                index: 1,
                term: 1,
                command: delete_cmd.to_bytes(),
            }],
            leader_commit: 1,
        };
        let (resp, should_apply) = follower.handle_append_entries_deferred(&ae).unwrap();
        assert!(resp.success && should_apply);
        let err = follower
            .apply_committed()
            .expect_err("missing table during follower DELETE must halt apply");
        assert!(matches!(err, DbError::NotFound(_)), "got: {err:?}");
        assert_eq!(follower.last_applied_index(), 0);
        assert!(follower_db.is_multi_raft_apply_halted());

        // 2. Verify classification matrix for 5xx, 429, and X-TrajectDB-Error-Class headers.
        let r500 = HttpResponse::error_json(500, "I/O error: ENOSPC");
        assert!(
            classify_local_http_write_response("POST", "/api/v1/query", &r500, (true, true, true), false)
                .is_err(),
            "HTTP 500 must halt apply"
        );
        let r429 = HttpResponse::error_json(429, "Resource exhausted: query governor busy");
        assert!(
            matches!(
                classify_local_http_write_response("POST", "/api/v1/query", &r429, (true, true, true), false),
                Err(DbError::ResourceExhausted(_))
            ),
            "HTTP 429 must halt apply instead of silently advancing"
        );
        for cls in [
            "io",
            "storage",
            "corruption",
            "lock_poisoned",
            "upstream_http",
            "timeout",
            "resource_exhausted",
            "not_found",
        ] {
            let r = HttpResponse::error_json(400, "local error")
                .with_header("X-TrajectDB-Error-Class", cls);
            assert!(
                classify_local_http_write_response("POST", "/api/v1/query", &r, (true, true, true), false)
                    .is_err(),
                "X-TrajectDB-Error-Class: {cls} must halt follower apply"
            );
        }
        let r_det_400 = HttpResponse::error_json(400, "Query parse error: syntax")
            .with_header("X-TrajectDB-Error-Class", "deterministic_client");
        assert!(
            classify_local_http_write_response("POST", "/api/v1/query", &r_det_400, (true, true, true), false)
                .is_ok(),
            "deterministic_client 400 must advance"
        );
        let r_locked = HttpResponse::error_json(403, "database master KMS KeyRing is locked");
        assert!(
            classify_local_http_write_response("DELETE", "/api/v1/traces/abc", &r_locked, (false, false, false), false)
                .is_err(),
            "locked KeyRing 403 must always halt apply"
        );

        drop(follower);
        drop(follower_db);
        let _ = fs::remove_dir_all(&dir);
    }

    /// `TRA-62` (ClickHouse `POST /` insert leg): an insert into a table missing on the leader is
    /// rejected before it enters the Raft log, so a leader that lacks the table never records the
    /// miss while followers apply the rows.
    #[test]
    fn test_tra62_clickhouse_insert_missing_table_rejected_on_leader() {
        let dir = temp_dir("tra62_ch_insert_missing");
        fn count_rows(db: &TrajectDb, table: &str) -> i64 {
            let res = db.query(&format!("SELECT count() FROM {table}")).unwrap();
            match res.rows.first().and_then(|r| r.first()) {
                Some(JsonValue::Int(n)) => *n,
                Some(JsonValue::Float(f)) => *f as i64,
                other => panic!("unexpected count value: {other:?}"),
            }
        }
        let ch_insert = |table: &str, headers: BTreeMap<String, String>| {
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/".into(),
                query: format!("query=INSERT%20INTO%20{table}%20FORMAT%20JSONEachRow"),
                body_b64: base64_encode(b"{\"id\":1}\n{\"id\":2}\n"),
                headers,
                auth_token: None,
                principal: None,
            }
        };
        let create_sql = "CREATE TABLE tra62_ch_present (id Int64) ENGINE = MergeTree ORDER BY id";

        // 1. Leader: a missing table is rejected before propose.
        let leader_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("leader_db"))).unwrap());
        let leader = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            HashMap::new(),
            dir.join("leader_raft"),
            leader_db.clone(),
        ))
        .unwrap();
        let _ = leader.trigger_election().unwrap();
        let (ddl_idx, ddl_term, _) = leader
            .propose_cmd_local(MultiRaftCmd::execute_ddl(0, create_sql.into(), None), None)
            .unwrap()
            .unwrap();
        leader
            .wait_for_commit(ddl_idx, ddl_term, 1, Duration::from_secs(5))
            .unwrap();
        let log_len_before = leader.status().unwrap().log_len;
        let applied_before = leader.last_applied_index();
        let err = leader
            .propose_cmd_local(ch_insert("tra62_ch_typo", BTreeMap::new()), None)
            .expect_err("an insert into a table missing on the leader must be rejected before propose");
        // `InvalidArgument` (HTTP 400 on the propose RPC), never `NotFound`: the router retries a
        // 404 on every replica until its deadline instead of returning the client error.
        assert!(matches!(err, DbError::InvalidArgument(_)), "got {err:?}");
        assert_eq!(
            leader.status().unwrap().log_len,
            log_len_before,
            "a rejected insert must not enter the Raft log"
        );
        assert_eq!(leader.last_applied_index(), applied_before);
        let (ok_idx, ok_term, _) = leader
            .propose_cmd_local(ch_insert("tra62_ch_present", BTreeMap::new()), None)
            .unwrap()
            .unwrap();
        leader
            .wait_for_commit(ok_idx, ok_term, 0, Duration::from_secs(5))
            .unwrap();
        assert_eq!(count_rows(&leader_db, "tra62_ch_present"), 2);

        drop(leader);
        drop(leader_db);
        let _ = fs::remove_dir_all(&dir);
    }

    /// `TRA-62` raft-6: a granted tenant's DROP or TRUNCATE of another owner's custom table is
    /// rejected on the leader before propose, so the entry never commits and no follower can
    /// halt on "object access denied". The owner can still drop the table through Raft.
    #[test]
    fn test_tra62_cross_owner_drop_truncate_rejected_before_propose() {
        let dir = temp_dir("tra62_cross_owner_drop");
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());
        for sql in [
            "CREATE ROLE tenant_a WRITE",
            "CREATE ROLE tenant_b WRITE",
            "GRANT WRITE ON * TO tenant_a",
            "GRANT WRITE ON * TO tenant_b",
            "CREATE POLICY pol_a ON spans FOR tenant_a USING (tenant_id = 'a')",
            "CREATE POLICY pol_b ON spans FOR tenant_b USING (tenant_id = 'b')",
        ] {
            db.query(sql).unwrap();
        }
        let group = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            HashMap::new(),
            dir.join("raft"),
            db.clone(),
        ))
        .unwrap();
        let _ = group.trigger_election().unwrap();
        let (idx, term, _) = group
            .propose_cmd_local(
                MultiRaftCmd::execute_ddl(
                    0,
                    "CREATE TABLE t_owned_a (id Int64) ENGINE = MergeTree ORDER BY id".into(),
                    Some("tenant_a".into()),
                ),
                None,
            )
            .unwrap()
            .unwrap();
        group
            .wait_for_commit(idx, term, 1, Duration::from_secs(5))
            .unwrap();
        let log_len_before = group.status().unwrap().log_len;
        for sql in ["DROP TABLE t_owned_a", "TRUNCATE TABLE t_owned_a"] {
            let err = group
                .propose_cmd_local(
                    MultiRaftCmd::execute_ddl(0, sql.into(), Some("tenant_b".into())),
                    None,
                )
                .expect_err("a cross-owner DROP/TRUNCATE must be rejected before propose");
            assert!(matches!(err, DbError::PermissionDenied(_)), "{sql}: got {err:?}");
        }
        assert_eq!(
            group.status().unwrap().log_len,
            log_len_before,
            "rejected cross-owner DDL must not enter the Raft log"
        );
        assert!(db.custom_tables().resolve_table_name("t_owned_a").is_some());

        let (idx, term, _) = group
            .propose_cmd_local(
                MultiRaftCmd::execute_ddl(0, "DROP TABLE t_owned_a".into(), Some("tenant_a".into())),
                None,
            )
            .unwrap()
            .unwrap();
        group
            .wait_for_commit(idx, term, 1, Duration::from_secs(5))
            .expect("the owner's DROP commits and applies");
        assert!(db.custom_tables().resolve_table_name("t_owned_a").is_none());
        assert!(!db.is_multi_raft_apply_halted());

        drop(group);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    /// `TRA-15`: the applied history of an `ApplyLocalHttpWrite` still awaited by its proposer
    /// (pinned) is never evicted; every other key is evicted oldest first down to the cap.
    #[test]
    fn test_tra15_evict_oldest_unpinned_keeps_pending_http_readbacks() {
        let mut map: BTreeMap<u64, u16> = (1..=10u64).map(|k| (k, 200)).collect();
        let mut pinned = std::collections::BTreeSet::new();
        pinned.insert(2u64);
        pinned.insert(3u64);
        let removed = evict_oldest_unpinned(&mut map, 6, &pinned, None);
        assert_eq!(removed, vec![1, 4, 5, 6]);
        assert_eq!(map.keys().copied().collect::<Vec<_>>(), vec![2, 3, 7, 8, 9, 10]);

        // At or under the cap nothing is removed.
        assert!(evict_oldest_unpinned(&mut map, 6, &pinned, None).is_empty());
        assert_eq!(map.len(), 6);

        // `stop_at` keeps that key and every later one, even above the cap.
        let mut terms: BTreeMap<u64, u64> = (1..=10u64).map(|k| (k, 1)).collect();
        let no_pins = std::collections::BTreeSet::new();
        let removed = evict_oldest_unpinned(&mut terms, 2, &no_pins, Some(4));
        assert_eq!(removed, vec![1, 2, 3]);
        assert_eq!(terms.keys().copied().collect::<Vec<_>>(), (4..=10u64).collect::<Vec<_>>());

        // Pins may exceed the cap: every pinned key stays and only unpinned keys go.
        let mut resp: BTreeMap<u64, u16> = (1..=5u64).map(|k| (k, 201)).collect();
        let all_pinned: std::collections::BTreeSet<u64> = (1..=4u64).collect();
        let removed = evict_oldest_unpinned(&mut resp, 2, &all_pinned, None);
        assert_eq!(removed, vec![5]);
        assert_eq!(resp.keys().copied().collect::<Vec<_>>(), vec![1, 2, 3, 4]);
    }

    #[test]
    fn test_multiraft_3node_cross_tenant_create_table_rejected_without_halting_followers() {
        use std::net::TcpListener;

        let dir = temp_dir("multiraft_3node_cross_tenant_ddl");
        let bind_port = || {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let a = l.local_addr().unwrap().to_string();
            drop(l);
            a
        };
        let addr1 = bind_port();
        let addr2 = bind_port();
        let addr3 = bind_port();

        let mut all_peers = HashMap::new();
        all_peers.insert(1u64, addr1.clone());
        all_peers.insert(2u64, addr2.clone());
        all_peers.insert(3u64, addr3.clone());

        let db1 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db1"))).unwrap());
        let db2 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db2"))).unwrap());
        let db3 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db3"))).unwrap());

        for db in [&db1, &db2, &db3] {
            for sql in [
                "CREATE ROLE tenant_a WRITE",
                "CREATE ROLE tenant_b WRITE",
                "GRANT WRITE ON * TO tenant_a",
                "GRANT WRITE ON * TO tenant_b",
                "CREATE POLICY pol_a ON spans FOR tenant_a USING (tenant_id = 'a')",
                "CREATE POLICY pol_b ON spans FOR tenant_b USING (tenant_id = 'b')",
            ] {
                db.query(sql).unwrap();
            }
        }

        let n1 = MultiRaftClusterNode::spawn(MultiRaftNodeConfig::new(1, &addr1, dir.join("n1"))).unwrap();
        let n2 = MultiRaftClusterNode::spawn(MultiRaftNodeConfig::new(2, &addr2, dir.join("n2"))).unwrap();
        let n3 = MultiRaftClusterNode::spawn(MultiRaftNodeConfig::new(3, &addr3, dir.join("n3"))).unwrap();

        let mk_peers = |me: u64| {
            let mut p = all_peers.clone();
            p.remove(&me);
            p
        };
        let g1 = n1.add_shard(0, mk_peers(1), db1.clone(), None).unwrap();
        let g2 = n2.add_shard(0, mk_peers(2), db2.clone(), None).unwrap();
        let g3 = n3.add_shard(0, mk_peers(3), db3.clone(), None).unwrap();

        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if [g1.status().unwrap().role, g2.status().unwrap().role, g3.status().unwrap().role]
                .contains(&RaftRole::Leader)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let mut replicas = HashMap::new();
        replicas.insert(
            0u32,
            vec![
                ShardReplicaEndpoint::new(1, 0, &addr1, &addr1),
                ShardReplicaEndpoint::new(2, 0, &addr2, &addr2),
                ShardReplicaEndpoint::new(3, 0, &addr3, &addr3),
            ],
        );
        let router = ShardLeaderRouter::with_replicas(replicas, None, "");

        // 1. Tenant A creates table `t_owned` across all 3 replicas.
        let r_create = router
            .propose_ddl_quorum(
                0,
                "CREATE TABLE t_owned (id Int64) ENGINE=MergeTree ORDER BY id".into(),
                Some("tenant_a".into()),
                Duration::from_secs(5),
            )
            .expect("tenant_a CREATE TABLE must commit on 3-node shard");
        let wait_all = |target_idx: u64| {
            let dl = Instant::now() + Duration::from_secs(5);
            while Instant::now() < dl {
                if g1.last_applied_index() >= target_idx
                    && g2.last_applied_index() >= target_idx
                    && g3.last_applied_index() >= target_idx
                {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            panic!(
                "all 3 replicas did not apply index {target_idx}: ({}, {}, {})",
                g1.last_applied_index(),
                g2.last_applied_index(),
                g3.last_applied_index()
            );
        };
        wait_all(r_create.index);

        let leader_group = [&g1, &g2, &g3]
            .into_iter()
            .find(|g| g.status().unwrap().role == RaftRole::Leader)
            .unwrap();
        let log_len_before = leader_group.status().unwrap().log_len;

        // 2. Tenant B attempting CREATE TABLE IF NOT EXISTS t_owned and CREATE TABLE t_owned
        // MUST receive PermissionDenied at leader propose time without appending to the Raft log
        // or halting any follower.
        for ddl in [
            "CREATE TABLE IF NOT EXISTS t_owned (id Int64) ENGINE=MergeTree ORDER BY id",
            "CREATE TABLE t_owned (id Int64) ENGINE=MergeTree ORDER BY id",
        ] {
            let err = router
                .propose_ddl_quorum(0, ddl.into(), Some("tenant_b".into()), Duration::from_secs(5))
                .expect_err("cross-tenant CREATE over tenant_a table must fail with PermissionDenied");
            assert!(matches!(err, DbError::PermissionDenied(_)), "{ddl}: got {err:?}");
        }
        // Admin CREATE TABLE IF NOT EXISTS over role-owned table must also be rejected cleanly.
        let admin_err = router
            .propose_ddl_quorum(
                0,
                "CREATE TABLE IF NOT EXISTS t_owned (id Int64) ENGINE=MergeTree ORDER BY id".into(),
                None,
                Duration::from_secs(5),
            )
            .expect_err("admin CREATE IF NOT EXISTS over role-owned table must fail");
        assert!(matches!(admin_err, DbError::PermissionDenied(_)), "got {admin_err:?}");

        assert_eq!(
            leader_group.status().unwrap().log_len,
            log_len_before,
            "rejected ownership-conflict DDL must not enter the Raft log"
        );

        // 3. Subsequent write commits and applies on all 3 nodes with zero apply halts.
        let follow_span = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "post_cross_tenant_ddl_ok".into(),
            ..Span::default()
        };
        let r_span = router
            .propose_span_batch_quorum(0, vec![follow_span.clone()], Duration::from_secs(5))
            .expect("normal write after rejected cross-tenant DDL must succeed");
        wait_all(r_span.index);
        for (i, db) in [&db1, &db2, &db3].iter().enumerate() {
            assert!(
                !db.is_multi_raft_apply_halted(),
                "node {} must not be apply-halted",
                i + 1
            );
            assert!(
                !db.get_trace_spans(&follow_span.trace_id).unwrap().is_empty(),
                "node {} must apply subsequent span",
                i + 1
            );
        }

        // 4. Defense-in-depth at apply time: even if a cross-tenant ExecuteDdl entry was already
        // committed in the Raft log, a follower applying it MUST advance without halting.
        let solo_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("solo_db"))).unwrap());
        for sql in [
            "CREATE ROLE tenant_a WRITE",
            "CREATE ROLE tenant_b WRITE",
            "GRANT WRITE ON * TO tenant_a",
            "GRANT WRITE ON * TO tenant_b",
            "CREATE POLICY pol_a ON spans FOR tenant_a USING (tenant_id = 'a')",
            "CREATE POLICY pol_b ON spans FOR tenant_b USING (tenant_id = 'b')",
        ] {
            solo_db.query(sql).unwrap();
        }
        solo_db
            .query_as_role(
                "CREATE TABLE t_owned (id Int64) ENGINE=MergeTree ORDER BY id",
                Some("tenant_a"),
            )
            .unwrap();
        let mut solo_peers = HashMap::new();
        solo_peers.insert(1u64, "127.0.0.1:19951".to_string());
        let solo_follower = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            2,
            "127.0.0.1:0",
            solo_peers,
            dir.join("solo_raft"),
            solo_db.clone(),
        ))
        .unwrap();
        let ae = AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![RaftLogEntry {
                index: 1,
                term: 1,
                command: MultiRaftCmd::execute_ddl(
                    1,
                    "CREATE TABLE IF NOT EXISTS t_owned (id Int64) ENGINE=MergeTree ORDER BY id"
                        .into(),
                    Some("tenant_b".into()),
                )
                .to_bytes(),
            }],
            leader_commit: 1,
        };
        let (resp, should_apply) = solo_follower.handle_append_entries_deferred(&ae).unwrap();
        assert!(resp.success && should_apply);
        solo_follower
            .apply_committed()
            .expect("deterministic ownership conflict on replay must not halt follower");
        assert_eq!(solo_follower.last_applied_index(), 1);
        assert!(!solo_db.is_multi_raft_apply_halted());

        drop(solo_follower);
        drop(solo_db);
        n1.stop();
        n2.stop();
        n3.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_unnamed_promote_pending_and_apply_time_dataset_conflict() {
        let dir = temp_dir("dataset_unnamed_promote_conflict");
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());
        let group = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            HashMap::new(),
            dir.join("raft"),
            db.clone(),
        ))
        .unwrap();
        let _ = group.trigger_election().unwrap();

        let mk_post = |path: &str, body: &str| MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: path.into(),
            query: String::new(),
            body_b64: base64_encode(body.as_bytes()),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: None,
        };

        // 1. Propose an unnamed promote (`{"trace_ids":[]}` -> defaults to "golden" v1) and,
        //    BEFORE apply runs, propose a no-version POST for "golden". The leader MUST allocate
        //    v2 (accounting for the pending unnamed promote) so v1 is never overwritten!
        let (idx1, _, _) = group
            .propose_cmd_local(mk_post("/api/v1/datasets/promote", r#"{"trace_ids":[]}"#), None)
            .unwrap()
            .unwrap();
        let (idx2, _, _) = group
            .propose_cmd_local(
                mk_post(
                    "/api/v1/datasets",
                    r#"{"name":"golden","items":[{"item_id":"d2"}]}"#,
                ),
                None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(idx2, idx1 + 1);
        group.apply_committed().unwrap();

        let v1 = db
            .get_dataset("golden", Some(1))
            .unwrap()
            .expect("promoted golden v1 must survive");
        assert!(v1.items.is_empty(), "promoted v1 must not be overwritten");
        let v2 = db
            .get_dataset("golden", Some(2))
            .unwrap()
            .expect("subsequent POST must land at golden v2");
        assert_eq!(v2.items.len(), 1);
        assert_eq!(v2.items[0].item_id, "d2");

        // 2. Apply-time strict conflict guard: a normalized entry carrying
        //    `_tdb_raft_strict_version: true` targeting existing v2 MUST return Conflict (409)
        //    at apply time instead of silently overwriting v2.
        let strict_dup = MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 1,
            method: "POST".into(),
            path: "/api/v1/datasets".into(),
            query: String::new(),
            body_b64: base64_encode(
                br#"{"name":"golden","version":2,"_tdb_raft_strict_version":true,"items":[{"item_id":"evil"}]}"#,
            ),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: Some(ReplicatedPrincipal {
                actor: "admin".into(),
                resolved_role: None,
                is_admin: true,
                is_superuser: true,
                can_write: true,
                tenant_scopes: Vec::new(),
                unscoped_single_tenant: false,
                auth_method: "api_key".into(),
            }),
        };
        let dup_idx = {
            let mut rt = group.runtime.lock().unwrap();
            rt.node.propose(strict_dup.to_bytes()).unwrap()
        };
        group.apply_committed().unwrap();
        let dup_status = {
            let rt = group.runtime.lock().unwrap();
            rt.applied_http_responses.get(&dup_idx).map(|(st, _)| *st)
        };
        assert_eq!(dup_status, Some(409), "strict duplicate must return HTTP 409 at apply time");
        let v2_after = db.get_dataset("golden", Some(2)).unwrap().unwrap();
        assert_eq!(v2_after.items[0].item_id, "d2", "v2 must remain immutable");

        drop(group);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-312: the leader's pending-entry scan counts only `PROMOTE ... TO DATASET` statements
    /// for the dataset being written, and ignores a `;` or `PROMOTE` text inside a string literal.
    #[test]
    fn tra312_count_sql_promotes_for_dataset_counts_only_target_promotes() {
        for (sql, expected) in [
            ("PROMOTE TO DATASET 'golden'", 1),
            ("PROMOTE DATASET golden FROM TRACES WHERE model = 'm1'", 1),
            ("PROMOTE TO DATASET 'golden'; PROMOTE TO DATASET golden;", 2),
            ("PROMOTE TO DATASET 'other'; PROMOTE TO DATASET 'golden_v2'", 0),
            ("SELECT 'PROMOTE TO DATASET golden; x'", 0),
            (
                "CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id; PROMOTE TO DATASET 'golden'",
                1,
            ),
            ("SELECT 1", 0),
            ("", 0),
        ] {
            assert_eq!(
                count_sql_promotes_for_dataset(sql, "golden"),
                expected,
                "`{sql}`"
            );
        }
    }

    /// TRA-312: on a 3-node shard leader, SQL `PROMOTE TO DATASET` entries that are still
    /// unapplied (a replicated `ExecuteDdl`, a migration record, `POST /api/v1/query` and
    /// `POST /?query=`) each reserve the next dataset version before a no-version
    /// `POST /api/v1/datasets` is allocated. The POST lands at vN+2 behind a pending promote
    /// instead of reusing vN+1, and an explicit version a pending promote will write is refused
    /// with `Conflict` before it enters the log.
    #[test]
    fn tra312_pending_sql_promotes_reserve_versions_before_dataset_post() {
        use crate::codec::base64::{base64_decode, base64_encode};
        let admin_token = "tra312-sql-promote-admin";
        let (dir, db, group) = elected_leader_with_admin_key("tra312_sql_promote", admin_token);
        let commit_through = |idx: u64, term: u64| {
            let mut rt = group.runtime.lock().unwrap();
            rt.node
                .handle_append_response(
                    2,
                    &AppendEntriesResp {
                        term,
                        success: true,
                        match_index: idx,
                    },
                )
                .unwrap();
            assert!(rt.node.commit_index >= idx);
        };
        let applied_status = |idx: u64| {
            let rt = group.runtime.lock().unwrap();
            rt.applied_http_responses.get(&idx).map(|(st, _)| *st)
        };
        // Append an entry to the leader log as another proposer would, without applying it.
        let append_pending = |cmd: MultiRaftCmd| {
            let mut rt = group.runtime.lock().unwrap();
            rt.node.propose(cmd.to_bytes()).unwrap()
        };
        let pending_http = |path: &str, query: &str, body: &str| MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: path.into(),
            query: query.into(),
            body_b64: base64_encode(body.as_bytes()),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: None,
        };
        let logged_dataset_body = |idx: u64| -> JsonValue {
            let cmd = {
                let rt = group.runtime.lock().unwrap();
                let entry = rt
                    .node
                    .log
                    .iter()
                    .find(|e| e.index == idx)
                    .expect("dataset POST entry in the leader log");
                MultiRaftCmd::from_bytes(&entry.command).unwrap()
            };
            let MultiRaftCmd::ApplyLocalHttpWrite { body_b64, .. } = cmd else {
                panic!("dataset POST must be logged as ApplyLocalHttpWrite");
            };
            let raw = base64_decode(&body_b64).unwrap();
            json::parse(std::str::from_utf8(&raw).unwrap()).unwrap()
        };
        let post_golden = |body: &str| {
            group.propose_cmd_local(
                admin_http_post(admin_token, "/api/v1/datasets", body),
                None,
            )
        };

        // golden v1 = [a], written through the log.
        let (seed_idx, term, _) = post_golden(r#"{"name":"golden","items":[{"item_id":"a"}]}"#)
            .unwrap()
            .unwrap();
        commit_through(seed_idx, term);
        group.apply_committed().unwrap();
        assert_eq!(applied_status(seed_idx), Some(201));

        // 1. A replicated SQL promote of golden is pending when the no-version POST arrives.
        //    The promote will write v2 at apply, so the POST must be logged as v3 (parent 2).
        let promote_idx = append_pending(MultiRaftCmd::execute_ddl(
            term,
            "PROMOTE TO DATASET 'golden'".into(),
            None,
        ));
        let (post_idx, post_term, _) =
            post_golden(r#"{"name":"golden","items":[{"item_id":"d"}]}"#)
                .unwrap()
                .unwrap();
        assert_eq!(post_idx, promote_idx + 1);
        assert_eq!(
            group.last_applied_index(),
            seed_idx,
            "the promote must still be unapplied when the leader allocates the POST version"
        );
        let logged = logged_dataset_body(post_idx);
        assert_eq!(logged.get("version").and_then(JsonValue::as_u64), Some(3));
        assert_eq!(logged.get("parent_version").and_then(JsonValue::as_u64), Some(2));
        assert_eq!(
            logged.get("_tdb_raft_strict_version").and_then(JsonValue::as_bool),
            Some(true)
        );
        commit_through(post_idx, post_term);
        group.apply_committed().unwrap();
        assert_eq!(
            applied_status(post_idx),
            Some(201),
            "the POST must land at v3, not conflict with the promoted v2"
        );
        let v1 = db.get_dataset("golden", Some(1)).unwrap().expect("golden v1");
        let v1_ids: Vec<&str> = v1.items.iter().map(|i| i.item_id.as_str()).collect();
        assert_eq!(v1_ids, ["a"], "v1 must be unchanged");
        let v2 = db
            .get_dataset("golden", Some(2))
            .unwrap()
            .expect("the SQL promote must write golden v2");
        assert_eq!(v2.parent_version, Some(1));
        assert!(
            v2.items.iter().all(|i| i.item_id != "d"),
            "the promoted v2 must not be replaced by the POST"
        );
        let v3 = db
            .get_dataset("golden", Some(3))
            .unwrap()
            .expect("the POST must land at golden v3");
        assert_eq!(v3.parent_version, Some(2));
        let v3_ids: Vec<&str> = v3.items.iter().map(|i| i.item_id.as_str()).collect();
        assert_eq!(v3_ids, ["d"]);

        // 2. Golden is at v3. Four pending entries each promote golden once: two migration
        //    records (`statements` and `sql`), a `POST /api/v1/query` and a `POST /?query=`.
        //    Promotes of other datasets do not count. They reserve v4..=v7.
        append_pending(pending_http(
            "/api/v1/admin/migrations/record",
            "",
            r#"{"statements":["PROMOTE TO DATASET 'golden'","PROMOTE TO DATASET 'other'"]}"#,
        ));
        append_pending(pending_http(
            "/api/v1/admin/migrations/record",
            "",
            r#"{"sql":"PROMOTE TO DATASET golden FROM TRACES WHERE model = 'none'"}"#,
        ));
        append_pending(pending_http(
            "/api/v1/query",
            "",
            r#"{"query":"PROMOTE TO DATASET 'golden'"}"#,
        ));
        append_pending(pending_http("/", "query=PROMOTE+TO+DATASET+golden", ""));
        let err = post_golden(r#"{"name":"golden","version":5,"items":[{"item_id":"z"}]}"#)
            .unwrap_err();
        assert!(
            matches!(err, DbError::Conflict(_)),
            "an explicit version a pending promote will write must be refused, got {err:?}"
        );
        let (late_idx, _, _) = post_golden(r#"{"name":"golden","items":[{"item_id":"e"}]}"#)
            .unwrap()
            .unwrap();
        let logged = logged_dataset_body(late_idx);
        assert_eq!(logged.get("version").and_then(JsonValue::as_u64), Some(8));
        assert_eq!(logged.get("parent_version").and_then(JsonValue::as_u64), Some(7));

        drop(group);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_apply_classifier_parse_echo_rbac_halt_multishard_readyz_and_repair() {
        // 1. Trigger-phrase echo in a deterministic 400 parse error MUST NOT halt apply.
        let r_echo_hdr = HttpResponse::error_json(
            400,
            "Query parse error: unexpected token 'storage error: x' near 'DROP'",
        )
        .with_header("X-TrajectDB-Error-Class", "deterministic_client");
        assert!(
            classify_local_http_write_response(
                "POST",
                "/api/v1/query",
                &r_echo_hdr,
                (true, true, true),
                false,
            )
            .is_ok(),
            "deterministic_client header must take precedence over body substring scan"
        );
        let r_ch_parse = HttpResponse::error_json(
            400,
            "Code: 62. DB::Exception: syntax error near 'storage error: x'",
        );
        assert!(
            classify_local_http_write_response(
                "POST",
                "/",
                &r_ch_parse,
                (true, true, true),
                false,
            )
            .is_ok(),
            "ClickHouse parse error echoing trigger text must not halt apply"
        );

        // 2. RBAC divergence on a follower (leader principal had can_write=true, follower returned
        //    403 lacking write/purge privileges) MUST halt follower apply, NEVER silently skip.
        let r_rbac_403 = HttpResponse::error_json(403, "forbidden: role lacks trace purge privileges");
        assert!(
            classify_local_http_write_response(
                "DELETE",
                "/api/v1/traces/abc",
                &r_rbac_403,
                (true, false, false),
                false,
            )
            .is_err(),
            "RBAC-derived 403 when replicated principal has can_write=true must halt follower"
        );

        // 3. Two shard groups sharing one TrajectDb: when shard 0 halts and shard 1 applies
        //    cleanly, db.is_multi_raft_apply_halted() MUST stay true, AND repeated apply passes
        //    on shard 0 must not keep incrementing apply_error_count.
        let dir = temp_dir("multishard_readyz_halt");
        let shared_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("shared_db"))).unwrap());
        let mut peers = HashMap::new();
        peers.insert(1u64, "127.0.0.1:19981".to_string());
        let g0 = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            2,
            "127.0.0.1:0",
            peers.clone(),
            dir.join("raft"),
            shared_db.clone(),
        ))
        .unwrap();
        let g1 = ShardRaftGroup::open(ShardRaftConfig::new(
            1,
            2,
            "127.0.0.1:0",
            peers,
            dir.join("raft"),
            shared_db.clone(),
        ))
        .unwrap();

        let admin_rp = ReplicatedPrincipal {
            actor: "admin".into(),
            resolved_role: None,
            is_admin: true,
            is_superuser: true,
            can_write: true,
            tenant_scopes: Vec::new(),
            unscoped_single_tenant: false,
            auth_method: "api_key".into(),
        };
        let bad_cmd = MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 1,
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            body_b64: base64_encode(br#"{"query":"DELETE FROM missing_tbl_s0 WHERE id = 1"}"#),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: Some(admin_rp),
        };
        let ae0 = AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![RaftLogEntry {
                index: 1,
                term: 1,
                command: bad_cmd.to_bytes(),
            }],
            leader_commit: 1,
        };
        let _ = g0.handle_append_entries_deferred(&ae0).unwrap();
        assert!(g0.apply_committed().is_err());
        let err_count_1 = g0.status().unwrap().apply_error_count;
        assert!(g0.apply_committed().is_err());
        assert_eq!(
            g0.status().unwrap().apply_error_count,
            err_count_1,
            "repeated retry passes at the same halted index must not spam apply_error_count"
        );
        assert!(shared_db.is_multi_raft_apply_halted());

        // Shard 1 clean apply pass MUST NOT clear shared_db's halted flag while shard 0 is halted!
        let ae1 = AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![RaftLogEntry {
                index: 1,
                term: 1,
                command: MultiRaftCmd::Noop.to_bytes(),
            }],
            leader_commit: 1,
        };
        let _ = g1.handle_append_entries_deferred(&ae1).unwrap();
        g1.apply_committed().unwrap();
        assert!(
            shared_db.is_multi_raft_apply_halted(),
            "clean apply on shard 1 must not clear halted flag while shard 0 is halted"
        );

        // 4. Snapshot repair at last_included_index == commit_index clears halt on shard 0.
        let repair_chunk = SnapshotStreamChunk {
            snapshot_format_version: 2,
            shard_id: 0,
            chunk_seq: 0,
            total_chunks: 1,
            applied_index: 1,
            fencing_term: 1,
            fencing_leader_id: 1,
            spans: Vec::new(),
            scores: Vec::new(),
            custom_tables_json: None,
            custom_tables_chunk_json: None,
            keyed_tables_json: None,
            builtin_schema_extensions_json: None,
            databases_json: None,
            mv_catalog_json: None,
            dictionaries_json: None,
        };
        let repair_req = InstallSnapshotReq {
            term: 1,
            leader_id: 1,
            last_included_index: 1,
            last_included_term: 1,
            data: repair_chunk.to_bytes(),
        };
        assert!(
            g0.handle_install_snapshot_chunk(&repair_req, 0, 1, true)
                .unwrap()
                .success
        );
        assert_eq!(g0.last_applied_index(), 1);
        assert!(
            !shared_db.is_multi_raft_apply_halted(),
            "snapshot repair must clear halted flag once shard 0 recovers"
        );

        drop(g0);
        drop(g1);
        drop(shared_db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_rewrite_volatile_sql_calls_preserves_ddl_defaults_and_materializes_dml() {
        let ddl = "CREATE TABLE ev (id String DEFAULT generateUUIDv4(), ts DateTime64(3) DEFAULT now64(3)) ENGINE=MergeTree ORDER BY id";
        assert_eq!(rewrite_volatile_sql_calls(ddl), ddl);

        let ins = "INSERT INTO ev VALUES (lower(hex(generateUUIDv4())), now('UTC'), now() - INTERVAL 1 HOUR, 'now()')";
        let rw_ins = rewrite_volatile_sql_calls(ins);
        assert!(!rw_ins.contains("generateUUIDv4()"), "got {rw_ins}");
        assert!(!rw_ins.contains("now('UTC')"), "got {rw_ins}");
        assert!(!rw_ins.contains("now() -"), "got {rw_ins}");
        assert!(rw_ins.contains("'now()'"), "quoted literal must remain untouched: {rw_ins}");

        let alt = "ALTER TABLE ev UPDATE ts = now(), id = generateUUIDv4() WHERE k = 1";
        let rw_alt = rewrite_volatile_sql_calls(alt);
        assert!(!rw_alt.contains("now()"), "got {rw_alt}");
        assert!(!rw_alt.contains("generateUUIDv4()"), "got {rw_alt}");
    }

    /// TRA-65: a leader superseded by an external fence too wide to become a Raft term still
    /// retires on its next proposal. Its own term, log and metadata stay as they were, and the
    /// wider fence is kept, not narrowed.
    #[test]
    fn tra65_superseded_leader_retires_without_narrowing_external_fence() {
        let dir = temp_dir("tra65_superseded_leader");
        let group = purge_test_group(&dir).unwrap();
        group.trigger_election().unwrap();
        let before = group.status().unwrap();
        assert_eq!(before.role, RaftRole::Leader);
        let metadata = group.persist_dir.join("raft_meta.state");
        let saved = fs::read(&metadata).unwrap();
        group
            .fencing_guard()
            .observe_leader(7, u64::MAX, 9, 1)
            .unwrap();
        let res = group.propose_cmd_local(MultiRaftCmd::Noop, None);
        assert!(!matches!(res, Ok(Ok(_))), "{res:?}");
        let after = group.status().unwrap();
        assert_eq!(after.role, RaftRole::Follower);
        assert_eq!(after.current_term, before.current_term);
        assert_eq!(after.log_len, before.log_len);
        assert_eq!(fs::read(&metadata).unwrap(), saved);
        assert_eq!(group.fencing_guard().highest_term(7), u64::MAX);
        drop(group);
        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-65: a caller with a stale fencing token is refused without retiring a current leader,
    /// but a leader whose own term has been superseded steps down on that refusal.
    #[test]
    fn tra65_explicit_stale_caller_does_not_retire_a_current_leader() {
        let dir = temp_dir("tra65_stale_caller");
        let group = purge_test_group(&dir).unwrap();
        group.trigger_election().unwrap();
        let before = group.status().unwrap();
        assert!(group.propose_cmd_local(MultiRaftCmd::Noop, Some(0)).is_err());
        assert_eq!(group.status().unwrap().role, RaftRole::Leader);
        group
            .fencing_guard()
            .observe_leader(7, u64::MAX, 9, 1)
            .unwrap();
        assert!(group
            .propose_cmd_local(MultiRaftCmd::Noop, Some(before.current_term))
            .is_err());
        let after = group.status().unwrap();
        assert_eq!(after.role, RaftRole::Follower);
        assert_eq!(after.current_term, before.current_term);
        assert_eq!(after.log_len, before.log_len);
        drop(group);
        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-65: a committed `EpochFence` is written to `raft_meta.state` before its applied index.
    /// When that write fails, `applied_index.state` does not move and the entry applies again
    /// on the next pass.
    #[test]
    fn tra65_failed_fence_metadata_write_leaves_apply_pending() {
        let dir = temp_dir("tra65_fence_pending");
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());
        let open = || {
            ShardRaftGroup::open(ShardRaftConfig::new(
                7,
                1,
                "127.0.0.1:0",
                HashMap::new(),
                dir.clone(),
                db.clone(),
            ))
            .unwrap()
        };
        let group = open();
        group.trigger_election().unwrap();
        let before = group.status().unwrap();
        let metadata = group.persist_dir.join("raft_meta.state");
        let watermark = group.persist_dir.join("applied_index.state");
        let original = (fs::read(&metadata).unwrap(), fs::read(&watermark).unwrap());
        // A directory where the staging file goes makes the term write fail before its rename.
        let staging = group.persist_dir.join("raft_meta.tmp");
        fs::create_dir(&staging).unwrap();
        let cmd = MultiRaftCmd::EpochFence {
            new_term: before.current_term + 1,
        };
        let res = group.propose_cmd_local(cmd, None);
        assert!(matches!(res, Err(DbError::Io(_))), "{res:?}");
        let after = group.status().unwrap();
        assert_eq!(after.role, RaftRole::Follower);
        assert_eq!(after.current_term, before.current_term);
        assert_eq!(after.commit_index, before.commit_index + 1);
        assert_eq!(after.last_applied, before.last_applied);
        assert_eq!(
            (fs::read(&metadata).unwrap(), fs::read(&watermark).unwrap()),
            original
        );

        fs::remove_dir(&staging).unwrap();
        group.apply_committed().unwrap();
        drop(group);
        let reopened = open();
        let restored = reopened.status().unwrap();
        assert_eq!(restored.last_applied, after.commit_index);
        assert_eq!(restored.current_term, before.current_term + 1);
        drop(reopened);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-65: a node whose term range is exhausted gives up its campaign instead of opening a
    /// pre-vote round for a term it can never use.
    #[test]
    fn tra65_pre_vote_exhaustion_cancels_campaign() {
        let dir = temp_dir("tra65_pre_vote_exhausted");
        let group = purge_test_group(&dir).unwrap();
        {
            let mut rt = group.runtime.lock().unwrap();
            rt.start_pre_vote(200, 7);
            assert!(rt.pre_vote_active);
            assert_eq!(rt.pre_vote_term, rt.node.current_term + 1);
            rt.node.current_term = MAX_RAFT_TERM;
            rt.node.role = RaftRole::Candidate;
            rt.start_pre_vote(200, 7);
            assert!(!rt.pre_vote_active);
            assert_eq!(rt.node.role, RaftRole::Follower);
            assert_eq!(rt.node.current_term, MAX_RAFT_TERM);
            assert!(rt.pre_votes_granted.is_empty());
        }
        drop(group);
        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-65: a new leader that cannot append its current-term no-op steps down instead of
    /// leading without it, and wins normally once the log is writable again.
    #[test]
    fn tra65_leader_without_noop_barrier_steps_down() {
        let dir = temp_dir("tra65_noop_barrier");
        let group = purge_test_group(&dir).unwrap();
        // A directory in place of the log file makes the no-op append fail.
        let log_path = group.persist_dir.join("raft_log.bin");
        fs::create_dir(&log_path).unwrap();
        assert!(group.trigger_election().is_err());
        let st = group.status().unwrap();
        assert_eq!(st.role, RaftRole::Follower);
        assert_eq!(st.leader_id, None);
        assert_eq!(st.log_len, 0);
        assert!(!group.wait_leader_state_machine_caught_up(Duration::from_millis(10)));

        fs::remove_dir(&log_path).unwrap();
        group.trigger_election().unwrap();
        let st = group.status().unwrap();
        assert_eq!(st.role, RaftRole::Leader);
        assert_eq!(st.log_len, 1);
        assert!(group.wait_leader_state_machine_caught_up(Duration::from_secs(2)));
        drop(group);
        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-65: a committed fence is durable before its applied watermark. A failed fence write
    /// leaves the term, the watermark and `last_applied` unchanged, names the fence and a later
    /// halted entry in `last_apply_error`, and is counted once across retries. Once storage is
    /// writable again, the next pass writes the fenced term and then the watermark.
    #[test]
    fn tra65_fence_write_failure_keeps_batch_pending_and_visible() -> Result<()> {
        let dir = temp_dir("tra65_fence_write");
        let group = purge_test_group(&dir)?;
        group.trigger_election()?;
        let original = group.status()?;
        let fence_term = original.current_term + 1;
        let index = {
            let mut rt = group.runtime.lock().unwrap();
            let fence = MultiRaftCmd::EpochFence {
                new_term: fence_term,
            };
            let index = rt.node.propose(fence.to_bytes())?;
            rt.node.propose(b"invalid".to_vec())?;
            index
        };
        // Make publication of the fenced term fail before the rename on this disposable store.
        let staging = group.persist_dir.join("raft_meta.tmp");
        fs::create_dir(&staging)?;
        for pass in 0..2 {
            let res = group.apply_committed();
            assert!(matches!(res, Err(DbError::Io(_))), "pass {pass}: {res:?}");
            let status = group.status()?;
            assert_eq!(status.last_applied, original.last_applied, "pass {pass}");
            assert_eq!(
                status.current_term, original.current_term,
                "pass {pass}: a failed fence write must not adopt the term in memory"
            );
            assert_eq!(
                status.apply_error_count,
                original.apply_error_count + 1,
                "pass {pass}: retries at the same watermark are counted once"
            );
            let error = status.last_apply_error.unwrap_or_default();
            assert!(
                error.contains(&format!("index={index} fence term={fence_term}"))
                    && error.contains("I/O error"),
                "pass {pass}: {error}"
            );
            assert!(
                error.contains(&format!("halted at index={}", index + 1)),
                "pass {pass}: {error}"
            );
            if pass == 0 {
                // An election while the fenced term is unwritten must not adopt a newer term in
                // memory either, or the next pass would take the fence as already durable.
                assert!(group.trigger_election().is_err());
            }
        }
        fs::remove_dir(&staging)?;
        assert!(
            group.apply_committed().is_err(),
            "the undecodable entry still halts apply"
        );
        assert_eq!(group.last_applied_index(), index);
        assert_eq!(group.status()?.current_term, fence_term);
        let meta = fs::read_to_string(group.persist_dir.join("raft_meta.state"))?;
        assert!(meta.starts_with(&format!("term={fence_term}\n")), "{meta}");
        drop(group);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// TRA-65: a failed applied-watermark write is reported in `last_apply_error` until a later
    /// pass writes the watermark.
    #[test]
    fn tra65_watermark_write_failure_is_visible_until_recovery() -> Result<()> {
        let dir = temp_dir("tra65_watermark_write");
        let group = purge_test_group(&dir)?;
        group.trigger_election()?;
        let before = group.status()?;
        // `applied_index.state` is published through `applied_index.tmp`.
        let staging = group.persist_dir.join("applied_index.tmp");
        fs::create_dir(&staging)?;
        assert!(group.propose_cmd_local(MultiRaftCmd::Noop, None).is_err());
        let after = group.status()?;
        assert_eq!(after.last_applied, before.last_applied);
        assert_eq!(after.apply_error_count, before.apply_error_count + 1);
        let error = after.last_apply_error.unwrap_or_default();
        assert!(
            error.contains(&format!("index={} applied watermark", before.commit_index + 1)),
            "{error}"
        );
        fs::remove_dir(&staging)?;
        group.apply_committed()?;
        let recovered = group.status()?;
        assert!(
            recovered.last_apply_error.is_none(),
            "{:?}",
            recovered.last_apply_error
        );
        assert_eq!(recovered.last_applied, before.last_applied + 1);
        drop(group);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// TRA-65: a fence committed in the same batch can retire the leader before the batch's
    /// watermark is published. `wait_for_commit` reports such an entry as committed but not yet
    /// applied, never as lost to a step-down, and returns its receipt once it applies.
    #[test]
    fn tra65_committed_wait_survives_fence_stepdown() -> Result<()> {
        let dir = temp_dir("tra65_committed_wait");
        let group = purge_test_group(&dir)?;
        group.trigger_election()?;
        let (index, term) = {
            let mut rt = group.runtime.lock().unwrap();
            let term = rt.node.current_term;
            let index = rt.node.propose(MultiRaftCmd::Noop.to_bytes())?;
            let fence = MultiRaftCmd::EpochFence { new_term: term + 1 };
            assert_eq!(rt.node.propose(fence.to_bytes())?, index + 1);
            // Model the interval between durable fence adoption and the batch's watermark.
            rt.node.observe_higher_term(term + 1)?;
            (index, term)
        };
        let first = group.wait_for_commit(index, term, 0, Duration::ZERO);
        assert!(
            matches!(first, Err(DbError::Timeout(ref m)) if m.contains("committed but not yet applied")),
            "{first:?}"
        );
        group.apply_committed()?;
        for i in [index, index + 1] {
            assert_eq!(group.wait_for_commit(i, term, 0, Duration::ZERO)?.index, i);
        }
        let uncommitted = group.wait_for_commit(index + 2, term, 0, Duration::ZERO);
        assert!(
            matches!(uncommitted, Err(DbError::Storage(_))),
            "{uncommitted:?}"
        );
        drop(group);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
