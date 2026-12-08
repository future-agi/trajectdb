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
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::cluster::raft::{
    raft_snapshot_aad, AppendEntriesReq, AppendEntriesResp, InstallSnapshotReq,
    InstallSnapshotResp, RaftLogEntry, RaftNode, RaftRole, RequestVoteReq, RequestVoteResp,
};
use crate::codec::base64::{base64_decode, base64_encode};
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{is_aead_envelope, KeyRing};
use crate::crypto::tls::{MaybeTlsStream, TlsClientConfig, TlsServerConfig};
use crate::engine::TrajectDb;
use crate::error::{DbError, Result};
use crate::model::eval::EvalScore;
use crate::model::ids::{now_unix_nanos, SpanId, TraceId};
use crate::model::span::{Span, SpanLwwKey};
use crate::server::http::{
    read_bounded_line, read_http_request_from_reader, write_http_response, HttpRequest,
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
/// Target uncompressed JSON byte budget per incremental streaming snapshot chunk (`2 MiB`,
/// staying well below the `4 MiB` wire chunk cap with constant memory for >512 MiB shards!).
const SNAPSHOT_STREAM_TARGET_RAW_BYTES: usize = 2 * 1024 * 1024;
/// Maximum raw bytes per chunked `InstallSnapshot` HTTP RPC (4 MiB raw -> ~5.33 MiB base64,
/// safely below `MAX_RPC_BODY_BYTES = 32 MiB` so arbitrarily large shards catch up cleanly!).
pub const DEFAULT_SNAPSHOT_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const UNHEALTHY_COOLDOWN: Duration = Duration::from_millis(500);
const STALE_FENCING_MSG: &str = "stale leader fencing token rejected";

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
        m.insert("term".into(), JsonValue::Int(self.term as i64));
        m.insert("leader_id".into(), JsonValue::Int(self.leader_id as i64));
        m.insert(
            "commit_index".into(),
            JsonValue::Int(self.commit_index as i64),
        );
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let term = v
            .get("term")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::InvalidArgument("fencing_token missing term".into()))?;
        let leader_id = v.get("leader_id").and_then(|x| x.as_u64()).unwrap_or(0);
        let commit_index = v.get("commit_index").and_then(|x| x.as_u64()).unwrap_or(0);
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
        m.insert("http_addr".into(), JsonValue::String(self.http_addr.clone()));
        m.insert("raft_addr".into(), JsonValue::String(self.raft_addr.clone()));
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
        Ok(Self {
            shard_id,
            index,
            term,
            leader_id,
            fencing_token,
            applied_spans,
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
        })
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
    let now = now_unix_nanos();
    let mut out = Vec::with_capacity(scores.len());
    for mut sc in scores {
        if sc.score_id.trim().is_empty() {
            sc.score_id = format!("sc_{}", SpanId::new_random().to_hex());
        }
        if sc.created_ns == 0 {
            sc.created_ns = now;
        }
        if sc.version_ns == 0 {
            sc.version_ns = sc.created_ns;
        }
        out.push(sc);
    }
    out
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
    },
    /// Replicate a deletion by `trace_id` and/or `user_id` across all shard replicas.
    DeleteByFilter {
        fencing_term: u64,
        trace_id: Option<String>,
        user_id: Option<String>,
    },
    /// Advance the shard's monotonic epoch fence across all replicas.
    EpochFence { new_term: u64 },
    /// Internal Raft §5.4.2 leader election no-op barrier.
    Noop,
}

impl MultiRaftCmd {
    /// Build an `IngestSpanBatch` command from a normalized slice of `Span`s.
    pub fn from_spans(fencing_term: u64, spans: &[Span]) -> Self {
        let arr = JsonValue::Array(spans.iter().map(|s| s.to_json()).collect());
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
        let arr = JsonValue::Array(scores.iter().map(|s| s.to_json()).collect());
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
        }
    }

    pub fn parse_spans_json(spans_json: &str) -> Result<Vec<Span>> {
        let v = json::parse(spans_json)?;
        let arr = v.as_array().ok_or_else(|| {
            DbError::InvalidArgument("spans_json must be a JSON array of spans".into())
        })?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(Span::from_json(item)?);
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

    pub fn fencing_term(&self) -> Option<u64> {
        match self {
            Self::IngestSpanBatch { fencing_term, .. }
            | Self::IngestScoreBatch { fencing_term, .. }
            | Self::ExecuteDdl { fencing_term, .. }
            | Self::InsertCustomRows { fencing_term, .. }
            | Self::DeleteByFilter { fencing_term, .. } => Some(*fencing_term),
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
                ..
            } => Self::InsertCustomRows {
                fencing_term: term,
                table,
                rows_json,
                caller_role,
            },
            Self::DeleteByFilter {
                trace_id, user_id, ..
            } => Self::DeleteByFilter {
                fencing_term: term,
                trace_id,
                user_id,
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
            } => {
                m.insert("op".into(), JsonValue::String("insert_custom_rows".into()));
                m.insert("fencing_term".into(), JsonValue::Int(*fencing_term as i64));
                m.insert("table".into(), JsonValue::String(table.clone()));
                m.insert("rows_json".into(), JsonValue::String(rows_json.clone()));
                if let Some(r) = caller_role {
                    m.insert("caller_role".into(), JsonValue::String(r.clone()));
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
                    .filter(|s| !s.is_empty())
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
                    .filter(|s| !s.is_empty())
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
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                Ok(Self::InsertCustomRows {
                    fencing_term,
                    table,
                    rows_json,
                    caller_role,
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
            "epoch_fence" => {
                let new_term = v
                    .get("new_term")
                    .and_then(|x| x.as_u64())
                    .ok_or_else(|| DbError::InvalidArgument("epoch_fence missing new_term".into()))?;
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

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(bytes)
            .map_err(|_| DbError::InvalidArgument("non-utf8 MultiRaftCmd".into()))?;
        let v = json::parse(s)?;
        Self::from_json(&v)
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
    pub fn validate_and_advance(
        &self,
        shard_id: u32,
        token: FencingToken,
    ) -> Result<FencingToken> {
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
}

#[allow(dead_code)]
impl ShardSnapshotPayload {
    fn to_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        m.insert("format".into(), JsonValue::String(SNAPSHOT_FORMAT_TAG.into()));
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
            JsonValue::Array(self.spans.iter().map(|s| s.to_json()).collect()),
        );
        if !self.scores.is_empty() {
            m.insert(
                "scores".into(),
                JsonValue::Array(self.scores.iter().map(|s| s.to_json()).collect()),
            );
        }
        if let Some(ref ct_json) = self.custom_tables_json {
            m.insert(
                "custom_tables_state".into(),
                JsonValue::String(ct_json.clone()),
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
        let fencing_term = v.get("fencing_term").and_then(|x| x.as_u64()).unwrap_or(0);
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
            spans.push(Span::from_json(item)?);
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
        Ok(Self {
            shard_id,
            applied_index,
            fencing_term,
            fencing_leader_id,
            spans,
            scores,
            custom_tables_json,
        })
    }
}

/// Lightweight manifest persisted inside `RaftNode::snapshot_data` for streaming Multi-Raft
/// snapshots (`SNAPSHOT_STREAM_MANIFEST_TAG`), referencing chunk files on disk so arbitrarily
/// large (>512 MiB) shards NEVER assemble a monolithic snapshot in RAM!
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
        m.insert("chunk_count".into(), JsonValue::Int(self.chunk_count as i64));
        m.insert("chunks_dir".into(), JsonValue::String(self.chunks_dir.clone()));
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

/// Self-contained <= 4 MiB streaming snapshot batch chunk applied incrementally on followers.
struct SnapshotStreamChunk {
    shard_id: u32,
    chunk_seq: usize,
    total_chunks: usize,
    applied_index: u64,
    fencing_term: u64,
    fencing_leader_id: u64,
    spans: Vec<Span>,
    scores: Vec<EvalScore>,
    custom_tables_json: Option<String>,
}

impl SnapshotStreamChunk {
    fn to_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        m.insert(
            "format".into(),
            JsonValue::String(SNAPSHOT_STREAM_CHUNK_TAG.into()),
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
            JsonValue::Array(self.spans.iter().map(|s| s.to_json()).collect()),
        );
        if !self.scores.is_empty() {
            m.insert(
                "scores".into(),
                JsonValue::Array(self.scores.iter().map(|s| s.to_json()).collect()),
            );
        }
        if let Some(ref ct_json) = self.custom_tables_json {
            m.insert(
                "custom_tables_state".into(),
                JsonValue::String(ct_json.clone()),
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
        let fencing_term = v.get("fencing_term").and_then(|x| x.as_u64()).unwrap_or(0);
        let fencing_leader_id = v
            .get("fencing_leader_id")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let mut spans = Vec::new();
        if let Some(arr) = v.get("spans").and_then(|x| x.as_array()) {
            spans.reserve(arr.len());
            for item in arr {
                spans.push(Span::from_json(item)?);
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
        Ok(Some(Self {
            shard_id,
            chunk_seq,
            total_chunks,
            applied_index,
            fencing_term,
            fencing_leader_id,
            spans,
            scores,
            custom_tables_json,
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
    fn from_deterministic_error(err: &DbError) -> Option<Self> {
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
            .wrapping_add(
                1442695040888963407 ^ self.node.node_id ^ ((shard_id as u64) << 17),
            );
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
        self.pre_vote_active = true;
        self.pre_vote_term = self.node.current_term.saturating_add(1);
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

    fn on_became_leader(&mut self) {
        self.cancel_pre_vote();
        self.became_leader_at = Instant::now();
        self.compaction_grace_until = None;
        self.peer_last_ack.clear();
        // Raft §5.4.2: immediately append a current-term no-op so prior-term entries commit cleanly!
        if let Ok(noop_idx) = self.node.propose(MultiRaftCmd::Noop.to_bytes()) {
            self.leader_noop_index = noop_idx;
        } else {
            self.leader_noop_index = u64::MAX;
        }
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

struct ApplyEntryOutcome {
    applied_count: usize,
    fence_bump: Option<u64>,
    added_traces: Vec<TraceId>,
    removed_trace: Option<TraceId>,
    apply_error: Option<AppliedEntryError>,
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
        Statement::DropTable { .. }
        | Statement::DropMaterializedView { .. }
        | Statement::DropDictionary { .. }
        | Statement::DropDatabase { .. } => {
            matches!(err, DbError::NotFound(_))
                || err_low.contains("not found")
                || err_low.contains("does not exist")
        }
        Statement::RenameTable { old_name, new_name } => {
            db.custom_tables().describe_table(&new_name).is_ok()
                && db.custom_tables().describe_table(&old_name).is_err()
        }
        Statement::AlterTable { table, actions } => {
            let table_has_col = |col: &str| -> Option<bool> {
                if let Ok(schema) = db.custom_tables().describe_table(&table) {
                    return Some(
                        schema
                            .columns
                            .iter()
                            .any(|c| c.name.eq_ignore_ascii_case(col)),
                    );
                }
                let bare = table
                    .trim()
                    .strip_prefix("default.")
                    .unwrap_or(table.trim());
                if matches!(
                    bare.to_ascii_lowercase().as_str(),
                    "spans" | "scores" | "annotations"
                ) {
                    let exts = db.builtin_table_extensions(bare);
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
    fencing_term: u64,
    fencing_leader_id: u64,
    seen_traces: HashSet<TraceId>,
    seen_span_traces: HashSet<TraceId>,
    seen_span_keys: HashSet<SpanLwwKey>,
}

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
            became_leader_at: now,
            last_leader_contact: now,
            election_deadline: now,
            jitter_nonce: seed,
        };
        rt.reset_election_deadline(cfg.election_timeout_ms, cfg.shard_id);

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
        let (snap, fencing_term) = {
            let rt = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            (rt.node.snapshot(), rt.node.current_term)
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
        })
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
        // Streaming Multi-Raft Snapshot v2 (`SNAPSHOT_STREAM_CHUNK_TAG`):
        // Each `<= 4 MiB` chunk is decoded & applied incrementally into local `TrajectDb` in
        // O(4 MiB) constant memory — completely eliminating the 512 MiB monolithic snapshot cap!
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
            let floor = self.fencing_guard.highest_term(self.shard_id);
            let eff = rt.node.current_term.max(floor);
            let ok = req.term >= eff;
            if ok {
                if req.term > rt.node.current_term {
                    let _ = rt.node.observe_higher_term(req.term);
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

        let (resp, did_install, next_owned_opt) = {
            let mut rt = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let local_floor = self.fencing_guard.highest_term(self.shard_id);
            if req.term < rt.node.current_term || req.term < local_floor {
                return Ok(InstallSnapshotResp {
                    term: rt.node.current_term.max(local_floor),
                    success: false,
                });
            }
            if req.last_included_index <= rt.node.snapshot_index
                || req.last_included_index <= rt.node.commit_index
            {
                let resp = rt.node.handle_install_snapshot(req)?;
                rt.record_leader_rpc(self.election_timeout_ms, self.shard_id);
                (resp, false, None)
            } else {
                // 3. Reconcile ONLY this shard's owned traces in local TrajectDb atomically under
                // both locks BEFORE committing Raft snapshot metadata (if DB install fails, Raft
                // state remains untouched; other shard groups sharing `self.db` are NEVER touched!).
                let next_owned = self.install_snapshot_into_db(&parsed, &rt.owned_traces)?;
                let resp = rt.node.handle_install_snapshot(req)?;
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
                    Some(next_owned)
                } else {
                    None
                };
                (resp, ok, persisted_owned)
            }
        };

        if did_install {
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
            self.record_observed_term(
                req.term.max(parsed.fencing_term),
                req.leader_id,
                req.last_included_index,
            );
            self.commit_cv.notify_all();
            drop(_apply_guard);
            // Apply any committed suffix entries after the snapshot!
            let _ = self.apply_committed();
        } else if resp.success {
            self.record_observed_term(req.term, req.leader_id, req.last_included_index);
        }
        Ok(resp)
    }

    /// Apply one incremental `<= 4 MiB` streaming snapshot chunk (`SNAPSHOT_STREAM_CHUNK_TAG`)
    /// directly into `self.db` without ever assembling a monolithic multi-hundred-MiB snapshot in RAM!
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
            let floor = self.fencing_guard.highest_term(self.shard_id);
            let eff = rt.node.current_term.max(floor);
            if req.term < eff {
                return Ok(InstallSnapshotResp {
                    term: eff,
                    success: false,
                });
            }
            if req.term > rt.node.current_term {
                let _ = rt.node.observe_higher_term(req.term);
            } else if rt.node.role != RaftRole::Follower {
                rt.node.role = RaftRole::Follower;
            }
            rt.node.leader_id = Some(req.leader_id);
            rt.record_leader_rpc(self.election_timeout_ms, self.shard_id);
            let old = req.last_included_index <= rt.node.snapshot_index
                || req.last_included_index <= rt.node.commit_index;
            if old {
                let resp = rt.node.handle_install_snapshot(req)?;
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

        let staging_dir = self.persist_dir.join("snapshot_stream_v2.incoming");
        let mut session = {
            let mut slot = self
                .pending_stream_snapshot
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if chunk.chunk_seq == 0 {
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
                    fencing_term: chunk.fencing_term,
                    fencing_leader_id: chunk.fencing_leader_id,
                    seen_traces: HashSet::new(),
                    seen_span_traces: HashSet::new(),
                    seen_span_keys: HashSet::new(),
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

        // Stage the exact received chunk bytes on disk (AEAD-encrypted at rest when `key_ring` is set!) so:
        // 1. Partial-trace deletion reconciliation can replay surviving spans in constant O(4 MiB) RAM, and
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

        // Incrementally apply this chunk's spans and scores immediately, freeing chunk memory!
        for sp in &chunk.spans {
            session.seen_traces.insert(sp.trace_id);
            session.seen_span_traces.insert(sp.trace_id);
            session.seen_span_keys.insert(sp.lww_key());
        }
        for sc in &chunk.scores {
            session.seen_traces.insert(sc.trace_id);
        }
        if !chunk.spans.is_empty() {
            self.db.ingest_spans_lww(chunk.spans)?;
        }
        if !chunk.scores.is_empty() {
            self.db.put_scores(chunk.scores)?;
        }
        if let Some(ref ct_json) = chunk.custom_tables_json {
            self.db.custom_tables().import_state_bytes(ct_json.as_bytes())?;
            self.db.bump_data_generation();
        }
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

            for tid in stale_full_traces {
                self.db.purge_trace(&tid)?;
            }
            if !partially_deleted_traces.is_empty() {
                for &tid in &partially_deleted_traces {
                    self.db.purge_trace(&tid)?;
                }
                // Replay ONLY surviving spans/scores for partially deleted traces by streaming the
                // staged chunk files one at a time (constant O(4 MiB) RAM, never monolithic!).
                for seq in 0..session.next_chunk_seq {
                    let cpath = staging_dir.join(format!("chunk_{seq:06}.bin"));
                    let raw_cbytes = fs::read(&cpath)?;
                    let cbytes = decrypt_snapshot_chunk_from_disk(
                        self.shard_id,
                        snap_applied_idx,
                        seq,
                        &raw_cbytes,
                        self.key_ring.as_ref(),
                    )?;
                    if let Some(re_chunk) =
                        SnapshotStreamChunk::try_from_bytes(&cbytes, self.shard_id)?
                    {
                        let keep_spans: Vec<Span> = re_chunk
                            .spans
                            .into_iter()
                            .filter(|sp| partially_deleted_traces.contains(&sp.trace_id))
                            .collect();
                        if !keep_spans.is_empty() {
                            self.db.ingest_spans_lww(keep_spans)?;
                        }
                        let keep_scores: Vec<EvalScore> = re_chunk
                            .scores
                            .into_iter()
                            .filter(|sc| partially_deleted_traces.contains(&sc.trace_id))
                            .collect();
                        if !keep_scores.is_empty() {
                            self.db.put_scores(keep_scores)?;
                        }
                    }
                }
            }

            // Atomically promote staged `snapshot_stream_v2.incoming/` into an immutable versioned
            // `snapshot_stream_v2/snap_<idx>_<nonce>/` dir so concurrent readers NEVER hit ENOENT!
            let final_dir = promote_snapshot_stream_dir(
                &self.persist_dir,
                &staging_dir,
                chunk.applied_index.max(req.last_included_index),
            )?;

            let manifest = SnapshotStreamManifest {
                shard_id: self.shard_id,
                applied_index: chunk.applied_index.max(req.last_included_index),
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
            let resp = rt.node.handle_install_snapshot(&compact_req)?;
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
            }
            (resp, ok, session.seen_traces)
        };

        if did_install {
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
            self.record_observed_term(
                req.term.max(session.fencing_term),
                req.leader_id,
                req.last_included_index,
            );
            self.commit_cv.notify_all();
            drop(_apply_guard);
            let _ = self.apply_committed();
        }
        Ok(resp)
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

        // Purge completely deleted traces belonging to THIS shard first, propagating any storage error!
        for tid in stale_full_traces {
            self.db.purge_trace(&tid)?;
        }
        // Purge traces with partial span deletions so only surviving spans in `snap` are re-inserted!
        for &tid in &partially_deleted_traces {
            self.db.purge_trace(&tid)?;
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
            self.db.ingest_spans_lww(to_insert)?;
        }
        // Restore shard-local eval scores (idempotent upsert by `EvalScore::lsm_key`)!
        if !snap.scores.is_empty() {
            self.db.put_scores(snap.scores.clone())?;
        }
        if let Some(ref ct_json) = snap.custom_tables_json {
            self.db.custom_tables().import_state_bytes(ct_json.as_bytes())?;
            self.db.bump_data_generation();
        }
        Ok(snap_all_traces)
    }

    /// Apply all committed Raft log entries `(persisted_applied_index + 1 ..= commit_index)`
    /// in exact log index order to the local `TrajectDb` (idempotent across restarts!).
    pub fn apply_committed(&self) -> Result<usize> {
        let apply_guard = self
            .apply_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let (entries, cur_term, leader_id) = {
            let rt = self
                .runtime
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let start = rt.persisted_applied_index.max(rt.node.snapshot_index);
            let target = rt.node.commit_index;
            let mut pending = Vec::new();
            if target > start {
                for idx in (start + 1)..=target {
                    let pos = (idx - rt.node.snapshot_index - 1) as usize;
                    if let Some(entry) = rt.node.log.get(pos) {
                        pending.push(entry.clone());
                    }
                }
            }
            (
                pending,
                rt.node.current_term,
                rt.node.leader_id.unwrap_or(self.node_id),
            )
        };

        if entries.is_empty() {
            return Ok(0);
        }

        let mut total_spans_applied = 0usize;
        let mut last_idx = 0u64;
        let mut max_effective_term = cur_term;
        let mut max_fence_bump: Option<u64> = None;
        let mut applied_pairs: Vec<(u64, u64)> = Vec::with_capacity(entries.len());
        let mut applied_errors_batch: Vec<(u64, AppliedEntryError)> = Vec::new();
        let mut added_traces: Vec<TraceId> = Vec::new();
        let mut removed_traces: Vec<TraceId> = Vec::new();

        for entry in &entries {
            let outcome = self.apply_single_entry(entry)?;
            total_spans_applied += outcome.applied_count;
            last_idx = last_idx.max(entry.index);
            max_effective_term = max_effective_term
                .max(entry.term)
                .max(outcome.fence_bump.unwrap_or(0));
            if let Some(bt) = outcome.fence_bump {
                max_fence_bump = Some(max_fence_bump.map_or(bt, |prev| prev.max(bt)));
            }
            added_traces.extend(outcome.added_traces);
            if let Some(del_tid) = outcome.removed_trace {
                removed_traces.push(del_tid);
            }
            if let Some(app_err) = outcome.apply_error {
                applied_errors_batch.push((entry.index, app_err));
            }
            applied_pairs.push((entry.index, entry.term));
        }

        if last_idx > 0 {
            let active_enc = self.key_ring.as_ref().is_some_and(|k| k.has_master_key());
            let (delta_added, delta_removed, full_owned_for_enc) = if !added_traces.is_empty()
                || !removed_traces.is_empty()
            {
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
            persist_applied_index(&self.persist_dir.join("applied_index.state"), last_idx)?;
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
                    rt.applied_errors.insert(idx, app_err);
                }
                if let Some(bump_term) = max_fence_bump
                    && bump_term > rt.node.current_term
                {
                    let _ = rt.node.observe_higher_term(bump_term);
                }
                while rt.applied_terms.len() > 8192 {
                    let Some(&oldest) = rt.applied_terms.keys().next() else {
                        break;
                    };
                    if oldest == rt.node.snapshot_index {
                        break;
                    }
                    rt.applied_terms.remove(&oldest);
                    rt.applied_errors.remove(&oldest);
                }
                while rt.applied_errors.len() > 8192 {
                    let Some(&oldest) = rt.applied_errors.keys().next() else {
                        break;
                    };
                    rt.applied_errors.remove(&oldest);
                }
            }
            self.commit_cv.notify_all();
        }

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
                    let _ = compact_snapshot_io(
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
                    );
                });
            if spawn_res.is_err() {
                self.bg_snapshot_running.store(false, Ordering::Release);
            }
        }

        Ok(total_spans_applied)
    }

    /// Apply a single committed Raft log entry.
    /// Deterministic application errors (`NotFound`, `InvalidArgument`, `PermissionDenied`,
    /// `QueryParse`, `QueryExec`, `PayloadTooLarge`, `Json`, `Codec`) across ALL `MultiRaftCmd`
    /// arms are recorded into `ApplyEntryOutcome::apply_error` so `applied_index` ALWAYS advances
    /// and a poison-pill entry can NEVER brick the shard! Only transient I/O, storage, corruption,
    /// or lock errors propagate as `Err(...)` to halt/retry apply safely.
    fn apply_single_entry(&self, entry: &RaftLogEntry) -> Result<ApplyEntryOutcome> {
        match self.apply_single_entry_inner(entry) {
            Ok(outcome) => Ok(outcome),
            Err(err) => {
                if let Some(app_err) = AppliedEntryError::from_deterministic_error(&err) {
                    Ok(ApplyEntryOutcome {
                        applied_count: 0,
                        fence_bump: None,
                        added_traces: Vec::new(),
                        removed_trace: None,
                        apply_error: Some(app_err),
                    })
                } else {
                    Err(err)
                }
            }
        }
    }

    fn apply_single_entry_inner(&self, entry: &RaftLogEntry) -> Result<ApplyEntryOutcome> {
        let cmd = MultiRaftCmd::from_bytes(&entry.command)?;
        match cmd {
            MultiRaftCmd::IngestSpanBatch { spans_json, .. } => {
                let spans = MultiRaftCmd::parse_spans_json(&spans_json)?;
                let count = spans.len();
                let tids: Vec<TraceId> = spans.iter().map(|s| s.trace_id).collect();
                if !spans.is_empty() {
                    // Version-aware LWW ingestion preserves `_version`/`_peerdb_version` updates & `is_deleted` tombstones!
                    self.db.ingest_spans_lww(spans)?;
                }
                Ok(ApplyEntryOutcome {
                    applied_count: count,
                    fence_bump: None,
                    added_traces: tids,
                    removed_trace: None,
                    apply_error: None,
                })
            }
            MultiRaftCmd::IngestScoreBatch {
                scores_json,
                caller_role,
                tenant_scope,
                ..
            } => {
                let mut scores = MultiRaftCmd::parse_scores_json(&scores_json)?;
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
                if let Some(ref role_name) = caller_role
                    && !role_name.is_empty()
                    && self.db.role_exists(role_name)
                {
                    self.db
                        .validate_score_write_scope(&mut scores, Some(role_name))?;
                }
                let count = scores.len();
                let tids: Vec<TraceId> = scores.iter().map(|s| s.trace_id).collect();
                if !scores.is_empty() {
                    self.db.put_scores(scores)?;
                }
                Ok(ApplyEntryOutcome {
                    applied_count: count,
                    fence_bump: None,
                    added_traces: tids,
                    removed_trace: None,
                    apply_error: None,
                })
            }
            MultiRaftCmd::ExecuteDdl {
                sql, caller_role, ..
            } => {
                let effective_role = caller_role
                    .as_deref()
                    .filter(|r| !r.is_empty() && self.db.role_exists(r));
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
                    }),
                    Err(err) if is_idempotent_ddl_replay_applied(&self.db, &sql, &err) => {
                        Ok(ApplyEntryOutcome {
                            applied_count: 0,
                            fence_bump: None,
                            added_traces: Vec::new(),
                            removed_trace: None,
                            apply_error: None,
                        })
                    }
                    Err(err) => {
                        if let Some(app_err) = AppliedEntryError::from_deterministic_error(&err)
                        {
                            // Deterministic SQL/application error: advance applied_index cleanly
                            // so the shard NEVER wedges, and return the error to the proposer!
                            Ok(ApplyEntryOutcome {
                                applied_count: 0,
                                fence_bump: None,
                                added_traces: Vec::new(),
                                removed_trace: None,
                                apply_error: Some(app_err),
                            })
                        } else {
                            // Fatal I/O / storage / corruption / lock error: halt apply safely.
                            Err(err)
                        }
                    }
                }
            }
            MultiRaftCmd::InsertCustomRows {
                table,
                rows_json,
                caller_role,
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
                let effective_role = caller_role
                    .as_deref()
                    .filter(|r| !r.is_empty() && self.db.role_exists(r));
                let n = self
                    .db
                    .insert_custom_rows_as_role(&table, rows, effective_role)?;
                Ok(ApplyEntryOutcome {
                    applied_count: n,
                    fence_bump: None,
                    added_traces: Vec::new(),
                    removed_trace: None,
                    apply_error: None,
                })
            }
            MultiRaftCmd::DeleteByFilter {
                trace_id, user_id, ..
            } => {
                let mut removed = None;
                if let Some(tid_str) = trace_id {
                    let tid = TraceId::parse_flexible(&tid_str)?;
                    let _ = self.db.purge_trace(&tid)?;
                    removed = Some(tid);
                }
                if let Some(uid) = user_id {
                    let _ = self.db.delete_user_data(&uid)?;
                }
                Ok(ApplyEntryOutcome {
                    applied_count: 0,
                    fence_bump: None,
                    added_traces: Vec::new(),
                    removed_trace: removed,
                    apply_error: None,
                })
            }
            MultiRaftCmd::EpochFence { new_term } => Ok(ApplyEntryOutcome {
                applied_count: 0,
                fence_bump: Some(new_term),
                added_traces: Vec::new(),
                removed_trace: None,
                apply_error: None,
            }),
            MultiRaftCmd::Noop => Ok(ApplyEntryOutcome {
                applied_count: 0,
                fence_bump: None,
                added_traces: Vec::new(),
                removed_trace: None,
                apply_error: None,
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

    /// Locally append a command on the Leader (returns `Ok(Err(NotLeader))` on non-leaders,
    /// or `Err("stale leader fencing token rejected")` if fenced!).
    pub fn propose_cmd_local(
        &self,
        cmd: MultiRaftCmd,
        expected_fencing_term: Option<u64>,
    ) -> Result<std::result::Result<(u64, u64, usize), NotLeader>> {
        // Hard-reject stale explicit fencing token EVEN on followers!
        if let Some(ft) = expected_fencing_term {
            self.validate_fencing_term(ft, None)?;
        }
        if let MultiRaftCmd::EpochFence { new_term } = cmd {
            self.validate_fencing_term(new_term, None)?;
        }
        match &cmd {
            MultiRaftCmd::ExecuteDdl { sql, .. } => {
                crate::query::parser::parse_query(sql)?;
            }
            MultiRaftCmd::IngestSpanBatch { spans_json, .. } => {
                let _ = MultiRaftCmd::parse_spans_json(spans_json)?;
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
                if let Some(role_name) = caller_role
                    && !role_name.is_empty()
                    && self.db.role_exists(role_name)
                {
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
                let effective_role = caller_role
                    .as_deref()
                    .filter(|r| !r.is_empty() && self.db.role_exists(r));
                self.db
                    .validate_custom_row_write_scope(table, &mut rows, effective_role)?;
            }
            MultiRaftCmd::DeleteByFilter { trace_id, .. } => {
                if let Some(tid_str) = trace_id {
                    let _ = TraceId::parse_flexible(tid_str)?;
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
            let cur_term = rt.node.current_term;
            if let Some(ft) = expected_fencing_term {
                if ft < cur_term {
                    return Err(DbError::Storage(format!(
                        "{STALE_FENCING_MSG}: shard {} expected_fencing_term={ft} < current_term={cur_term}",
                        self.shard_id
                    )));
                }
                self.validate_fencing_term(cur_term, Some(self.node_id))?;
            } else if let Err(_superseded) = self.validate_fencing_term(cur_term, Some(self.node_id)) {
                // Leader was superseded by a strictly higher term on FencingGuard: step down cleanly
                // and return NotLeader so ShardLeaderRouter transparently redirects to the new leader!
                let highest = self.fencing_guard.highest_term(self.shard_id).max(
                    self.external_fencing_guard
                        .as_ref()
                        .map(|g| g.highest_term(self.shard_id))
                        .unwrap_or(0),
                );
                if highest > cur_term {
                    let _ = rt.node.observe_higher_term(highest);
                } else {
                    rt.node.step_down_quorum_lost();
                }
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
            let stamped = cmd.with_fencing_term(cur_term);
            let span_count = stamped.span_count_hint();
            let idx = rt.node.propose(stamped.to_bytes())?;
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
                    let tok = FencingToken::new(proposed_term, self.node_id, target_idx);
                    return Ok(ProposeReceipt {
                        shard_id: self.shard_id,
                        index: target_idx,
                        term: proposed_term,
                        leader_id: self.node_id,
                        fencing_token: tok,
                        applied_spans,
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
            if rt.node.role != RaftRole::Leader || rt.node.current_term != proposed_term {
                return Err(DbError::Storage(format!(
                    "shard {} leader stepped down before proposal index {target_idx} committed",
                    self.shard_id
                )));
            }
            let now = Instant::now();
            if now >= deadline {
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
            rt.on_became_leader();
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
                        if rt.node.peers.is_empty() {
                            rt.reset_election_deadline(self.election_timeout_ms, self.shard_id);
                            if rt.node.start_election().is_ok() && rt.node.role == RaftRole::Leader {
                                rt.on_became_leader();
                                became_single_leader_term = Some(rt.node.current_term);
                                notify_commit = true;
                            }
                        } else {
                            // Raft §9.6 Pre-Vote: verify quorum availability & log freshness
                            // BEFORE incrementing `current_term` so restarted/lagging or
                            // partitioned nodes NEVER disrupt a healthy leader!
                            rt.start_pre_vote(self.election_timeout_ms, self.shard_id);
                            wake_peers = true;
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
    fn on_pre_vote_response(
        &self,
        peer_id: u64,
        round: u64,
        resp: &RequestVoteResp,
    ) -> bool {
        let (promoted, observed_term, became_leader) = {
            let Ok(mut rt) = self.runtime.lock() else {
                return false;
            };
            if resp.term > rt.node.current_term {
                let _ = rt.node.observe_higher_term(resp.term);
                rt.cancel_pre_vote();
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
                        if won {
                            rt.on_became_leader();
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
        let (won_election, won_term) = {
            let Ok(mut rt) = self.runtime.lock() else {
                return false;
            };
            let prev_role = rt.node.role;
            let won = rt
                .node
                .handle_vote_response(peer_id, resp)
                .unwrap_or(false);
            if won && prev_role != RaftRole::Leader {
                rt.on_became_leader();
                (true, rt.node.current_term)
            } else {
                if rt.node.role == RaftRole::Follower && prev_role != RaftRole::Follower {
                    rt.cancel_pre_vote();
                }
                (false, rt.node.current_term)
            }
        };
        if won_election {
            self.record_observed_term(won_term, self.node_id, self.commit_index());
            self.commit_cv.notify_all();
            true
        } else {
            if resp.term > 0 {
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
        let (commit_advanced, role_changed, needs_burst, leader_term) = {
            let Ok(mut rt) = self.runtime.lock() else {
                return (false, false);
            };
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
            (commit_adv, role_chg, still_behind, rt.node.current_term)
        };

        if resp.term > req_term {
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
        let (commit_advanced, role_changed, has_tail) = {
            let Ok(mut rt) = self.runtime.lock() else {
                return (false, false);
            };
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
            (commit_adv, role_chg, tail)
        };
        if resp.term > req_term {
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
    pub fn new(node_id: u64, data_dir: impl Into<PathBuf>, self_raft_addr: impl Into<String>) -> Self {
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
        let group = self
            .get_group(shard_id)
            .ok_or_else(|| DbError::NotFound(format!("shard {shard_id} not hosted on node {}", self.node_id)))?;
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
        }
    }

    pub fn with_key_ring(mut self, key_ring: Option<KeyRing>) -> Self {
        self.key_ring = key_ring;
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
    /// (default `4 MiB`, clamped `>= 256` bytes so >24 MiB shards stream cleanly under the 32 MiB HTTP limit!).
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
        let path = format!("/raft/group/{shard_id}/request_vote");
        let body = encode_pre_vote_req_json(req).to_canonical_string();
        let (status, resp_bytes) =
            self.send_http_request(raft_addr, "POST", &path, body.as_bytes(), self.rpc_timeout)?;
        if status != 200 {
            return Err(DbError::Http(format!(
                "pre_vote to {raft_addr}{path} returned HTTP {status}"
            )));
        }
        let v = parse_json_bytes(&resp_bytes)?;
        decode_request_vote_resp_json(&v)
    }

    pub fn send_request_vote(
        &self,
        raft_addr: &str,
        shard_id: u32,
        req: &RequestVoteReq,
    ) -> Result<RequestVoteResp> {
        let path = format!("/raft/group/{shard_id}/request_vote");
        let body = encode_request_vote_req_json(req).to_canonical_string();
        let (status, resp_bytes) =
            self.send_http_request(raft_addr, "POST", &path, body.as_bytes(), self.rpc_timeout)?;
        if status != 200 {
            return Err(DbError::Http(format!(
                "request_vote to {raft_addr}{path} returned HTTP {status}"
            )));
        }
        let v = parse_json_bytes(&resp_bytes)?;
        decode_request_vote_resp_json(&v)
    }

    pub fn send_append_entries(
        &self,
        raft_addr: &str,
        shard_id: u32,
        req: &AppendEntriesReq,
    ) -> Result<AppendEntriesResp> {
        let path = format!("/raft/group/{shard_id}/append_entries");
        let body = encode_append_entries_req_json(req).to_canonical_string();
        let (status, resp_bytes) =
            self.send_http_request(raft_addr, "POST", &path, body.as_bytes(), self.rpc_timeout)?;
        if status != 200 {
            return Err(DbError::Http(format!(
                "append_entries to {raft_addr}{path} returned HTTP {status}"
            )));
        }
        let v = parse_json_bytes(&resp_bytes)?;
        decode_append_entries_resp_json(&v)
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

        // Streaming Snapshot v2: `req.data` is a tiny manifest pointing to `<= 4 MiB` chunk files
        // on disk. Stream each chunk file sequentially so arbitrarily large (>512 MiB) shards
        // replicate in constant O(4 MiB) memory!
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
                )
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
            let body = encode_install_snapshot_chunk_req_json(req, 0, total_len, true, &req.data)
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

        // Stream arbitrarily large LZ4-compressed snapshots in sequential `<= 4 MiB` HTTP chunks
        // (`offset`, `total_len`, `done`) so snapshots >24 MiB NEVER hit `MAX_RPC_BODY_BYTES = 32 MiB`!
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
            )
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
            m.insert("expected_fencing_term".into(), JsonValue::Int(ft as i64));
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
        if status == 403 || err_msg.contains(STALE_FENCING_MSG) {
            return Err(DbError::Storage(err_msg));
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
            let deadline = Instant::now() + self.connect_timeout.max(Duration::from_millis(700));
            cfg.connect_with_deadline(sni, tcp, deadline)?
        } else {
            MaybeTlsStream::Plain(tcp)
        };
        Ok((stream, host_port.to_string()))
    }

    fn send_http_request(
        &self,
        raft_addr: &str,
        method: &str,
        path: &str,
        body: &[u8],
        io_timeout: Duration,
    ) -> Result<(u16, Vec<u8>)> {
        let (mut stream, host_port) = self.dial(raft_addr, io_timeout)?;
        let header = format!(
            "{method} {path} HTTP/1.1\r\n\
             Host: {host_port}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes())?;
        if !body.is_empty() {
            stream.write_all(body)?;
        }
        stream.flush()?;

        let deadline = Instant::now() + io_timeout;
        let mut reader = BufReader::new(stream);
        let status_line = read_bounded_line(&mut reader, 4096, deadline)?;
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| {
                DbError::Http(format!("malformed HTTP status line: '{status_line}'"))
            })?;

        let mut content_length: Option<usize> = None;
        for _ in 0..64 {
            let line = read_bounded_line(&mut reader, 4096, deadline)?;
            if line.is_empty() || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                content_length = v.trim().parse::<usize>().ok();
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
        Ok((status_code, resp_body))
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
                    Ok(resp) => HttpResponse::json(
                        200,
                        encode_request_vote_resp_json(&resp).to_canonical_string(),
                    ),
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
                match group.handle_append_entries_deferred(&ae) {
                    Ok((resp, should_apply)) => {
                        if should_apply {
                            manager.notify_applier();
                        }
                        HttpResponse::json(
                            200,
                            encode_append_entries_resp_json(&resp).to_canonical_string(),
                        )
                    }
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
                match group.handle_install_snapshot_chunk(&is_req, offset, total_len, done) {
                    Ok(resp) => HttpResponse::json(
                        200,
                        encode_install_snapshot_resp_json(&resp).to_canonical_string(),
                    ),
                    Err(e) => HttpResponse::error_json(500, &e.to_string()),
                }
            }
            ("POST", "propose") => {
                let Ok(v) = parse_json_bytes(&req.body) else {
                    return HttpResponse::error_json(400, "invalid JSON in propose");
                };
                let cmd_val = v.get("cmd").unwrap_or(&v);
                let cmd = match MultiRaftCmd::from_json(cmd_val) {
                    Ok(c) => c,
                    Err(e) => return HttpResponse::error_json(400, &e.to_string()),
                };
                let expected_fencing_term = v
                    .get("expected_fencing_term")
                    .and_then(|x| x.as_u64());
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
                    Err(e) => HttpResponse::error_json(500, &e.to_string()),
                }
            }
            ("GET", "status") => match group.status() {
                Ok(st) => HttpResponse::json(200, st.to_json().to_canonical_string()),
                Err(e) => HttpResponse::error_json(500, &e.to_string()),
            },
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
}

impl MultiRaftNodeConfig {
    pub fn new(
        node_id: u64,
        bind_addr: impl Into<String>,
        data_dir: impl Into<PathBuf>,
    ) -> Self {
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
        }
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
    partitioned: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    spawned_peers: Mutex<HashSet<(u64, String)>>,
    joins: Mutex<Vec<thread::JoinHandle<()>>>,
}

impl MultiRaftClusterNode {
    /// Bind the multiplexed Multi-Raft listener socket and start HTTP workers + election timer.
    /// Call `add_shard(...)` afterwards to attach each shard's consensus group.
    pub fn spawn(cfg: MultiRaftNodeConfig) -> Result<Arc<Self>> {
        let listener = TcpListener::bind(&cfg.bind_addr)?;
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
                .with_key_ring(cfg.key_ring.clone()),
        );
        let partitioned = Arc::new(AtomicBool::new(false));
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
            partitioned,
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
            joins.push(thread::spawn(move || loop {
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
            }));
        }
        // Drop original sender so Pool 1b closes cleanly as soon as Pool 1a finishes draining!
        drop(propose_tx);

        // 1b. Dedicated blocking client `propose` worker pool (isolated from consensus RPCs, with
        // per-request socket write timeout matched to the proposal's `timeout_ms`!).
        for _ in 0..worker_count {
            let rx_p = propose_rx.clone();
            let me = shared.clone();
            joins.push(thread::spawn(move || loop {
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
            while !me.shutdown.load(Ordering::SeqCst) {
                if !me.partitioned.load(Ordering::Acquire) {
                    let mut wake_all = false;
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
                                    if let Ok(resp) = me.transport.send_pre_vote(
                                        &peer_addr,
                                        group.shard_id,
                                        &req,
                                    ) && group.on_pre_vote_response(peer_id, round, &resp)
                                    {
                                        wake_all = true;
                                        // Promoted to real election: immediately continue burst
                                        // to send the real `RequestVote` without waiting a tick!
                                        continue;
                                    }
                                    break;
                                }
                                PeerGroupRpc::Vote(req) => {
                                    if let Ok(resp) = me.transport.send_request_vote(
                                        &peer_addr,
                                        group.shard_id,
                                        &req,
                                    ) && group.on_vote_response(peer_id, &resp)
                                    {
                                        wake_all = true;
                                    }
                                    break;
                                }
                                PeerGroupRpc::Append(req) => {
                                    let req_term = req.term;
                                    let sent_at = Instant::now();
                                    if let Ok(resp) = me.transport.send_append_entries(
                                        &peer_addr,
                                        group.shard_id,
                                        &req,
                                    ) {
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
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if wake_all {
                        me.manager.wake_peers();
                    }
                }
                me.manager.wait_peer_wake(&mut last_wake_seq, hb_dur);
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
        let mut reader = BufReader::with_capacity(16 * 1024, transport);
        let parsed = match read_http_request_from_reader(&mut reader, Duration::from_secs(5), false)
        {
            Ok(Some(p)) => p,
            Ok(None) => return,
            Err((status, msg)) => {
                let _ = write_http_response(
                    reader.get_mut(),
                    HttpResponse::error_json(status, &msg),
                    false,
                    false,
                );
                return;
            }
        };
        if self.partitioned.load(Ordering::Acquire) {
            let _ = write_http_response(
                reader.get_mut(),
                HttpResponse::error_json(503, "node network partitioned"),
                false,
                false,
            );
            return;
        }
        // Offload blocking `POST /raft/group/{shard_id}/propose` RPCs onto the dedicated propose
        // worker pool so consensus RPCs (`append_entries`/`request_vote`/`install_snapshot`) NEVER
        // block or deadlock behind concurrent client proposals (Audit #9)!
        let is_propose = parsed.req.method == "POST"
            && parse_group_route(&parsed.req.path).is_some_and(|(_, act)| act == "propose");
        if is_propose {
            let transport = reader.into_inner();
            if let Err(std::sync::mpsc::TrySendError::Full((mut t, _))
                | std::sync::mpsc::TrySendError::Disconnected((mut t, _))) =
                propose_tx.try_send((transport, parsed.req))
            {
                let _ = write_http_response(
                    &mut t,
                    HttpResponse::error_json(503, "propose worker pool saturated; retry"),
                    false,
                    false,
                );
            }
            return;
        }
        let resp = MultiRaftTransport::dispatch_http_request(&self.manager, &parsed.req);
        let _ = write_http_response(reader.get_mut(), resp, false, false);
    }

    fn handle_propose_connection(&self, mut transport: MaybeTlsStream, req: HttpRequest) {
        if self.partitioned.load(Ordering::Acquire) {
            let _ = write_http_response(
                &mut transport,
                HttpResponse::error_json(503, "node network partitioned"),
                false,
                false,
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
        let resp = MultiRaftTransport::dispatch_http_request(&self.manager, &req);
        let _ = write_http_response(&mut transport, resp, false, false);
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

    /// Gracefully shut down listener, RPC workers, peer replication threads, applier, and election timer.
    pub fn stop(&self) {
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
            });
            entry.replicas = replicas;
        }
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
    pub fn resolve_registered_replica(&self, shard_id: u32, candidate_addr: &str) -> Option<String> {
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
    pub fn discover_leader(&self, shard_id: u32) -> Option<(ShardReplicaEndpoint, ShardGroupStatus)> {
        let replicas = self.tracker.candidate_replicas(shard_id);
        let mut best: Option<(ShardReplicaEndpoint, ShardGroupStatus)> = None;
        for ep in replicas {
            match self.transport.send_status(&ep.raft_addr, shard_id) {
                Ok(st) => {
                    self.tracker.record_success(&ep.raft_addr);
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
        let cmd = MultiRaftCmd::insert_custom_rows(0, table, rows_json, caller_role);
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

    /// Core routing loop: tries cached leader, follows `NotLeader` hints immediately,
    /// invalidates dead leaders, probes replicas during re-election, and retries idempotently.
    pub fn propose_cmd_with_failover(
        &self,
        shard_id: u32,
        cmd: &MultiRaftCmd,
        expected_fencing_term: Option<u64>,
        timeout: Duration,
    ) -> Result<ProposeReceipt> {
        let deadline = Instant::now() + timeout;
        let mut last_err = String::from("no leader elected yet");

        loop {
            let candidates = self.tracker.candidate_replicas(shard_id);
            if candidates.is_empty() {
                return Err(DbError::NotFound(format!(
                    "no replicas registered for shard {shard_id}"
                )));
            }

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
                    let per_attempt = rem.min(Duration::from_millis(800));
                    match self.transport.send_propose(
                        &target_addr,
                        shard_id,
                        cmd,
                        expected_fencing_term,
                        per_attempt,
                    ) {
                        Ok(ProposeOutcome::Committed(receipt)) => {
                            self.tracker.record_success(&target_addr);
                            self.tracker.update_leader(
                                shard_id,
                                receipt.leader_id,
                                &target_addr,
                                receipt.term,
                            );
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
                        Err(e) => {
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
    File::open(parent)?.sync_all()?;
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
fn append_owned_traces_delta(
    path: &Path,
    added: &[TraceId],
    removed: &[TraceId],
) -> Result<()> {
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

    let write_chunk_file = |spans: Vec<Span>,
                            scores: Vec<EvalScore>,
                            custom_tables_json: Option<String>,
                            seq: usize|
     -> Result<()> {
        let chunk = SnapshotStreamChunk {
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
        };
        let bytes = chunk.to_bytes();
        let disk_bytes = encrypt_snapshot_chunk_for_disk(
            shard_id,
            target_idx,
            seq,
            &bytes,
            key_ring,
        )?;
        let path = tmp_dir.join(format!("chunk_{seq:06}.bin"));
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&path)?;
        f.write_all(&disk_bytes)?;
        f.sync_all()?;
        Ok(())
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
                est = est.saturating_add(m.content.len()).saturating_add(32);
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

    let scores = export_scores_for_traces(db, &owned_traces)?;
    for sc in scores {
        let est = 256usize.saturating_add(sc.rationale.len());
        if cur_est_bytes.saturating_add(est) > SNAPSHOT_STREAM_TARGET_RAW_BYTES
            && (!cur_spans.is_empty() || !cur_scores.is_empty())
        {
            write_chunk_file(
                std::mem::take(&mut cur_spans),
                std::mem::take(&mut cur_scores),
                None,
                chunk_count,
            )?;
            chunk_count += 1;
            cur_est_bytes = 0;
        }
        cur_est_bytes = cur_est_bytes.saturating_add(est);
        cur_scores.push(sc);
    }

    // Export custom table schemas & rows so lagging followers catching up via InstallSnapshot
    // restore ALL ClickHouse/custom tables cleanly!
    let custom_tables_opt = {
        let tables = db.custom_tables().list_tables()?;
        if !tables.is_empty() {
            if !key_ring.is_some_and(|k| k.has_master_key()) {
                for tbl in &tables {
                    if let Some(col) = tbl.columns.iter().find(|c| {
                        matches!(
                            c.encryption,
                            Some(crate::storage::custom_tables::ColumnEncryption::NamedKey(_))
                                | Some(crate::storage::custom_tables::ColumnEncryption::DatabaseKey)
                        )
                    }) {
                        let _ = fs::remove_dir_all(&tmp_dir);
                        return Err(DbError::PermissionDenied(format!(
                            "refusing to export custom table '{}' with encrypted column '{}' into an unencrypted Multi-Raft snapshot (configure a master KMS KeyRing)",
                            tbl.name, col.name
                        )));
                    }
                }
            }
            let bytes = db.custom_tables().export_state_bytes()?;
            Some(
                String::from_utf8(bytes)
                    .map_err(|e| DbError::Corruption(format!("non-utf8 custom_tables export: {e}")))?,
            )
        } else {
            None
        }
    };
    let ct_len = custom_tables_opt.as_ref().map_or(0, String::len);
    if ct_len > 0
        && cur_est_bytes.saturating_add(ct_len) > SNAPSHOT_STREAM_TARGET_RAW_BYTES
        && (!cur_spans.is_empty() || !cur_scores.is_empty())
    {
        write_chunk_file(
            std::mem::take(&mut cur_spans),
            std::mem::take(&mut cur_scores),
            None,
            chunk_count,
        )?;
        chunk_count += 1;
    }

    if !cur_spans.is_empty()
        || !cur_scores.is_empty()
        || custom_tables_opt.is_some()
        || chunk_count == 0
    {
        write_chunk_file(cur_spans, cur_scores, custom_tables_opt, chunk_count)?;
        chunk_count += 1;
    }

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

fn export_scores_for_traces(
    db: &TrajectDb,
    owned_traces: &HashSet<TraceId>,
) -> Result<Vec<EvalScore>> {
    if owned_traces.is_empty() {
        return Ok(Vec::new());
    }
    let res = db.query(
        "SELECT score_id, trace_id, span_id, name, value_num, value_bool, value_cat, \
         source, evaluator_version, rationale, experiment_id, dataset_item_id, created_ns \
         FROM scores",
    )?;
    let mut out = Vec::new();
    for row in &res.rows {
        let mut obj = BTreeMap::new();
        for (col, val) in res.columns.iter().zip(row.iter()) {
            obj.insert(col.clone(), val.clone());
        }
        let Some(tid_str) = obj.get("trace_id").and_then(|v| v.as_str()) else {
            continue;
        };
        let Ok(tid) = TraceId::parse_flexible(tid_str) else {
            continue;
        };
        if !owned_traces.contains(&tid) {
            continue;
        }
        if let Ok(sc) = EvalScore::from_json(&JsonValue::Object(obj)) {
            out.push(sc);
        }
    }
    Ok(out)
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
            File::open(&p)?.sync_all()?;
        }
    }
    File::open(src_dir)?.sync_all()?;

    let base_dir = persist_dir.join("snapshot_stream_v2");
    fs::create_dir_all(&base_dir)?;
    let nonce = SpanId::new_random().to_hex();
    let dst_dir = base_dir.join(format!("snap_{applied_index:012}_{nonce}"));
    fs::rename(src_dir, &dst_dir)?;
    File::open(&dst_dir)?.sync_all()?;
    File::open(&base_dir)?.sync_all()?;
    File::open(persist_dir)?.sync_all()?;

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

fn encode_request_vote_req_json(r: &RequestVoteReq) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("term".into(), JsonValue::Int(r.term as i64));
    m.insert("candidate_id".into(), JsonValue::Int(r.candidate_id as i64));
    m.insert(
        "last_log_index".into(),
        JsonValue::Int(r.last_log_index as i64),
    );
    m.insert(
        "last_log_term".into(),
        JsonValue::Int(r.last_log_term as i64),
    );
    JsonValue::Object(m)
}

fn encode_pre_vote_req_json(r: &RequestVoteReq) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("term".into(), JsonValue::Int(r.term as i64));
    m.insert("candidate_id".into(), JsonValue::Int(r.candidate_id as i64));
    m.insert(
        "last_log_index".into(),
        JsonValue::Int(r.last_log_index as i64),
    );
    m.insert(
        "last_log_term".into(),
        JsonValue::Int(r.last_log_term as i64),
    );
    m.insert("pre_vote".into(), JsonValue::Bool(true));
    JsonValue::Object(m)
}

fn decode_request_vote_req_json(v: &JsonValue) -> Result<RequestVoteReq> {
    Ok(RequestVoteReq {
        term: v
            .get("term")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::InvalidArgument("RequestVoteReq missing term".into()))?,
        candidate_id: v
            .get("candidate_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::InvalidArgument("RequestVoteReq missing candidate_id".into()))?,
        last_log_index: v
            .get("last_log_index")
            .and_then(|x| x.as_u64())
            .unwrap_or(0),
        last_log_term: v
            .get("last_log_term")
            .and_then(|x| x.as_u64())
            .unwrap_or(0),
    })
}

fn encode_request_vote_resp_json(r: &RequestVoteResp) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("term".into(), JsonValue::Int(r.term as i64));
    m.insert("vote_granted".into(), JsonValue::Bool(r.vote_granted));
    JsonValue::Object(m)
}

fn decode_request_vote_resp_json(v: &JsonValue) -> Result<RequestVoteResp> {
    Ok(RequestVoteResp {
        term: v
            .get("term")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::InvalidArgument("RequestVoteResp missing term".into()))?,
        vote_granted: v
            .get("vote_granted")
            .and_then(|x| x.as_bool())
            .unwrap_or(false),
    })
}

fn encode_append_entries_req_json(r: &AppendEntriesReq) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("term".into(), JsonValue::Int(r.term as i64));
    m.insert("leader_id".into(), JsonValue::Int(r.leader_id as i64));
    m.insert(
        "prev_log_index".into(),
        JsonValue::Int(r.prev_log_index as i64),
    );
    m.insert(
        "prev_log_term".into(),
        JsonValue::Int(r.prev_log_term as i64),
    );
    m.insert(
        "leader_commit".into(),
        JsonValue::Int(r.leader_commit as i64),
    );
    let mut entries = Vec::with_capacity(r.entries.len());
    for e in &r.entries {
        let mut em = BTreeMap::new();
        em.insert("index".into(), JsonValue::Int(e.index as i64));
        em.insert("term".into(), JsonValue::Int(e.term as i64));
        em.insert(
            "command_b64".into(),
            JsonValue::String(base64_encode(&e.command)),
        );
        entries.push(JsonValue::Object(em));
    }
    m.insert("entries".into(), JsonValue::Array(entries));
    JsonValue::Object(m)
}

fn decode_append_entries_req_json(v: &JsonValue) -> Result<AppendEntriesReq> {
    let term = v
        .get("term")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| DbError::InvalidArgument("AppendEntriesReq missing term".into()))?;
    let leader_id = v
        .get("leader_id")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| DbError::InvalidArgument("AppendEntriesReq missing leader_id".into()))?;
    let prev_log_index = v
        .get("prev_log_index")
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let prev_log_term = v.get("prev_log_term").and_then(|x| x.as_u64()).unwrap_or(0);
    let leader_commit = v.get("leader_commit").and_then(|x| x.as_u64()).unwrap_or(0);
    let mut entries = Vec::new();
    if let Some(arr) = v.get("entries").and_then(|x| x.as_array()) {
        entries.reserve(arr.len());
        for item in arr {
            let index = item
                .get("index")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| DbError::InvalidArgument("log entry missing index".into()))?;
            let eterm = item
                .get("term")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| DbError::InvalidArgument("log entry missing term".into()))?;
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

fn encode_append_entries_resp_json(r: &AppendEntriesResp) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("term".into(), JsonValue::Int(r.term as i64));
    m.insert("success".into(), JsonValue::Bool(r.success));
    m.insert("match_index".into(), JsonValue::Int(r.match_index as i64));
    JsonValue::Object(m)
}

fn decode_append_entries_resp_json(v: &JsonValue) -> Result<AppendEntriesResp> {
    Ok(AppendEntriesResp {
        term: v
            .get("term")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::InvalidArgument("AppendEntriesResp missing term".into()))?,
        success: v.get("success").and_then(|x| x.as_bool()).unwrap_or(false),
        match_index: v.get("match_index").and_then(|x| x.as_u64()).unwrap_or(0),
    })
}

fn encode_install_snapshot_chunk_req_json(
    r: &InstallSnapshotReq,
    offset: usize,
    total_len: usize,
    done: bool,
    chunk: &[u8],
) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("term".into(), JsonValue::Int(r.term as i64));
    m.insert("leader_id".into(), JsonValue::Int(r.leader_id as i64));
    m.insert(
        "last_included_index".into(),
        JsonValue::Int(r.last_included_index as i64),
    );
    m.insert(
        "last_included_term".into(),
        JsonValue::Int(r.last_included_term as i64),
    );
    m.insert("offset".into(), JsonValue::Int(offset as i64));
    m.insert("total_len".into(), JsonValue::Int(total_len as i64));
    m.insert("done".into(), JsonValue::Bool(done));
    m.insert("data_b64".into(), JsonValue::String(base64_encode(chunk)));
    JsonValue::Object(m)
}

fn decode_install_snapshot_chunk_req_json(
    v: &JsonValue,
) -> Result<(InstallSnapshotReq, usize, usize, bool)> {
    let term = v
        .get("term")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| DbError::InvalidArgument("InstallSnapshotReq missing term".into()))?;
    let leader_id = v
        .get("leader_id")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| DbError::InvalidArgument("InstallSnapshotReq missing leader_id".into()))?;
    let last_included_index = v
        .get("last_included_index")
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let last_included_term = v
        .get("last_included_term")
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let b64 = v.get("data_b64").and_then(|x| x.as_str()).unwrap_or("");
    let data = base64_decode(b64)?;
    let offset = v.get("offset").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
    let total_len = v
        .get("total_len")
        .and_then(|x| x.as_u64())
        .map(|u| u as usize)
        .unwrap_or(data.len());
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

fn encode_install_snapshot_resp_json(r: &InstallSnapshotResp) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("term".into(), JsonValue::Int(r.term as i64));
    m.insert("success".into(), JsonValue::Bool(r.success));
    JsonValue::Object(m)
}

fn decode_install_snapshot_resp_json(v: &JsonValue) -> Result<InstallSnapshotResp> {
    Ok(InstallSnapshotResp {
        term: v
            .get("term")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::InvalidArgument("InstallSnapshotResp missing term".into()))?,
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
        let mut client_tls_opt = None;
        for nid in 1..=3u64 {
            let (cert, key) = sign_leaf(&format!("multi-raft-node-{nid}"));
            let srv = TlsServerConfig::from_pem_bytes(&cert, &key, Some(&ca_pem)).unwrap();
            let cli = TlsClientConfig::from_pem_bytes(&ca_pem, Some((&cert, &key))).unwrap();
            if client_tls_opt.is_none() {
                client_tls_opt = Some(cli.clone());
            }
            let mut ncfg =
                MultiRaftNodeConfig::new(nid, "127.0.0.1:0", dir.join(format!("node_{nid}")));
            ncfg.tls_server = Some(srv);
            ncfg.tls_client = Some(cli);
            ncfg.tls_server_name = "localhost".into();
            ncfg.heartbeat_ms = 25;
            ncfg.election_timeout_ms = 120;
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

        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "mtls_quorum_span".into(),
            kind: SpanKind::Llm,
            model: "claude-3-7-sonnet".into(),
            ..Span::default()
        };
        let receipt = router
            .propose_span_batch_quorum(0, vec![sp], Duration::from_secs(6))
            .expect("mTLS quorum commit must succeed");
        assert_eq!(receipt.applied_spans, 1);

        let deadline = Instant::now() + Duration::from_secs(4);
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
}
