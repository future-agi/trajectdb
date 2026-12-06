//! Distributed Apache Arrow IPC Shuffle Exchange for Cross-Shard JOINs & Entity Rollups.
//!
//! Enables exact, bounded-memory distributed execution across arbitrary shard topologies:
//! - Lossless Apache Arrow IPC streaming (`Int64`, `Float64`, `Boolean`, `Utf8`, nullable nulls,
//!   plus metadata-tagged JSON encoding for nested objects/arrays/mixed types) with strict
//!   row and byte OOM guards.
//! - Deterministic FNV-1a/SplitMix64 hash partitioning (`hash_partition_rows`) by join or entity key.
//! - Parallel shard-to-coordinator Arrow IPC fetch over `POST /api/v1/internal/shuffle` with
//!   optional inter-shard mTLS (`crate::crypto::tls::connect_tls_client`), replica failover,
//!   and global fan-in byte budgeting (HTTP 413 on overflow).
//! - Full cross-shard `users` & `conversations` (`sessions`) accumulator shuffle & merge
//!   (exact sums, min/max timestamps, `score_count`-weighted `avg_score`/`pass_rate`, merged
//!   `HllSketch` cardinalities, orphan-score resolution) followed by full post-merge SQL
//!   (`WHERE`, `COUNT(*)`, `SUM(...)`, `GROUP BY`, `HAVING`, `ORDER BY`, `LIMIT`/`OFFSET`).
//! - Full cross-shard arbitrary `JOIN`s (`spans JOIN scores`, `traces JOIN scores`,
//!   `spans JOIN memories`, multi-way joins, `INNER`/`LEFT`/`RIGHT`/`FULL`/`CROSS`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use arrow_array::array::{
    Array, BinaryArray, BooleanArray, Float32Array, Float64Array, Int32Array, Int64Array,
    LargeStringArray, StringArray, UInt32Array, UInt64Array,
};
use arrow_array::builder::{BooleanBuilder, Float64Builder, Int64Builder, StringBuilder};
use arrow_array::RecordBatch;
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_ipc::writer::StreamWriter as ArrowIpcStreamWriter;
use arrow_schema::{DataType, Field, Schema};

use crate::cluster::hll::{hash64_bytes, HllSketch};
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::KeyRing;
use crate::crypto::tls::{connect_tls_client, MaybeTlsStream, TlsClientConfig};
use crate::error::{DbError, Result};
use crate::model::ids::TraceId;
use crate::query::ast::{BinOp, Expr, JoinClause, JoinKind, SelectItem, SelectStmt, TableRef};
use crate::query::executor::{
    eval_expr_bool_row, execute_select_over_table_rows_with_ctx, finish_shuffled_select,
    table_ref_canonical_name, QueryExecutionContext, QueryResult, ShuffleTableData,
    ShuffleTableMap,
};
use crate::query::spill::{
    blake3_join_partition, canonicalize_join_key, ExternalGraceHashJoin, GraceJoinType,
    JoinKeyAtom,
};

type ShardIpcResult = std::result::Result<Vec<u8>, (u16, String)>;

pub const DEFAULT_SHUFFLE_MAX_ROWS: usize = 500_000;
pub const DEFAULT_SHUFFLE_MAX_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_SHUFFLE_JOIN_PARTITIONS: usize = 16;
const SHUFFLE_BATCH_ROWS: usize = 4_096;
const MAX_SHUFFLE_WORKERS: usize = 32;
const JSON_ENCODED_META_KEY: &str = "trajectdb:json_encoded";

/// Join strategy supported by the hash-repartitioned distributed shuffle join engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShuffleJoinKind {
    Inner,
    Left,
    Right,
    Full,
    Semi,
    Anti,
    Cross,
}

impl From<JoinKind> for ShuffleJoinKind {
    fn from(k: JoinKind) -> Self {
        match k {
            JoinKind::Inner => Self::Inner,
            JoinKind::Left => Self::Left,
            JoinKind::Right => Self::Right,
            JoinKind::Full => Self::Full,
            JoinKind::Cross => Self::Cross,
            JoinKind::LeftSemi | JoinKind::RightSemi => Self::Semi,
            JoinKind::LeftAnti | JoinKind::RightAnti => Self::Anti,
        }
    }
}

impl ShuffleJoinKind {
    #[inline]
    pub fn to_grace_join_type(self) -> Option<GraceJoinType> {
        match self {
            Self::Inner => Some(GraceJoinType::Inner),
            Self::Left => Some(GraceJoinType::Left),
            Self::Right => Some(GraceJoinType::Right),
            Self::Full => Some(GraceJoinType::Full),
            Self::Semi => Some(GraceJoinType::Semi),
            Self::Anti => Some(GraceJoinType::Anti),
            Self::Cross => None,
        }
    }
}

/// Execution, partitioning, and out-of-core spill configuration for distributed shuffle joins.
#[derive(Debug, Clone)]
pub struct ShuffleJoinConfig {
    pub num_partitions: usize,
    pub spill_dir: Option<PathBuf>,
    pub spill_budget_bytes: usize,
    pub spill_key_ring: Option<KeyRing>,
    pub max_rows: usize,
    pub max_fanin_bytes: usize,
}

impl Default for ShuffleJoinConfig {
    fn default() -> Self {
        Self {
            num_partitions: DEFAULT_SHUFFLE_JOIN_PARTITIONS,
            spill_dir: None,
            spill_budget_bytes: DEFAULT_SHUFFLE_MAX_BYTES / 2,
            spill_key_ring: None,
            max_rows: DEFAULT_SHUFFLE_MAX_ROWS,
            max_fanin_bytes: DEFAULT_SHUFFLE_MAX_BYTES,
        }
    }
}

/// Execution telemetry returned by hash-repartitioned distributed shuffle joins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShuffleJoinMetrics {
    pub partitions: usize,
    pub spilled: bool,
    pub spilled_bytes: u64,
    pub left_rows: usize,
    pub right_rows: usize,
    pub output_rows: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShuffleColKind {
    Int64,
    Float64,
    Boolean,
    Utf8,
    JsonUtf8,
}

fn infer_shuffle_col_kind(rows: &[Vec<JsonValue>], col_idx: usize) -> ShuffleColKind {
    let mut saw_int = false;
    let mut saw_float = false;
    let mut saw_bool = false;
    let mut saw_str = false;
    let mut saw_complex = false;

    for r in rows {
        match r.get(col_idx) {
            None | Some(JsonValue::Null) => {}
            Some(JsonValue::Int(_)) => saw_int = true,
            Some(JsonValue::Float(_)) => saw_float = true,
            Some(JsonValue::Bool(_)) => saw_bool = true,
            Some(JsonValue::String(_)) => saw_str = true,
            Some(JsonValue::Object(_)) | Some(JsonValue::Array(_)) => saw_complex = true,
        }
    }

    if saw_complex {
        return ShuffleColKind::JsonUtf8;
    }
    let num = saw_int || saw_float;
    let kind_count = usize::from(num) + usize::from(saw_bool) + usize::from(saw_str);
    if kind_count > 1 {
        return ShuffleColKind::JsonUtf8;
    }
    if saw_float {
        ShuffleColKind::Float64
    } else if saw_int {
        ShuffleColKind::Int64
    } else if saw_bool {
        ShuffleColKind::Boolean
    } else {
        ShuffleColKind::Utf8
    }
}

struct BoundedVecWriter {
    buf: Vec<u8>,
    max_bytes: usize,
}

impl Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "413 Arrow IPC shuffle payload exceeded {} byte cap",
                    self.max_bytes
                ),
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn build_shuffle_schema(columns: &[String], kinds: &[ShuffleColKind]) -> Arc<Schema> {
    let fields: Vec<Field> = columns
        .iter()
        .zip(kinds.iter())
        .map(|(name, kind)| {
            let dt = match kind {
                ShuffleColKind::Int64 => DataType::Int64,
                ShuffleColKind::Float64 => DataType::Float64,
                ShuffleColKind::Boolean => DataType::Boolean,
                ShuffleColKind::Utf8 | ShuffleColKind::JsonUtf8 => DataType::Utf8,
            };
            let mut field = Field::new(name, dt, true);
            if *kind == ShuffleColKind::JsonUtf8 {
                let mut meta = HashMap::new();
                meta.insert(JSON_ENCODED_META_KEY.to_string(), "1".to_string());
                field = field.with_metadata(meta);
            }
            field
        })
        .collect();
    Arc::new(Schema::new(fields))
}

fn build_shuffle_batch(
    schema: &Arc<Schema>,
    kinds: &[ShuffleColKind],
    rows: &[Vec<JsonValue>],
) -> Result<RecordBatch> {
    let mut arrays: Vec<Arc<dyn Array>> = Vec::with_capacity(kinds.len());
    for (ci, kind) in kinds.iter().enumerate() {
        let arr: Arc<dyn Array> = match kind {
            ShuffleColKind::Int64 => {
                let mut b = Int64Builder::with_capacity(rows.len());
                for r in rows {
                    match r.get(ci) {
                        Some(JsonValue::Int(i)) => b.append_value(*i),
                        Some(JsonValue::Float(f)) => b.append_value(*f as i64),
                        _ => b.append_null(),
                    }
                }
                Arc::new(b.finish())
            }
            ShuffleColKind::Float64 => {
                let mut b = Float64Builder::with_capacity(rows.len());
                for r in rows {
                    match r.get(ci) {
                        Some(JsonValue::Float(f)) => b.append_value(*f),
                        Some(JsonValue::Int(i)) => b.append_value(*i as f64),
                        _ => b.append_null(),
                    }
                }
                Arc::new(b.finish())
            }
            ShuffleColKind::Boolean => {
                let mut b = BooleanBuilder::with_capacity(rows.len());
                for r in rows {
                    match r.get(ci) {
                        Some(JsonValue::Bool(v)) => b.append_value(*v),
                        _ => b.append_null(),
                    }
                }
                Arc::new(b.finish())
            }
            ShuffleColKind::Utf8 => {
                let mut b = StringBuilder::with_capacity(rows.len(), rows.len() * 16);
                for r in rows {
                    match r.get(ci) {
                        Some(JsonValue::String(s)) => b.append_value(s),
                        None | Some(JsonValue::Null) => b.append_null(),
                        Some(other) => b.append_value(other.to_canonical_string()),
                    }
                }
                Arc::new(b.finish())
            }
            ShuffleColKind::JsonUtf8 => {
                let mut b = StringBuilder::with_capacity(rows.len(), rows.len() * 24);
                for r in rows {
                    match r.get(ci) {
                        None | Some(JsonValue::Null) => b.append_null(),
                        Some(val) => b.append_value(val.to_canonical_string()),
                    }
                }
                Arc::new(b.finish())
            }
        };
        arrays.push(arr);
    }
    RecordBatch::try_new(schema.clone(), arrays)
        .map_err(|e| DbError::Storage(format!("Arrow IPC shuffle RecordBatch error: {e}")))
}

/// Encode tabular rows into a compact Apache Arrow IPC stream (`Int64`, `Float64`, `Boolean`,
/// `Utf8`, nullable nulls, and lossless metadata-tagged JSON for nested/mixed values) with
/// default row and byte OOM guards.
pub fn encode_rows_to_arrow_ipc(columns: &[String], rows: &[Vec<JsonValue>]) -> Result<Vec<u8>> {
    encode_rows_to_arrow_ipc_bounded(
        columns,
        rows,
        DEFAULT_SHUFFLE_MAX_ROWS,
        DEFAULT_SHUFFLE_MAX_BYTES,
    )
}

/// Encode tabular rows into an Apache Arrow IPC stream enforcing strict `max_rows` and `max_bytes`.
pub fn encode_rows_to_arrow_ipc_bounded(
    columns: &[String],
    rows: &[Vec<JsonValue>],
    max_rows: usize,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if rows.len() > max_rows {
        return Err(DbError::InvalidArgument(format!(
            "413 Arrow IPC shuffle row count {} exceeds limit {max_rows}",
            rows.len()
        )));
    }
    let kinds: Vec<ShuffleColKind> = (0..columns.len())
        .map(|ci| infer_shuffle_col_kind(rows, ci))
        .collect();
    let schema = build_shuffle_schema(columns, &kinds);

    let mut sink = BoundedVecWriter {
        buf: Vec::new(),
        max_bytes,
    };
    let mut writer = ArrowIpcStreamWriter::try_new(&mut sink, &schema)
        .map_err(|e| DbError::Storage(format!("Arrow IPC StreamWriter init error: {e}")))?;

    if !rows.is_empty() && !columns.is_empty() {
        for chunk in rows.chunks(SHUFFLE_BATCH_ROWS) {
            let batch = build_shuffle_batch(&schema, &kinds, chunk)?;
            writer
                .write(&batch)
                .map_err(|e| DbError::Storage(format!("Arrow IPC StreamWriter write error: {e}")))?;
        }
    }
    writer
        .finish()
        .map_err(|e| DbError::Storage(format!("Arrow IPC StreamWriter finish error: {e}")))?;
    Ok(sink.buf)
}

/// Decode an Apache Arrow IPC stream back into `(columns, rows)` preserving exact scalar types,
/// nulls, and nested JSON values, enforcing default row and byte OOM guards.
pub fn decode_arrow_ipc_to_rows(bytes: &[u8]) -> Result<(Vec<String>, Vec<Vec<JsonValue>>)> {
    decode_arrow_ipc_to_rows_bounded(bytes, DEFAULT_SHUFFLE_MAX_ROWS, DEFAULT_SHUFFLE_MAX_BYTES)
}

/// Decode an Apache Arrow IPC stream enforcing strict `max_rows` and `max_bytes` guards.
pub fn decode_arrow_ipc_to_rows_bounded(
    bytes: &[u8],
    max_rows: usize,
    max_bytes: usize,
) -> Result<(Vec<String>, Vec<Vec<JsonValue>>)> {
    if bytes.len() > max_bytes {
        return Err(DbError::InvalidArgument(format!(
            "413 Arrow IPC shuffle stream {} bytes exceeds limit {max_bytes}",
            bytes.len()
        )));
    }
    if bytes.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let reader = ArrowIpcStreamReader::try_new(Cursor::new(bytes), None)
        .map_err(|e| DbError::Storage(format!("Arrow IPC StreamReader init error: {e}")))?;
    let schema = reader.schema();
    let columns: Vec<String> = schema
        .fields()
        .iter()
        .map(|f| f.name().clone())
        .collect();
    let is_json_col: Vec<bool> = schema
        .fields()
        .iter()
        .map(|f| {
            f.metadata()
                .get(JSON_ENCODED_META_KEY)
                .is_some_and(|v| v == "1")
        })
        .collect();

    let mut out_rows: Vec<Vec<JsonValue>> = Vec::new();
    let mut est_bytes: usize = 0;

    for batch_res in reader {
        let batch = batch_res
            .map_err(|e| DbError::Storage(format!("Arrow IPC StreamReader batch error: {e}")))?;
        let n = batch.num_rows();
        if out_rows.len().saturating_add(n) > max_rows {
            return Err(DbError::InvalidArgument(format!(
                "413 Arrow IPC shuffle decoded rows exceeded limit {max_rows}"
            )));
        }
        let ncols = batch.num_columns();
        let cols: Vec<&dyn Array> = (0..ncols).map(|c| batch.column(c).as_ref()).collect();

        for r in 0..n {
            let mut row = Vec::with_capacity(ncols);
            for (ci, arr) in cols.iter().enumerate() {
                if arr.is_null(r) {
                    row.push(JsonValue::Null);
                    est_bytes = est_bytes.saturating_add(8);
                    continue;
                }
                let val = arrow_cell_to_json(*arr, r, is_json_col.get(ci).copied().unwrap_or(false))?;
                est_bytes = est_bytes.saturating_add(approx_json_bytes(&val));
                row.push(val);
            }
            if est_bytes > max_bytes.saturating_mul(4) {
                return Err(DbError::InvalidArgument(format!(
                    "413 Arrow IPC shuffle materialized memory exceeded {} byte guard",
                    max_bytes.saturating_mul(4)
                )));
            }
            out_rows.push(row);
        }
    }

    Ok((columns, out_rows))
}

fn approx_json_bytes(v: &JsonValue) -> usize {
    match v {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::Float(_) => 16,
        JsonValue::String(s) => 24 + s.len(),
        JsonValue::Array(a) => 24 + a.iter().map(approx_json_bytes).sum::<usize>(),
        JsonValue::Object(m) => {
            24 + m
                .iter()
                .map(|(k, val)| k.len() + approx_json_bytes(val))
                .sum::<usize>()
        }
    }
}

fn arrow_cell_to_json(arr: &dyn Array, row_idx: usize, parse_json: bool) -> Result<JsonValue> {
    if let Some(a) = arr.as_any().downcast_ref::<Int64Array>() {
        return Ok(JsonValue::Int(a.value(row_idx)));
    }
    if let Some(a) = arr.as_any().downcast_ref::<Int32Array>() {
        return Ok(JsonValue::Int(a.value(row_idx) as i64));
    }
    if let Some(a) = arr.as_any().downcast_ref::<UInt64Array>() {
        return Ok(JsonValue::Int(a.value(row_idx) as i64));
    }
    if let Some(a) = arr.as_any().downcast_ref::<UInt32Array>() {
        return Ok(JsonValue::Int(a.value(row_idx) as i64));
    }
    if let Some(a) = arr.as_any().downcast_ref::<Float64Array>() {
        return Ok(JsonValue::Float(a.value(row_idx)));
    }
    if let Some(a) = arr.as_any().downcast_ref::<Float32Array>() {
        return Ok(JsonValue::Float(a.value(row_idx) as f64));
    }
    if let Some(a) = arr.as_any().downcast_ref::<BooleanArray>() {
        return Ok(JsonValue::Bool(a.value(row_idx)));
    }
    if let Some(a) = arr.as_any().downcast_ref::<StringArray>() {
        let s = a.value(row_idx);
        if parse_json {
            return json::parse(s).or_else(|_| Ok(JsonValue::String(s.to_string())));
        }
        return Ok(JsonValue::String(s.to_string()));
    }
    if let Some(a) = arr.as_any().downcast_ref::<LargeStringArray>() {
        let s = a.value(row_idx);
        if parse_json {
            return json::parse(s).or_else(|_| Ok(JsonValue::String(s.to_string())));
        }
        return Ok(JsonValue::String(s.to_string()));
    }
    if let Some(a) = arr.as_any().downcast_ref::<BinaryArray>() {
        return Ok(JsonValue::String(crate::codec::base64::base64_encode(
            a.value(row_idx),
        )));
    }
    Ok(JsonValue::Null)
}

/// Deterministic 64-bit FNV-1a + SplitMix64 partition hash for any SQL cell value.
pub fn hash_partition_key(val: &JsonValue) -> u64 {
    match val {
        JsonValue::Null => hash64_bytes(&[0x00]),
        JsonValue::Bool(b) => hash64_bytes(&[0x01, u8::from(*b)]),
        JsonValue::Int(i) => {
            let mut buf = [0u8; 9];
            buf[0] = 0x02;
            buf[1..9].copy_from_slice(&i.to_le_bytes());
            hash64_bytes(&buf)
        }
        JsonValue::Float(f) => {
            let canon = if *f == 0.0 { 0.0f64 } else { *f };
            let mut buf = [0u8; 9];
            buf[0] = 0x03;
            buf[1..9].copy_from_slice(&canon.to_bits().to_le_bytes());
            hash64_bytes(&buf)
        }
        JsonValue::String(s) => {
            let mut buf = Vec::with_capacity(1 + s.len());
            buf.push(0x04);
            buf.extend_from_slice(s.as_bytes());
            hash64_bytes(&buf)
        }
        other => {
            let s = other.to_canonical_string();
            let mut buf = Vec::with_capacity(1 + s.len());
            buf.push(0x05);
            buf.extend_from_slice(s.as_bytes());
            hash64_bytes(&buf)
        }
    }
}

/// Deterministically hash-partition rows into `num_partitions` buckets by column `key_col_idx`.
/// Identical join/group keys ALWAYS land in the exact same partition bucket.
pub fn hash_partition_rows(
    rows: &[Vec<JsonValue>],
    key_col_idx: usize,
    num_partitions: usize,
) -> Vec<Vec<Vec<JsonValue>>> {
    let p = num_partitions.max(1);
    let mut parts: Vec<Vec<Vec<JsonValue>>> = (0..p).map(|_| Vec::new()).collect();
    for row in rows {
        let key = row.get(key_col_idx).unwrap_or(&JsonValue::Null);
        let bucket = (hash_partition_key(key) as usize) % p;
        parts[bucket].push(row.clone());
    }
    parts
}

/// Distributed Arrow IPC Shuffle Exchange coordinator engine.
#[derive(Clone)]
pub struct ShuffleExchange {
    pub shard_endpoints: Vec<Vec<String>>,
    pub mtls_client: Option<TlsClientConfig>,
    pub max_fanin_bytes: usize,
    pub max_rows: usize,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub fwd_headers: Vec<(String, String)>,
    pub spill_dir: Option<PathBuf>,
    pub spill_budget_bytes: Option<usize>,
    pub spill_key_ring: Option<KeyRing>,
    pub join_partitions: usize,
}

impl ShuffleExchange {
    pub fn new(shard_endpoints: Vec<Vec<String>>) -> Self {
        Self {
            shard_endpoints,
            mtls_client: None,
            max_fanin_bytes: DEFAULT_SHUFFLE_MAX_BYTES,
            max_rows: DEFAULT_SHUFFLE_MAX_ROWS,
            connect_timeout: Duration::from_millis(1500),
            read_timeout: Duration::from_secs(30),
            fwd_headers: Vec::new(),
            spill_dir: None,
            spill_budget_bytes: None,
            spill_key_ring: None,
            join_partitions: DEFAULT_SHUFFLE_JOIN_PARTITIONS,
        }
    }

    pub fn with_mtls_client(mut self, tls: Option<TlsClientConfig>) -> Self {
        self.mtls_client = tls;
        self
    }

    pub fn with_max_fanin_bytes(mut self, max_bytes: usize) -> Self {
        self.max_fanin_bytes = max_bytes.max(64 * 1024);
        self
    }

    pub fn with_max_rows(mut self, max_rows: usize) -> Self {
        self.max_rows = max_rows.max(1);
        self
    }

    pub fn with_timeouts(mut self, connect_timeout: Duration, read_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.read_timeout = read_timeout;
        self
    }

    pub fn with_fwd_headers(mut self, hdrs: Vec<(String, String)>) -> Self {
        self.fwd_headers = hdrs;
        self
    }

    pub fn with_spill_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.spill_dir = dir;
        self
    }

    pub fn with_spill_budget_bytes(mut self, bytes: usize) -> Self {
        self.spill_budget_bytes = Some(bytes.max(1024));
        self
    }

    pub fn with_spill_key_ring(mut self, kr: Option<KeyRing>) -> Self {
        self.spill_key_ring = kr;
        self
    }

    pub fn with_join_partitions(mut self, partitions: usize) -> Self {
        self.join_partitions = partitions.clamp(1, 64);
        self
    }

    fn effective_spill_budget(&self) -> usize {
        self.spill_budget_bytes
            .or_else(QueryExecutionContext::env_spill_memory_bytes)
            .unwrap_or_else(|| (self.max_fanin_bytes / 2).max(16 * 1024))
    }

    fn build_query_ctx(&self) -> QueryExecutionContext {
        let mut qctx = QueryExecutionContext::new(None, self.max_fanin_bytes.saturating_mul(4), None);
        if let Some(ref dir) = self.spill_dir {
            qctx = qctx
                .with_spill(dir.clone(), self.effective_spill_budget())
                .with_spill_key_ring(self.spill_key_ring.clone());
        }
        qctx
    }

    fn build_join_config(&self) -> ShuffleJoinConfig {
        ShuffleJoinConfig {
            num_partitions: self.join_partitions.clamp(1, 64),
            spill_dir: self.spill_dir.clone(),
            spill_budget_bytes: self.effective_spill_budget(),
            spill_key_ring: self.spill_key_ring.clone(),
            max_rows: self.max_rows,
            max_fanin_bytes: self.max_fanin_bytes,
        }
    }

    /// Execute a cross-shard `FROM users` or `FROM conversations`/`sessions` query via full
    /// Arrow IPC entity accumulator shuffle merge, followed by exact post-merge SQL execution
    /// (`WHERE`, `COUNT(*)`, `SUM(...)`, `GROUP BY`, `HAVING`, `ORDER BY`, `LIMIT`/`OFFSET`).
    pub fn execute_entity_shuffle_query(
        &self,
        sel: &SelectStmt,
        start: Instant,
    ) -> std::result::Result<QueryResult, (u16, String)> {
        let entity = match sel.from {
            TableRef::Users => "users",
            TableRef::Conversations => "conversations",
            _ => {
                return Err((
                    400,
                    "execute_entity_shuffle_query requires FROM users or FROM conversations".into(),
                ));
            }
        };
        let mut needed_attrs = Vec::new();
        collect_stmt_attr_keys(sel, &mut needed_attrs);

        let (cols, rows) = self.fetch_and_merge_entity_rows(entity, &needed_attrs)?;
        let mut tables: ShuffleTableMap = HashMap::new();
        tables.insert(entity.to_string(), (cols, rows));
        let qctx = self.build_query_ctx();
        execute_select_over_table_rows_with_ctx(sel.clone(), &tables, start, Some(&qctx))
            .map_err(|e| (e.http_status(), e.to_string()))
    }

    /// Execute a cross-shard arbitrary `JOIN` query (e.g. `spans JOIN scores`, `traces JOIN scores`,
    /// `spans JOIN memories`, multi-way arbitrary-key joins, CTEs) by streaming required tables from
    /// all shards via Apache Arrow IPC in parallel (preserving strict RBAC/RLS per shard),
    /// hash-repartitioning each equi-join by `hash(join_key) % P` with parallel per-partition
    /// execution or automatic `ExternalGraceHashJoin` spill when over budget, and executing the
    /// full post-join SQL plan (`WHERE`, `GROUP BY`, `HAVING`, `ORDER BY`, `LIMIT`, aliases)!
    pub fn execute_join_shuffle_query(
        &self,
        sel: &SelectStmt,
        start: Instant,
    ) -> std::result::Result<QueryResult, (u16, String)> {
        let mut cte_names: HashSet<String> = HashSet::new();
        for cte in &sel.ctes {
            cte_names.insert(cte.name.to_ascii_lowercase());
        }

        let mut physical_tables: Vec<String> = Vec::new();
        collect_stmt_table_names(sel, &cte_names, &mut physical_tables);
        if physical_tables.is_empty() {
            return Err((400, "shuffle join query references no physical tables".into()));
        }

        let has_wildcard = stmt_has_wildcard(sel);
        let needed_cols: Option<Vec<String>> = if has_wildcard {
            None
        } else {
            let mut cols = Vec::new();
            collect_stmt_col_names(sel, &mut cols);
            if cols.is_empty() {
                None
            } else {
                Some(cols)
            }
        };
        let mut needed_attrs = Vec::new();
        collect_stmt_attr_keys(sel, &mut needed_attrs);

        let mut tables: ShuffleTableMap = HashMap::new();
        for tbl in physical_tables {
            if tables.contains_key(&tbl) {
                continue;
            }
            let fetched = if tbl == "users" || tbl == "conversations" {
                self.fetch_and_merge_entity_rows(&tbl, &needed_attrs)?
            } else {
                // Preserve primary-key deduplication columns alongside query-referenced columns
                // so live-rebalance duplicate elimination stays 100% lossless!
                let req_cols = needed_cols.as_ref().map(|cols| {
                    let mut c = cols.clone();
                    match tbl.as_str() {
                        "spans" => {
                            if !c.iter().any(|x| x.eq_ignore_ascii_case("trace_id")) {
                                c.push("trace_id".into());
                            }
                            if !c.iter().any(|x| x.eq_ignore_ascii_case("span_id")) {
                                c.push("span_id".into());
                            }
                        }
                        "traces"
                            if !c.iter().any(|x| x.eq_ignore_ascii_case("trace_id")) =>
                        {
                            c.push("trace_id".into());
                        }
                        "scores"
                            if !c.iter().any(|x| x.eq_ignore_ascii_case("score_id")) =>
                        {
                            c.push("score_id".into());
                        }
                        "memories"
                            if !c.iter().any(|x| x.eq_ignore_ascii_case("memory_id")) =>
                        {
                            c.push("memory_id".into());
                        }
                        _ => {}
                    }
                    c
                });
                self.fetch_table_from_shards(&tbl, req_cols.as_deref())?
            };
            tables.insert(tbl, fetched);
        }

        let join_cfg = self.build_join_config();
        let qctx = self.build_query_ctx();
        execute_multiway_shuffle_select(sel, &tables, &join_cfg, start, Some(&qctx))
    }

    /// Stream a single physical table from all shards via `POST /api/v1/internal/shuffle`
    /// (`mode: "table_scan"`), decode Apache Arrow IPC streams with bounded memory, and
    /// return combined `(columns, row_maps)` with primary-key dedup for rebalance safety.
    pub fn fetch_table_from_shards(
        &self,
        table_name: &str,
        requested_cols: Option<&[String]>,
    ) -> std::result::Result<ShuffleTableData, (u16, String)> {
        let mut req_map = BTreeMap::new();
        req_map.insert("mode".into(), JsonValue::String("table_scan".into()));
        req_map.insert("table".into(), JsonValue::String(table_name.to_string()));
        if let Some(cols) = requested_cols
            && !cols.is_empty()
        {
            req_map.insert(
                "columns".into(),
                JsonValue::Array(cols.iter().cloned().map(JsonValue::String).collect()),
            );
        }
        let body = JsonValue::Object(req_map)
            .to_canonical_string()
            .into_bytes();

        let shard_blobs = self.fetch_all_shards_ipc(&body)?;
        let mut merged_cols: Vec<String> = Vec::new();
        let mut all_row_maps: Vec<BTreeMap<String, JsonValue>> = Vec::new();
        let mut seen_span: HashSet<(String, String)> = HashSet::new();
        let mut seen_trace: HashSet<String> = HashSet::new();
        let mut seen_score: HashSet<String> = HashSet::new();
        let mut seen_mem: HashSet<String> = HashSet::new();

        for raw in shard_blobs {
            let (cols, rows) =
                decode_arrow_ipc_to_rows_bounded(&raw, self.max_rows, self.max_fanin_bytes)
                    .map_err(|e| {
                        let msg = e.to_string();
                        (if msg.contains("413") { 413 } else { 502 }, msg)
                    })?;
            for c in &cols {
                if !merged_cols.contains(c) {
                    merged_cols.push(c.clone());
                }
            }
            if all_row_maps.len().saturating_add(rows.len()) > self.max_rows {
                return Err((
                    413,
                    format!(
                        "413 distributed shuffle table '{table_name}' exceeded {} row cap",
                        self.max_rows
                    ),
                ));
            }
            for row in rows {
                let mut map = BTreeMap::new();
                for (c, v) in cols.iter().zip(row) {
                    map.insert(c.clone(), v);
                }
                let keep = match table_name {
                    "spans" => {
                        match (
                            map.get("trace_id").and_then(|v| v.as_str()),
                            map.get("span_id").and_then(|v| v.as_str()),
                        ) {
                            (Some(t), Some(s)) if !t.is_empty() && !s.is_empty() => {
                                seen_span.insert((t.to_string(), s.to_string()))
                            }
                            _ => true,
                        }
                    }
                    "traces" => match map.get("trace_id").and_then(|v| v.as_str()) {
                        Some(t) if !t.is_empty() => seen_trace.insert(t.to_string()),
                        _ => true,
                    },
                    "scores" => match map.get("score_id").and_then(|v| v.as_str()) {
                        Some(id) if !id.is_empty() => seen_score.insert(id.to_string()),
                        _ => true,
                    },
                    "memories" => match map.get("memory_id").and_then(|v| v.as_str()) {
                        Some(id) if !id.is_empty() => seen_mem.insert(id.to_string()),
                        _ => true,
                    },
                    _ => true,
                };
                if keep {
                    all_row_maps.push(map);
                }
            }
        }

        Ok((merged_cols, all_row_maps))
    }

    /// Stream un-filtered `users` or `conversations` entity accumulators from all shards via
    /// Apache Arrow IPC (`mode: "entity_accumulators"`), hash-partition by entity key, merge
    /// exact sums / min-max / weighted scores / HLL++ sketches / active days, resolve any
    /// cross-shard orphan eval scores, and emit complete entity `RowMap`s!
    pub fn fetch_and_merge_entity_rows(
        &self,
        entity: &str,
        needed_attrs: &[String],
    ) -> std::result::Result<ShuffleTableData, (u16, String)> {
        let is_users = entity.eq_ignore_ascii_case("users")
            || entity.eq_ignore_ascii_case("end_users");
        let canonical = if is_users { "users" } else { "conversations" };

        let mut req_map = BTreeMap::new();
        req_map.insert(
            "mode".into(),
            JsonValue::String("entity_accumulators".into()),
        );
        req_map.insert("entity".into(), JsonValue::String(canonical.into()));
        if !needed_attrs.is_empty() {
            req_map.insert(
                "needed_attrs".into(),
                JsonValue::Array(
                    needed_attrs
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
        }
        let body = JsonValue::Object(req_map)
            .to_canonical_string()
            .into_bytes();

        let shard_blobs = self.fetch_all_shards_ipc(&body)?;
        let mut all_entity_rows: Vec<Vec<JsonValue>> = Vec::new();
        let mut col_index: HashMap<String, usize> = HashMap::new();
        let mut orphan_scores: Vec<(String, f64, u64, u64, u64)> = Vec::new();

        for raw in shard_blobs {
            let (cols, rows) =
                decode_arrow_ipc_to_rows_bounded(&raw, self.max_rows, self.max_fanin_bytes)
                    .map_err(|e| {
                        let msg = e.to_string();
                        (if msg.contains("413") { 413 } else { 502 }, msg)
                    })?;
            if cols.is_empty() || rows.is_empty() {
                continue;
            }
            if col_index.is_empty() {
                for (i, c) in cols.iter().enumerate() {
                    col_index.insert(c.clone(), i);
                }
            }
            let key_i = col_index.get("entity_key").copied().unwrap_or(0);
            let orphan_i = col_index.get("orphan_trace_id").copied();
            let ssum_i = col_index.get("score_sum").copied();
            let scnt_i = col_index.get("score_count").copied();
            let pcnt_i = col_index.get("pass_count").copied();
            let ptot_i = col_index.get("pass_total").copied();

            for row in rows {
                let orphan_tid = orphan_i
                    .and_then(|idx| row.get(idx))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty());
                if let Some(tid_s) = orphan_tid {
                    let ssum = ssum_i
                        .and_then(|i| row.get(i))
                        .and_then(|v| v.as_f64())
                        .unwrap_or(0.0);
                    let scnt = scnt_i
                        .and_then(|i| row.get(i))
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0)
                        .max(0) as u64;
                    let pcnt = pcnt_i
                        .and_then(|i| row.get(i))
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0)
                        .max(0) as u64;
                    let ptot = ptot_i
                        .and_then(|i| row.get(i))
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0)
                        .max(0) as u64;
                    orphan_scores.push((tid_s.to_string(), ssum, scnt, pcnt, ptot));
                    continue;
                }
                if row
                    .get(key_i)
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.is_empty())
                {
                    if all_entity_rows.len() >= self.max_rows {
                        return Err((
                            413,
                            format!(
                                "413 distributed shuffle '{canonical}' exceeded {} row cap",
                                self.max_rows
                            ),
                        ));
                    }
                    all_entity_rows.push(row);
                }
            }
        }

        // Partition deterministically by `entity_key` so every partial accumulator for the same
        // user_id / conversation_id lands in the exact same hash partition!
        let key_i = col_index.get("entity_key").copied().unwrap_or(0);
        let num_parts = self.shard_endpoints.len().clamp(1, 16);
        let partitions = hash_partition_rows(&all_entity_rows, key_i, num_parts);

        let mut merged_entities: BTreeMap<String, MergedEntityAcc> = BTreeMap::new();
        for part in partitions {
            for row in part {
                let Some(key) = row.get(key_i).and_then(|v| v.as_str()) else {
                    continue;
                };
                let incoming = decode_entity_acc_row(&col_index, &row);
                merged_entities
                    .entry(key.to_string())
                    .and_modify(|dst| dst.merge(incoming.clone()))
                    .or_insert(incoming);
            }
        }

        // If any shard held eval scores whose trace's spans lived on a DIFFERENT shard,
        // resolve `trace_id -> (user_id, conversation_id)` in one parallel Arrow IPC round-trip!
        if !orphan_scores.is_empty() {
            let unique_tids: Vec<String> = orphan_scores
                .iter()
                .map(|(t, _, _, _, _)| t.clone())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            let owner_map = self.resolve_trace_owners(&unique_tids)?;
            for (tid, ssum, scnt, pcnt, ptot) in orphan_scores {
                if let Some((uid, cid)) = owner_map.get(&tid) {
                    let target_key = if is_users { uid } else { cid };
                    if let Some(acc) = merged_entities.get_mut(target_key) {
                        acc.score_sum += ssum;
                        acc.score_count = acc.score_count.saturating_add(scnt);
                        acc.pass_count = acc.pass_count.saturating_add(pcnt);
                        acc.pass_total = acc.pass_total.saturating_add(ptot);
                    }
                }
            }
        }

        let default_cols = if is_users {
            vec![
                "user_id".into(),
                "conversation_count".into(),
                "trace_count".into(),
                "span_count".into(),
                "total_tokens".into(),
                "total_cost_usd".into(),
                "error_count".into(),
                "pass_rate".into(),
                "avg_score".into(),
            ]
        } else {
            vec![
                "conversation_id".into(),
                "user_id".into(),
                "trace_count".into(),
                "span_count".into(),
                "duration_ms".into(),
                "total_tokens".into(),
                "cost_usd".into(),
                "error_count".into(),
                "avg_score".into(),
            ]
        };

        let mut out_rows = Vec::with_capacity(merged_entities.len());
        for (ekey, acc) in merged_entities {
            let mut r = BTreeMap::new();
            let dur_ms = acc
                .last_seen_ns
                .saturating_sub(acc.first_seen_ns) as f64
                / 1e6;
            let avg_score = if acc.score_count == 0 {
                JsonValue::Null
            } else {
                JsonValue::Float(acc.score_sum / acc.score_count as f64)
            };
            let pass_rate = if acc.pass_total == 0 {
                JsonValue::Null
            } else {
                JsonValue::Float(acc.pass_count as f64 / acc.pass_total as f64)
            };

            if is_users {
                let c_cnt = acc.hll_convs.estimate() as i64;
                r.insert("user_id".into(), JsonValue::String(ekey));
                r.insert("start_ns".into(), JsonValue::Int(acc.first_seen_ns as i64));
                r.insert("end_ns".into(), JsonValue::Int(acc.last_seen_ns as i64));
                r.insert(
                    "first_seen_ns".into(),
                    JsonValue::Int(acc.first_seen_ns as i64),
                );
                r.insert(
                    "last_seen_ns".into(),
                    JsonValue::Int(acc.last_seen_ns as i64),
                );
                r.insert("duration_ms".into(), JsonValue::Float(dur_ms));
                r.insert(
                    "active_days".into(),
                    JsonValue::Int(acc.active_days.len() as i64),
                );
                r.insert("conversation_count".into(), JsonValue::Int(c_cnt));
                r.insert("session_count".into(), JsonValue::Int(c_cnt));
                r.insert(
                    "trace_count".into(),
                    JsonValue::Int(acc.hll_traces.estimate() as i64),
                );
                r.insert("span_count".into(), JsonValue::Int(acc.span_count as i64));
                r.insert("error_count".into(), JsonValue::Int(acc.error_count as i64));
                r.insert(
                    "input_tokens".into(),
                    JsonValue::Int(acc.input_tokens as i64),
                );
                r.insert(
                    "output_tokens".into(),
                    JsonValue::Int(acc.output_tokens as i64),
                );
                r.insert(
                    "total_tokens".into(),
                    JsonValue::Int(acc.total_tokens as i64),
                );
                r.insert("cost_usd".into(), JsonValue::Float(acc.cost_usd));
                r.insert("total_cost_usd".into(), JsonValue::Float(acc.cost_usd));
                r.insert("score_count".into(), JsonValue::Int(acc.score_count as i64));
                r.insert("pass_rate".into(), pass_rate);
                r.insert("avg_score".into(), avg_score);
            } else {
                r.insert("conversation_id".into(), JsonValue::String(ekey.clone()));
                r.insert("session_id".into(), JsonValue::String(ekey));
                r.insert("user_id".into(), JsonValue::String(acc.user_id));
                r.insert("start_ns".into(), JsonValue::Int(acc.first_seen_ns as i64));
                r.insert("end_ns".into(), JsonValue::Int(acc.last_seen_ns as i64));
                r.insert(
                    "first_seen_ns".into(),
                    JsonValue::Int(acc.first_seen_ns as i64),
                );
                r.insert(
                    "last_seen_ns".into(),
                    JsonValue::Int(acc.last_seen_ns as i64),
                );
                r.insert(
                    "trace_count".into(),
                    JsonValue::Int(acc.hll_traces.estimate() as i64),
                );
                r.insert("span_count".into(), JsonValue::Int(acc.span_count as i64));
                r.insert("duration_ms".into(), JsonValue::Float(dur_ms));
                r.insert(
                    "input_tokens".into(),
                    JsonValue::Int(acc.input_tokens as i64),
                );
                r.insert(
                    "output_tokens".into(),
                    JsonValue::Int(acc.output_tokens as i64),
                );
                r.insert(
                    "total_tokens".into(),
                    JsonValue::Int(acc.total_tokens as i64),
                );
                r.insert("cost_usd".into(), JsonValue::Float(acc.cost_usd));
                r.insert("total_cost_usd".into(), JsonValue::Float(acc.cost_usd));
                r.insert("error_count".into(), JsonValue::Int(acc.error_count as i64));
                r.insert("score_count".into(), JsonValue::Int(acc.score_count as i64));
                r.insert("pass_rate".into(), pass_rate);
                r.insert("avg_score".into(), avg_score);
            }

            for (ak, (_, v)) in acc.attrs {
                r.entry(ak.clone()).or_insert_with(|| v.clone());
                r.insert(format!("attributes->{ak}"), v);
            }
            out_rows.push(r);
        }

        Ok((default_cols, out_rows))
    }

    fn resolve_trace_owners(
        &self,
        trace_ids: &[String],
    ) -> std::result::Result<HashMap<String, (String, String)>, (u16, String)> {
        let mut req_map = BTreeMap::new();
        req_map.insert(
            "mode".into(),
            JsonValue::String("trace_entity_lookup".into()),
        );
        req_map.insert(
            "trace_ids".into(),
            JsonValue::Array(trace_ids.iter().cloned().map(JsonValue::String).collect()),
        );
        let body = JsonValue::Object(req_map)
            .to_canonical_string()
            .into_bytes();

        let blobs = self.fetch_all_shards_ipc(&body)?;
        let mut owners: HashMap<String, (String, String)> = HashMap::new();
        for raw in blobs {
            let (cols, rows) =
                decode_arrow_ipc_to_rows_bounded(&raw, self.max_rows, self.max_fanin_bytes)
                    .map_err(|e| (502, e.to_string()))?;
            let tid_i = cols.iter().position(|c| c == "trace_id").unwrap_or(0);
            let uid_i = cols.iter().position(|c| c == "user_id").unwrap_or(1);
            let cid_i = cols
                .iter()
                .position(|c| c == "conversation_id")
                .unwrap_or(2);
            for row in rows {
                if let Some(tid) = row.get(tid_i).and_then(|v| v.as_str()) {
                    let uid = row
                        .get(uid_i)
                        .and_then(|v| v.as_str())
                        .unwrap_or("anonymous")
                        .to_string();
                    let cid = row
                        .get(cid_i)
                        .and_then(|v| v.as_str())
                        .unwrap_or(tid)
                        .to_string();
                    owners.entry(tid.to_string()).or_insert((uid, cid));
                }
            }
        }
        Ok(owners)
    }

    fn fetch_all_shards_ipc(
        &self,
        req_body: &[u8],
    ) -> std::result::Result<Vec<Vec<u8>>, (u16, String)> {
        if self.shard_endpoints.is_empty() {
            return Err((503, "shuffle exchange has no shards configured".into()));
        }
        let fanin_bytes = AtomicU64::new(0);
        let max_fanin = self.max_fanin_bytes as u64;
        let worker_count = self.shard_endpoints.len().clamp(1, MAX_SHUFFLE_WORKERS);
        let next_idx = AtomicUsize::new(0);

        let shard_results: Vec<ShardIpcResult> = if worker_count == 1 {
            vec![self.fetch_single_shard_with_failover(
                &self.shard_endpoints[0],
                req_body,
                &fanin_bytes,
                max_fanin,
            )]
        } else {
            let batches: Vec<Vec<ShardIpcResult>> = thread::scope(|scope| {
                    let handles: Vec<_> = (0..worker_count)
                        .map(|_| {
                            let fb = &fanin_bytes;
                            let next_ref = &next_idx;
                            scope.spawn(move || {
                                let mut local = Vec::new();
                                loop {
                                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                                    if idx >= self.shard_endpoints.len() {
                                        break;
                                    }
                                    let res = self.fetch_single_shard_with_failover(
                                        &self.shard_endpoints[idx],
                                        req_body,
                                        fb,
                                        max_fanin,
                                    );
                                    local.push(res);
                                }
                                local
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| {
                            h.join().unwrap_or_else(|_| {
                                vec![Err((500, "shuffle fetch worker panicked".into()))]
                            })
                        })
                        .collect()
                });
            batches.into_iter().flatten().collect()
        };

        let mut out = Vec::with_capacity(shard_results.len());
        for res in shard_results {
            out.push(res?);
        }
        Ok(out)
    }

    fn fetch_single_shard_with_failover(
        &self,
        replicas: &[String],
        req_body: &[u8],
        fanin_bytes: &AtomicU64,
        max_fanin: u64,
    ) -> std::result::Result<Vec<u8>, (u16, String)> {
        let mut last_err: (u16, String) = (503, "no shard endpoints available for shuffle".into());
        for ep in replicas {
            match self.http_post_shuffle(ep, req_body, fanin_bytes, max_fanin) {
                Ok((200..=299, bytes)) => return Ok(bytes),
                Ok((code, body)) if (400..500).contains(&code) => {
                    return Err((
                        code,
                        format!(
                            "shard shuffle HTTP {code}: {}",
                            String::from_utf8_lossy(&body)
                        ),
                    ));
                }
                Ok((code, body)) => {
                    last_err = (
                        code,
                        format!(
                            "shard shuffle HTTP {code}: {}",
                            String::from_utf8_lossy(&body)
                        ),
                    );
                }
                Err(e) => {
                    if e.0 == 413 {
                        return Err(e);
                    }
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    fn http_post_shuffle(
        &self,
        endpoint: &str,
        req_body: &[u8],
        fanin_bytes: &AtomicU64,
        max_fanin: u64,
    ) -> std::result::Result<(u16, Vec<u8>), (u16, String)> {
        let (use_tls, host_port, sni_host) = parse_shuffle_endpoint(endpoint).ok_or_else(|| {
            (
                400,
                format!("invalid shuffle shard endpoint URL: '{endpoint}'"),
            )
        })?;

        let mut stream = if use_tls {
            let tls_cfg = self.mtls_client.as_ref().ok_or_else(|| {
                (
                    500,
                    "https:// shard shuffle endpoint requires mtls_client / client_tls config"
                        .into(),
                )
            })?;
            connect_tls_client(tls_cfg, &host_port, &sni_host, self.connect_timeout)
                .map_err(|e| (502, e.to_string()))?
        } else {
            let addr = host_port
                .to_socket_addrs()
                .map_err(|e| (502, format!("resolve shuffle shard '{host_port}' failed: {e}")))?
                .next()
                .ok_or_else(|| (502, format!("no socket address for '{host_port}'")))?;
            let tcp = TcpStream::connect_timeout(&addr, self.connect_timeout)
                .map_err(|e| (502, format!("connect shuffle shard '{host_port}' failed: {e}")))?;
            let _ = tcp.set_nodelay(true);
            MaybeTlsStream::Plain(tcp)
        };
        let _ = stream.set_read_timeout(Some(self.read_timeout));
        let _ = stream.set_write_timeout(Some(self.read_timeout));

        let mut extra = String::new();
        for (k, v) in &self.fwd_headers {
            if k.eq_ignore_ascii_case("content-type")
                || k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("connection")
            {
                continue;
            }
            let ck: String = k.chars().filter(|&c| c != '\r' && c != '\n').collect();
            let cv: String = v.chars().filter(|&c| c != '\r' && c != '\n').collect();
            extra.push_str(&format!("{ck}: {cv}\r\n"));
        }
        let head = format!(
            "POST /api/v1/internal/shuffle HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nAccept: application/vnd.apache.arrow.stream\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
            req_body.len()
        );
        stream
            .write_all(head.as_bytes())
            .and_then(|_| stream.write_all(req_body))
            .and_then(|_| stream.flush())
            .map_err(|e| (502, format!("shuffle HTTP write failed: {e}")))?;

        read_http_response_bounded(&mut stream, self.max_fanin_bytes, fanin_bytes, max_fanin)
    }
}

#[derive(Clone)]
struct MergedEntityAcc {
    user_id: String,
    span_count: u64,
    error_count: u64,
    cost_usd: f64,
    input_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
    first_seen_ns: u64,
    last_seen_ns: u64,
    score_sum: f64,
    score_count: u64,
    pass_count: u64,
    pass_total: u64,
    hll_traces: HllSketch,
    hll_convs: HllSketch,
    active_days: HashSet<u64>,
    attrs: HashMap<String, (u64, JsonValue)>,
}

impl MergedEntityAcc {
    fn merge(&mut self, other: Self) {
        if self.user_id.is_empty() && !other.user_id.is_empty() {
            self.user_id = other.user_id;
        }
        self.span_count = self.span_count.saturating_add(other.span_count);
        self.error_count = self.error_count.saturating_add(other.error_count);
        self.cost_usd += other.cost_usd;
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.total_tokens = self.total_tokens.saturating_add(other.total_tokens);
        if other.first_seen_ns > 0
            && (self.first_seen_ns == 0 || other.first_seen_ns < self.first_seen_ns)
        {
            self.first_seen_ns = other.first_seen_ns;
        }
        self.last_seen_ns = self.last_seen_ns.max(other.last_seen_ns);
        self.score_sum += other.score_sum;
        self.score_count = self.score_count.saturating_add(other.score_count);
        self.pass_count = self.pass_count.saturating_add(other.pass_count);
        self.pass_total = self.pass_total.saturating_add(other.pass_total);
        self.hll_traces.merge(&other.hll_traces);
        self.hll_convs.merge(&other.hll_convs);
        self.active_days.extend(other.active_days);
        for (k, (ts, v)) in other.attrs {
            match self.attrs.get(&k) {
                Some((ets, _)) if *ets > ts => {}
                _ => {
                    self.attrs.insert(k, (ts, v));
                }
            }
        }
    }
}

fn decode_entity_acc_row(col_idx: &HashMap<String, usize>, row: &[JsonValue]) -> MergedEntityAcc {
    let get_u64 = |name: &str| -> u64 {
        col_idx
            .get(name)
            .and_then(|&i| row.get(i))
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            .max(0) as u64
    };
    let get_f64 = |name: &str| -> f64 {
        col_idx
            .get(name)
            .and_then(|&i| row.get(i))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0)
    };
    let get_str = |name: &str| -> String {
        col_idx
            .get(name)
            .and_then(|&i| row.get(i))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };

    let hll_traces = col_idx
        .get("hll_traces")
        .and_then(|&i| row.get(i))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .and_then(|b64| HllSketch::from_wire_b64(b64).ok())
        .unwrap_or_default();
    let hll_convs = col_idx
        .get("hll_convs")
        .and_then(|&i| row.get(i))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .and_then(|b64| HllSketch::from_wire_b64(b64).ok())
        .unwrap_or_default();

    let mut active_days = HashSet::new();
    if let Some(JsonValue::Array(arr)) = col_idx
        .get("active_days_json")
        .and_then(|&i| row.get(i))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .and_then(|s| json::parse(s).ok())
    {
        for item in arr {
            if let Some(d) = item.as_i64()
                && d >= 0
            {
                active_days.insert(d as u64);
            }
        }
    }

    let mut attrs = HashMap::new();
    if let Some(JsonValue::Object(obj)) = col_idx
        .get("attrs_json")
        .and_then(|&i| row.get(i))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .and_then(|s| json::parse(s).ok())
    {
        for (k, val) in obj {
            if let Some(pair) = val.as_array()
                && pair.len() == 2
            {
                let ts = pair[0].as_i64().unwrap_or(0).max(0) as u64;
                attrs.insert(k, (ts, pair[1].clone()));
            }
        }
    }

    MergedEntityAcc {
        user_id: get_str("user_id"),
        span_count: get_u64("span_count"),
        error_count: get_u64("error_count"),
        cost_usd: get_f64("cost_usd"),
        input_tokens: get_u64("input_tokens"),
        output_tokens: get_u64("output_tokens"),
        total_tokens: get_u64("total_tokens"),
        first_seen_ns: get_u64("first_seen_ns"),
        last_seen_ns: get_u64("last_seen_ns"),
        score_sum: get_f64("score_sum"),
        score_count: get_u64("score_count"),
        pass_count: get_u64("pass_count"),
        pass_total: get_u64("pass_total"),
        hll_traces,
        hll_convs,
        active_days,
        attrs,
    }
}

fn parse_shuffle_endpoint(endpoint: &str) -> Option<(bool, String, String)> {
    let trimmed = endpoint.trim();
    let raw = trimmed.as_bytes();
    let (use_tls, rest) = if raw
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"https://"))
    {
        (true, &trimmed[8..])
    } else if raw
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"http://"))
    {
        (false, &trimmed[7..])
    } else {
        return None;
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let default_port: u16 = if use_tls { 443 } else { 80 };
    let (host, port) = if let Some(after_lb) = authority.strip_prefix('[') {
        let (h, tail) = after_lb.split_once(']')?;
        let p = if tail.is_empty() {
            default_port
        } else {
            tail.strip_prefix(':')?.parse::<u16>().ok()?
        };
        (format!("[{h}]"), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        (h.to_string(), ps.parse::<u16>().ok()?)
    } else {
        (authority.to_string(), default_port)
    };
    let sni_host = host.trim_matches(['[', ']']).to_string();
    if sni_host.is_empty() || port == 0 {
        return None;
    }
    Some((use_tls, format!("{host}:{port}"), sni_host))
}

fn reserve_shuffle_fanin(
    counter: &AtomicU64,
    cap: u64,
    add: usize,
) -> std::result::Result<(), (u16, String)> {
    let prev = counter.fetch_add(add as u64, Ordering::Relaxed);
    if prev.saturating_add(add as u64) > cap {
        return Err((
            413,
            format!(
                "413 distributed Arrow shuffle fan-in exceeded {} MiB budget",
                cap / (1024 * 1024)
            ),
        ));
    }
    Ok(())
}

fn read_http_response_bounded(
    stream: &mut MaybeTlsStream,
    max_resp_bytes: usize,
    fanin_bytes: &AtomicU64,
    max_fanin: u64,
) -> std::result::Result<(u16, Vec<u8>), (u16, String)> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .map_err(|e| (502, format!("shuffle HTTP status read failed: {e}")))?;
    if n == 0 {
        return Err((502, "shuffle shard closed connection before status line".into()));
    }
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| (502, format!("invalid shuffle HTTP status: {status_line}")))?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    loop {
        let mut line = String::new();
        let ln = reader
            .read_line(&mut line)
            .map_err(|e| (502, format!("shuffle HTTP header read failed: {e}")))?;
        if ln == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim().to_ascii_lowercase();
            if kl == "content-length" {
                content_length = vl.parse::<usize>().ok();
            } else if kl == "transfer-encoding" && vl.contains("chunked") {
                is_chunked = true;
            }
        }
    }

    let mut body = Vec::new();
    if is_chunked {
        loop {
            let mut size_line = String::new();
            let sn = reader
                .read_line(&mut size_line)
                .map_err(|e| (502, format!("shuffle chunk size read failed: {e}")))?;
            if sn == 0 {
                break;
            }
            let hex_part = size_line.split(';').next().unwrap_or("").trim();
            if hex_part.is_empty() {
                continue;
            }
            let chunk_len = usize::from_str_radix(hex_part, 16)
                .map_err(|e| (502, format!("invalid shuffle chunk size '{hex_part}': {e}")))?;
            if chunk_len == 0 {
                let mut crlf = String::new();
                let _ = reader.read_line(&mut crlf);
                break;
            }
            if body.len().saturating_add(chunk_len) > max_resp_bytes {
                return Err((
                    413,
                    format!(
                        "413 shuffle response exceeded {} byte limit",
                        max_resp_bytes
                    ),
                ));
            }
            reserve_shuffle_fanin(fanin_bytes, max_fanin, chunk_len)?;
            let start_off = body.len();
            body.resize(start_off + chunk_len, 0);
            reader
                .read_exact(&mut body[start_off..start_off + chunk_len])
                .map_err(|e| (502, format!("shuffle chunk payload read failed: {e}")))?;
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
    } else if let Some(cl) = content_length {
        if cl > max_resp_bytes {
            return Err((
                413,
                format!(
                    "413 shuffle Content-Length {cl} exceeded {} byte limit",
                    max_resp_bytes
                ),
            ));
        }
        reserve_shuffle_fanin(fanin_bytes, max_fanin, cl)?;
        body.resize(cl, 0);
        reader
            .read_exact(&mut body)
            .map_err(|e| (502, format!("shuffle body read failed: {e}")))?;
    } else {
        let mut buf = [0u8; 16_384];
        loop {
            let rd = reader
                .read(&mut buf)
                .map_err(|e| (502, format!("shuffle EOF body read failed: {e}")))?;
            if rd == 0 {
                break;
            }
            if body.len().saturating_add(rd) > max_resp_bytes {
                return Err((
                    413,
                    format!(
                        "413 shuffle response exceeded {} byte limit",
                        max_resp_bytes
                    ),
                ));
            }
            reserve_shuffle_fanin(fanin_bytes, max_fanin, rd)?;
            body.extend_from_slice(&buf[..rd]);
        }
    }

    Ok((status_code, body))
}

fn collect_table_ref_names(tref: &TableRef, cte_names: &HashSet<String>, out: &mut Vec<String>) {
    match tref {
        TableRef::Subquery(sub) => collect_stmt_table_names(sub, cte_names, out),
        other => {
            let name = table_ref_canonical_name(other);
            if !name.is_empty()
                && !cte_names.contains(&name.to_ascii_lowercase())
                && !out.contains(&name)
            {
                out.push(name);
            }
        }
    }
}

fn collect_stmt_table_names(stmt: &SelectStmt, cte_names: &HashSet<String>, out: &mut Vec<String>) {
    let mut local_ctes = cte_names.clone();
    for cte in &stmt.ctes {
        collect_stmt_table_names(&cte.query, &local_ctes, out);
        local_ctes.insert(cte.name.to_ascii_lowercase());
    }
    collect_table_ref_names(&stmt.from, &local_ctes, out);
    for jc in &stmt.joins {
        collect_table_ref_names(&jc.table, &local_ctes, out);
    }
}

fn stmt_has_wildcard(stmt: &SelectStmt) -> bool {
    if stmt.projections.iter().any(|p| match p {
        SelectItem::Wildcard => true,
        SelectItem::Expr { expr, .. } => match expr {
            Expr::Column(c) => c.trim().ends_with(".*"),
            Expr::Function { name, .. } => name == "__WILDCARD_EXCEPT__",
            _ => false,
        },
    }) {
        return true;
    }
    if stmt.ctes.iter().any(|c| stmt_has_wildcard(&c.query)) {
        return true;
    }
    if let TableRef::Subquery(sub) = &stmt.from
        && stmt_has_wildcard(sub)
    {
        return true;
    }
    for jc in &stmt.joins {
        if let TableRef::Subquery(sub) = &jc.table
            && stmt_has_wildcard(sub)
        {
            return true;
        }
    }
    stmt.set_ops.iter().any(|(_, s)| stmt_has_wildcard(s))
}

fn push_col_ident(raw: &str, out: &mut Vec<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return;
    }
    if trimmed
        .split('.')
        .any(|seg| seg.eq_ignore_ascii_case("attributes"))
        && !out.iter().any(|x| x.eq_ignore_ascii_case("attributes"))
    {
        out.push("attributes".to_string());
    }
    let bare = trimmed
        .rsplit_once('.')
        .map(|(_, c)| c)
        .unwrap_or(trimmed);
    if !bare.is_empty() && bare != "*" && !out.iter().any(|x| x.eq_ignore_ascii_case(bare)) {
        out.push(bare.to_string());
    }
}

fn collect_expr_col_names(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::Column(c) => push_col_ident(c, out),
        Expr::JsonExtract { column, .. } => push_col_ident(column, out),
        Expr::Binary { left, right, .. } => {
            collect_expr_col_names(left, out);
            collect_expr_col_names(right, out);
        }
        Expr::Not(x)
        | Expr::UnaryNeg(x)
        | Expr::Cast { expr: x, .. }
        | Expr::IsNull { expr: x, .. }
        | Expr::CountDistinct(x) => collect_expr_col_names(x, out),
        Expr::InList { expr, .. } | Expr::NotInList { expr, .. } => {
            collect_expr_col_names(expr, out);
        }
        Expr::InSubquery { expr, .. } | Expr::NotInSubquery { expr, .. } => {
            collect_expr_col_names(expr, out);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            collect_expr_col_names(expr, out);
            collect_expr_col_names(low, out);
            collect_expr_col_names(high, out);
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            for (c, v) in branches {
                collect_expr_col_names(c, out);
                collect_expr_col_names(v, out);
            }
            if let Some(e) = else_expr {
                collect_expr_col_names(e, out);
            }
        }
        Expr::Function { args, .. } => {
            for a in args {
                collect_expr_col_names(a, out);
            }
        }
        Expr::Window {
            args,
            partition_by,
            order_by,
            ..
        } => {
            for a in args {
                collect_expr_col_names(a, out);
            }
            for p in partition_by {
                push_col_ident(p, out);
            }
            for ob in order_by {
                push_col_ident(&ob.column, out);
                if let Some(ref e) = ob.expr {
                    collect_expr_col_names(e, out);
                }
            }
        }
        _ => {}
    }
}

fn collect_stmt_col_names(stmt: &SelectStmt, out: &mut Vec<String>) {
    for cte in &stmt.ctes {
        collect_stmt_col_names(&cte.query, out);
    }
    for p in &stmt.projections {
        if let SelectItem::Expr { expr, .. } = p {
            collect_expr_col_names(expr, out);
        }
    }
    if let Some(ref w) = stmt.where_clause {
        collect_expr_col_names(w, out);
    }
    for jc in &stmt.joins {
        if let Some(ref on) = jc.on {
            collect_expr_col_names(on, out);
        }
        if let TableRef::Subquery(sub) = &jc.table {
            collect_stmt_col_names(sub, out);
        }
    }
    for aj in &stmt.array_joins {
        collect_expr_col_names(&aj.expr, out);
    }
    if let TableRef::Subquery(sub) = &stmt.from {
        collect_stmt_col_names(sub, out);
    }
    for g in &stmt.group_by {
        push_col_ident(g, out);
    }
    for ge in &stmt.group_by_exprs {
        collect_expr_col_names(ge, out);
    }
    if let Some(ref h) = stmt.having {
        collect_expr_col_names(h, out);
    }
    for ob in &stmt.order_by {
        push_col_ident(&ob.column, out);
        if let Some(ref e) = ob.expr {
            collect_expr_col_names(e, out);
        }
    }
    if let Some((_, ref by_exprs)) = stmt.limit_by {
        for e in by_exprs {
            collect_expr_col_names(e, out);
        }
    }
    for (_, s) in &stmt.set_ops {
        collect_stmt_col_names(s, out);
    }
}

fn collect_expr_attr_keys(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::JsonExtract { column, path } if column.eq_ignore_ascii_case("attributes") => {
            let clean = path.trim().trim_start_matches("$.").to_string();
            if !clean.is_empty() && !out.contains(&clean) {
                out.push(clean);
            }
        }
        Expr::Column(c) => {
            let cl = c.to_ascii_lowercase();
            if matches!(
                cl.as_str(),
                "project_id"
                    | "org_id"
                    | "workspace_id"
                    | "environment"
                    | "prompt_name"
                    | "prompt_version"
                    | "trace_name"
            ) && !out.contains(&cl)
            {
                out.push(cl);
            }
        }
        Expr::Binary { left, right, .. } => {
            collect_expr_attr_keys(left, out);
            collect_expr_attr_keys(right, out);
        }
        Expr::Not(x)
        | Expr::UnaryNeg(x)
        | Expr::Cast { expr: x, .. }
        | Expr::IsNull { expr: x, .. }
        | Expr::CountDistinct(x) => collect_expr_attr_keys(x, out),
        Expr::InList { expr, .. } | Expr::NotInList { expr, .. } => {
            collect_expr_attr_keys(expr, out);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            collect_expr_attr_keys(expr, out);
            collect_expr_attr_keys(low, out);
            collect_expr_attr_keys(high, out);
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            for (c, v) in branches {
                collect_expr_attr_keys(c, out);
                collect_expr_attr_keys(v, out);
            }
            if let Some(e) = else_expr {
                collect_expr_attr_keys(e, out);
            }
        }
        Expr::Function { args, .. } => {
            for a in args {
                collect_expr_attr_keys(a, out);
            }
        }
        _ => {}
    }
}

fn collect_stmt_attr_keys(stmt: &SelectStmt, out: &mut Vec<String>) {
    for p in &stmt.projections {
        if let SelectItem::Expr { expr, .. } = p {
            collect_expr_attr_keys(expr, out);
        }
    }
    if let Some(ref w) = stmt.where_clause {
        collect_expr_attr_keys(w, out);
    }
    for ge in &stmt.group_by_exprs {
        collect_expr_attr_keys(ge, out);
    }
    if let Some(ref h) = stmt.having {
        collect_expr_attr_keys(h, out);
    }
    for ob in &stmt.order_by {
        if let Some(ref e) = ob.expr {
            collect_expr_attr_keys(e, out);
        }
    }
}

// ---------------------------------------------------------------------------
// Hash-Repartitioned Parallel & Grace-Spill Multi-Shard Arbitrary-Key Joins
// ---------------------------------------------------------------------------

fn split_and_conjuncts_shuffle(expr: &Expr, out: &mut Vec<Expr>) {
    if let Expr::Binary {
        left,
        op: BinOp::And,
        right,
    } = expr
    {
        split_and_conjuncts_shuffle(left, out);
        split_and_conjuncts_shuffle(right, out);
    } else {
        out.push(expr.clone());
    }
}

#[inline]
fn normalize_shuffle_key_cell(v: &JsonValue, is_tid: bool) -> JsonValue {
    if is_tid && let JsonValue::String(s) = v {
        if s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return JsonValue::String(s.clone());
        }
        if let Ok(tid) = TraceId::from_hex(s) {
            return JsonValue::String(tid.to_hex());
        }
    }
    v.clone()
}

fn qualify_row_with_alias(
    cols: &[String],
    vals: &[JsonValue],
    alias: Option<&str>,
) -> BTreeMap<String, JsonValue> {
    let mut m = BTreeMap::new();
    let pfx = alias.map(|a| format!("{a}."));
    for (c, v) in cols.iter().zip(vals.iter()) {
        m.insert(c.clone(), v.clone());
        if let Some(ref p) = pfx {
            let mut qk = String::with_capacity(p.len() + c.len());
            qk.push_str(p);
            qk.push_str(c);
            m.insert(qk, v.clone());
        }
    }
    m
}

fn merge_qualified_pair(
    left_cols: &[String],
    left_vals: &[JsonValue],
    left_alias: Option<&str>,
    right_cols: &[String],
    right_vals: &[JsonValue],
    right_alias: Option<&str>,
) -> BTreeMap<String, JsonValue> {
    let mut out = qualify_row_with_alias(left_cols, left_vals, left_alias);
    let r_pfx = right_alias.map(|a| format!("{a}."));
    for (c, v) in right_cols.iter().zip(right_vals.iter()) {
        out.entry(c.clone()).or_insert_with(|| v.clone());
        if let Some(ref p) = r_pfx {
            let mut qk = String::with_capacity(p.len() + c.len());
            qk.push_str(p);
            qk.push_str(c);
            out.insert(qk, v.clone());
        }
    }
    out
}

#[inline]
fn pack_sparse_rowmap(
    row: &mut BTreeMap<String, JsonValue>,
    col_idx: &HashMap<String, usize>,
    ncols: usize,
) -> Vec<JsonValue> {
    let mask_words = ncols.div_ceil(64);
    let mut vals = Vec::with_capacity(ncols + mask_words);
    vals.resize(ncols, JsonValue::Null);
    vals.resize(ncols + mask_words, JsonValue::Int(0));
    for (k, v) in row.iter_mut() {
        if let Some(&ci) = col_idx.get(k) {
            vals[ci] = std::mem::replace(v, JsonValue::Null);
            if let JsonValue::Int(ref mut bits) = vals[ncols + (ci >> 6)] {
                *bits |= (1u64 << (ci & 63)) as i64;
            }
        }
    }
    vals
}

#[inline]
fn sparse_row_col_present(vals: &[JsonValue], ncols: usize, ci: usize) -> bool {
    match vals.get(ncols + (ci >> 6)) {
        Some(JsonValue::Int(bits)) => (((*bits as u64) >> (ci & 63)) & 1) != 0,
        _ => true,
    }
}

fn qualify_sparse_row_with_alias(
    cols: &[String],
    vals: &[JsonValue],
    alias: Option<&str>,
) -> BTreeMap<String, JsonValue> {
    let mut m = BTreeMap::new();
    let ncols = cols.len();
    let pfx = alias.map(|a| format!("{a}."));
    for (ci, c) in cols.iter().enumerate() {
        if !sparse_row_col_present(vals, ncols, ci) {
            continue;
        }
        let v = &vals[ci];
        m.insert(c.clone(), v.clone());
        if let Some(ref p) = pfx {
            let mut qk = String::with_capacity(p.len() + c.len());
            qk.push_str(p);
            qk.push_str(c);
            m.insert(qk, v.clone());
        }
    }
    m
}

fn merge_sparse_qualified_pair(
    left_cols: &[String],
    left_vals: &[JsonValue],
    left_alias: Option<&str>,
    right_cols: &[String],
    right_vals: &[JsonValue],
    right_alias: Option<&str>,
) -> BTreeMap<String, JsonValue> {
    let mut out = qualify_sparse_row_with_alias(left_cols, left_vals, left_alias);
    let r_ncols = right_cols.len();
    let r_pfx = right_alias.map(|a| format!("{a}."));
    for (ci, c) in right_cols.iter().enumerate() {
        if !sparse_row_col_present(right_vals, r_ncols, ci) {
            continue;
        }
        let v = &right_vals[ci];
        out.entry(c.clone()).or_insert_with(|| v.clone());
        if let Some(ref p) = r_pfx {
            let mut qk = String::with_capacity(p.len() + c.len());
            qk.push_str(p);
            qk.push_str(c);
            out.insert(qk, v.clone());
        }
    }
    out
}

fn merge_rowmaps_with_right_alias(
    left: &BTreeMap<String, JsonValue>,
    right: &BTreeMap<String, JsonValue>,
    right_alias: Option<&str>,
) -> BTreeMap<String, JsonValue> {
    let mut out = left.clone();
    let r_pfx = right_alias.map(|a| format!("{a}."));
    for (k, v) in right {
        out.entry(k.clone()).or_insert_with(|| v.clone());
        if let Some(ref p) = r_pfx {
            let mut qk = String::with_capacity(p.len() + k.len());
            qk.push_str(p);
            qk.push_str(k);
            out.insert(qk, v.clone());
        }
    }
    out
}

fn qualify_rowmap_with_alias(
    row: &BTreeMap<String, JsonValue>,
    alias: Option<&str>,
) -> BTreeMap<String, JsonValue> {
    let mut q = row.clone();
    if let Some(al) = alias {
        for (k, v) in row {
            q.insert(format!("{al}.{k}"), v.clone());
        }
    }
    q
}

fn estimate_rowmap_mem_bytes(row: &BTreeMap<String, JsonValue>) -> usize {
    let mut bytes = 64usize;
    for (k, v) in row {
        bytes = bytes.saturating_add(k.len().saturating_add(approx_json_bytes(v)));
    }
    bytes
}

type DecodedTabularResult = std::result::Result<(Vec<String>, Vec<Vec<JsonValue>>), (u16, String)>;
type RowMapJoinResult =
    std::result::Result<(Vec<BTreeMap<String, JsonValue>>, ShuffleJoinMetrics), (u16, String)>;
type KeyedRowMapPartitions = Vec<Vec<(Vec<JoinKeyAtom>, BTreeMap<String, JsonValue>)>>;

fn decode_ipc_blobs_into_rows(
    blobs: &[Vec<u8>],
    max_rows: usize,
    max_fanin_bytes: usize,
) -> DecodedTabularResult {
    let mut unified_cols: Vec<String> = Vec::new();
    let mut col_to_idx: HashMap<String, usize> = HashMap::new();
    let mut unified_rows: Vec<Vec<JsonValue>> = Vec::new();

    for raw in blobs {
        let (cols, rows) =
            decode_arrow_ipc_to_rows_bounded(raw, max_rows, max_fanin_bytes).map_err(|e| {
                let msg = e.to_string();
                (if msg.contains("413") { 413 } else { 502 }, msg)
            })?;
        if unified_rows.len().saturating_add(rows.len()) > max_rows {
            return Err((
                413,
                format!("413 distributed shuffle join exceeded {max_rows} row cap"),
            ));
        }
        let mut shard_map: Vec<usize> = Vec::with_capacity(cols.len());
        let mut added_col = false;
        for c in cols {
            if let Some(&idx) = col_to_idx.get(&c) {
                shard_map.push(idx);
            } else {
                let idx = unified_cols.len();
                col_to_idx.insert(c.clone(), idx);
                unified_cols.push(c);
                shard_map.push(idx);
                added_col = true;
            }
        }
        if added_col {
            let new_w = unified_cols.len();
            for existing in &mut unified_rows {
                existing.resize(new_w, JsonValue::Null);
            }
        }
        let width = unified_cols.len();
        let identity = shard_map.len() == width
            && shard_map.iter().enumerate().all(|(i, &dst)| i == dst);
        if identity {
            unified_rows.extend(rows);
        } else {
            for r in rows {
                let mut aligned = vec![JsonValue::Null; width];
                for (val, &dst) in r.into_iter().zip(&shard_map) {
                    aligned[dst] = val;
                }
                unified_rows.push(aligned);
            }
        }
    }
    Ok((unified_cols, unified_rows))
}

/// Join left and right tables streamed as Apache Arrow IPC blobs from `N` shards on arbitrary
/// multi-column equi-join keys `key_pairs: &[(left_col, right_col)]`.
///
/// - Deterministically hash-repartitions both Arrow IPC streams by `hash(join_key) % P`
///   using canonical SQL equality (`NULL != NULL` never matches; `Int(5) == Float(5.0)`).
/// - Automatically routes through [`ExternalGraceHashJoin`] (32 BLAKE3 partitions, LZ4 +
///   CRC32C + optional KMS AEAD encryption) when combined payload approaches `spill_budget_bytes`
///   or `max_fanin_bytes / 2` and `spill_dir` is configured!
/// - Executes all `P` hash partitions in parallel across worker threads (`std::thread::scope`)
///   when fitting within memory budget.
/// - Supports `INNER`, `LEFT`, `RIGHT`, `FULL`, `SEMI`, and `ANTI` equi-joins with exact
///   SQL NULL and duplicate semantics!
#[allow(clippy::type_complexity)]
pub fn execute_repartitioned_ipc_join(
    left_shard_ipc_streams: &[Vec<u8>],
    right_shard_ipc_streams: &[Vec<u8>],
    key_pairs: &[(String, String)],
    join_kind: ShuffleJoinKind,
    left_alias: Option<&str>,
    right_alias: Option<&str>,
    cfg: &ShuffleJoinConfig,
) -> std::result::Result<(Vec<String>, Vec<BTreeMap<String, JsonValue>>, ShuffleJoinMetrics), (u16, String)>
{
    if key_pairs.is_empty() || join_kind == ShuffleJoinKind::Cross {
        return Err((
            400,
            "execute_repartitioned_ipc_join requires at least one equi-join key pair".into(),
        ));
    }
    let Some(grace_kind) = join_kind.to_grace_join_type() else {
        return Err((400, "unsupported join kind for hash-repartitioned join".into()));
    };

    let (left_cols, left_rows) =
        decode_ipc_blobs_into_rows(left_shard_ipc_streams, cfg.max_rows, cfg.max_fanin_bytes)?;
    let (right_cols, right_rows) =
        decode_ipc_blobs_into_rows(right_shard_ipc_streams, cfg.max_rows, cfg.max_fanin_bytes)?;

    let left_count = left_rows.len();
    let right_count = right_rows.len();

    let mut merged_cols = left_cols.clone();
    if !matches!(join_kind, ShuffleJoinKind::Semi | ShuffleJoinKind::Anti) {
        for c in &right_cols {
            if !merged_cols.contains(c) {
                merged_cols.push(c.clone());
            }
        }
    }

    let find_col_idx = |cols: &[String], name: &str| -> Option<usize> {
        let bare = name.rsplit_once('.').map(|(_, c)| c).unwrap_or(name);
        cols.iter()
            .position(|c| c.eq_ignore_ascii_case(name) || c.eq_ignore_ascii_case(bare))
    };
    let key_specs: Vec<(Option<usize>, Option<usize>, bool)> = key_pairs
        .iter()
        .map(|(lc, rc)| {
            let li = find_col_idx(&left_cols, lc);
            let ri = find_col_idx(&right_cols, rc);
            let is_tid = lc
                .rsplit('.')
                .next()
                .unwrap_or(lc)
                .eq_ignore_ascii_case("trace_id")
                || rc
                    .rsplit('.')
                    .next()
                    .unwrap_or(rc)
                    .eq_ignore_ascii_case("trace_id");
            (li, ri, is_tid)
        })
        .collect();

    let total_ipc_bytes: usize = left_shard_ipc_streams
        .iter()
        .chain(right_shard_ipc_streams.iter())
        .map(Vec::len)
        .sum();
    let est_build_bytes = right_rows
        .iter()
        .take(16)
        .map(|r| 32 + r.iter().map(approx_json_bytes).sum::<usize>())
        .sum::<usize>()
        .checked_div(right_rows.len().clamp(1, 16))
        .unwrap_or(64)
        .saturating_mul(right_rows.len());
    let should_spill = cfg.spill_dir.is_some()
        && (est_build_bytes >= cfg.spill_budget_bytes
            || total_ipc_bytes.saturating_mul(2) >= cfg.spill_budget_bytes
            || total_ipc_bytes >= cfg.max_fanin_bytes / 2);

    if should_spill && let Some(ref spill_base) = cfg.spill_dir {
        let mut grace =
            ExternalGraceHashJoin::with_partitions(spill_base, grace_kind, cfg.spill_budget_bytes, cfg.num_partitions.max(2))
                .with_key_ring(cfg.spill_key_ring.clone())
                .with_widths(left_cols.len(), right_cols.len());
        for rr in right_rows {
            let mut key = Vec::with_capacity(key_specs.len());
            for &(_, ri_opt, is_tid) in &key_specs {
                let cell = ri_opt
                    .and_then(|i| rr.get(i))
                    .map(|v| normalize_shuffle_key_cell(v, is_tid))
                    .unwrap_or(JsonValue::Null);
                key.push(cell);
            }
            grace
                .push_build(key, rr)
                .map_err(|e| (e.http_status(), e.to_string()))?;
        }
        for lr in left_rows {
            let mut key = Vec::with_capacity(key_specs.len());
            for &(li_opt, _, is_tid) in &key_specs {
                let cell = li_opt
                    .and_then(|i| lr.get(i))
                    .map(|v| normalize_shuffle_key_cell(v, is_tid))
                    .unwrap_or(JsonValue::Null);
                key.push(cell);
            }
            grace
                .push_probe(key, lr)
                .map_err(|e| (e.http_status(), e.to_string()))?;
        }

        let mut out_rows: Vec<BTreeMap<String, JsonValue>> = Vec::new();
        let gm = grace
            .finish_each(|l_opt, r_opt| {
                match (l_opt, r_opt) {
                    (Some(lv), Some(rv)) => {
                        out_rows.push(merge_qualified_pair(
                            &left_cols,
                            lv,
                            left_alias,
                            &right_cols,
                            rv,
                            right_alias,
                        ));
                    }
                    (Some(lv), None) => {
                        out_rows.push(qualify_row_with_alias(&left_cols, lv, left_alias));
                    }
                    (None, Some(rv)) => {
                        out_rows.push(qualify_row_with_alias(&right_cols, rv, right_alias));
                    }
                    (None, None) => {}
                }
                Ok(())
            })
            .map_err(|e| (e.http_status(), e.to_string()))?;

        let metrics = ShuffleJoinMetrics {
            partitions: gm.partitions,
            spilled: gm.spilled,
            spilled_bytes: gm.spilled_bytes,
            left_rows: left_count,
            right_rows: right_count,
            output_rows: out_rows.len(),
        };
        return Ok((merged_cols, out_rows, metrics));
    }

    // Parallel in-memory hash-repartitioned execution across `P` BLAKE3 buckets!
    let p = cfg.num_partitions.clamp(1, 64);
    let mut left_parts: Vec<Vec<(Vec<JoinKeyAtom>, Vec<JsonValue>)>> =
        (0..p).map(|_| Vec::new()).collect();
    let mut right_parts: Vec<Vec<(Vec<JoinKeyAtom>, Vec<JsonValue>)>> =
        (0..p).map(|_| Vec::new()).collect();
    let mut null_left: Vec<Vec<JsonValue>> = Vec::new();
    let mut null_right: Vec<Vec<JsonValue>> = Vec::new();

    let keep_null_left = matches!(
        join_kind,
        ShuffleJoinKind::Left | ShuffleJoinKind::Full | ShuffleJoinKind::Anti
    );
    let keep_null_right = matches!(join_kind, ShuffleJoinKind::Right | ShuffleJoinKind::Full);

    for rr in right_rows {
        let mut raw_key = Vec::with_capacity(key_specs.len());
        for &(_, ri_opt, is_tid) in &key_specs {
            let cell = ri_opt
                .and_then(|i| rr.get(i))
                .map(|v| normalize_shuffle_key_cell(v, is_tid))
                .unwrap_or(JsonValue::Null);
            raw_key.push(cell);
        }
        if let Some(ck) = canonicalize_join_key(&raw_key) {
            let pid = blake3_join_partition(&ck, p);
            right_parts[pid].push((ck, rr));
        } else if keep_null_right {
            null_right.push(rr);
        }
    }

    for lr in left_rows {
        let mut raw_key = Vec::with_capacity(key_specs.len());
        for &(li_opt, _, is_tid) in &key_specs {
            let cell = li_opt
                .and_then(|i| lr.get(i))
                .map(|v| normalize_shuffle_key_cell(v, is_tid))
                .unwrap_or(JsonValue::Null);
            raw_key.push(cell);
        }
        if let Some(ck) = canonicalize_join_key(&raw_key) {
            let pid = blake3_join_partition(&ck, p);
            left_parts[pid].push((ck, lr));
        } else if keep_null_left {
            null_left.push(lr);
        }
    }

    let join_one_partition = |lp: &[(Vec<JoinKeyAtom>, Vec<JsonValue>)],
                              rp: &[(Vec<JoinKeyAtom>, Vec<JsonValue>)]|
     -> Vec<BTreeMap<String, JsonValue>> {
        let mut out = Vec::new();
        if lp.is_empty() && rp.is_empty() {
            return out;
        }
        if rp.is_empty() {
            if keep_null_left {
                for (_, lrow) in lp {
                    out.push(qualify_row_with_alias(&left_cols, lrow, left_alias));
                }
            }
            return out;
        }
        if lp.is_empty() {
            if keep_null_right {
                for (_, rrow) in rp {
                    out.push(qualify_row_with_alias(&right_cols, rrow, right_alias));
                }
            }
            return out;
        }

        let mut rmap: HashMap<&[JoinKeyAtom], Vec<usize>> = HashMap::with_capacity(rp.len());
        for (ri, (rk, _)) in rp.iter().enumerate() {
            rmap.entry(rk.as_slice()).or_default().push(ri);
        }
        let mut r_matched = if keep_null_right {
            vec![false; rp.len()]
        } else {
            Vec::new()
        };

        for (lk, lrow) in lp {
            if let Some(matches) = rmap.get(lk.as_slice()) {
                match join_kind {
                    ShuffleJoinKind::Semi => {
                        out.push(qualify_row_with_alias(&left_cols, lrow, left_alias));
                    }
                    ShuffleJoinKind::Anti => {}
                    ShuffleJoinKind::Inner
                    | ShuffleJoinKind::Left
                    | ShuffleJoinKind::Right
                    | ShuffleJoinKind::Full => {
                        for &ri in matches {
                            if keep_null_right {
                                r_matched[ri] = true;
                            }
                            out.push(merge_qualified_pair(
                                &left_cols,
                                lrow,
                                left_alias,
                                &right_cols,
                                &rp[ri].1,
                                right_alias,
                            ));
                        }
                    }
                    ShuffleJoinKind::Cross => {}
                }
            } else if keep_null_left {
                out.push(qualify_row_with_alias(&left_cols, lrow, left_alias));
            }
        }
        if keep_null_right {
            for (ri, (_, rrow)) in rp.iter().enumerate() {
                if !r_matched[ri] {
                    out.push(qualify_row_with_alias(&right_cols, rrow, right_alias));
                }
            }
        }
        out
    };

    let hw = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    let workers = p.min(hw).clamp(1, MAX_SHUFFLE_WORKERS);
    let mut out_rows: Vec<BTreeMap<String, JsonValue>> = if workers <= 1 {
        let mut combined = Vec::new();
        for pid in 0..p {
            combined.extend(join_one_partition(&left_parts[pid], &right_parts[pid]));
        }
        combined
    } else {
        let next_pid = AtomicUsize::new(0);
        let lp_ref = &left_parts;
        let rp_ref = &right_parts;
        let worker_chunks: Vec<Vec<BTreeMap<String, JsonValue>>> = thread::scope(|scope| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    let counter = &next_pid;
                    let f = &join_one_partition;
                    scope.spawn(move || {
                        let mut local = Vec::new();
                        loop {
                            let pid = counter.fetch_add(1, Ordering::Relaxed);
                            if pid >= p {
                                break;
                            }
                            local.extend(f(&lp_ref[pid], &rp_ref[pid]));
                        }
                        local
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("shuffle join partition worker panicked"))
                .collect()
        });
        let total: usize = worker_chunks.iter().map(Vec::len).sum();
        let mut combined = Vec::with_capacity(total + null_left.len() + null_right.len());
        for chunk in worker_chunks {
            combined.extend(chunk);
        }
        combined
    };

    if keep_null_left {
        for lrow in null_left {
            out_rows.push(qualify_row_with_alias(&left_cols, &lrow, left_alias));
        }
    }
    if keep_null_right {
        for rrow in null_right {
            out_rows.push(qualify_row_with_alias(&right_cols, &rrow, right_alias));
        }
    }

    let metrics = ShuffleJoinMetrics {
        partitions: p,
        spilled: false,
        spilled_bytes: 0,
        left_rows: left_count,
        right_rows: right_count,
        output_rows: out_rows.len(),
    };
    Ok((merged_cols, out_rows, metrics))
}

fn execute_repartitioned_rowmap_join(
    left_rows: Vec<BTreeMap<String, JsonValue>>,
    right_rows: Vec<BTreeMap<String, JsonValue>>,
    jc: &JoinClause,
    cfg: &ShuffleJoinConfig,
) -> RowMapJoinResult {
    let join_kind = ShuffleJoinKind::from(jc.kind);
    let left_count = left_rows.len();
    let right_count = right_rows.len();
    let r_alias = jc.alias.as_deref();

    if let Some(ref on_cond) = jc.on
        && let Some(grace_kind) = join_kind.to_grace_join_type()
    {
        let mut conjuncts = Vec::new();
        split_and_conjuncts_shuffle(on_cond, &mut conjuncts);
        let mut eq_pairs: Vec<(String, String)> = Vec::new();
        let mut residuals: Vec<Expr> = Vec::new();
        for conj in conjuncts {
            if let Expr::Binary {
                left: l_expr,
                op: BinOp::Eq,
                right: r_expr,
            } = &conj
                && let (Expr::Column(c1), Expr::Column(c2)) = (l_expr.as_ref(), r_expr.as_ref())
            {
                eq_pairs.push((c1.clone(), c2.clone()));
            } else {
                residuals.push(conj);
            }
        }

        if !eq_pairs.is_empty() {
            let r_pfx_opt = r_alias.map(|al| format!("{}.", al.to_ascii_lowercase()));
            let strip_r_pfx = |c: &str| -> String {
                if let Some(ref rp) = r_pfx_opt
                    && c.to_ascii_lowercase().starts_with(rp)
                {
                    return c[rp.len()..].to_string();
                }
                c.to_string()
            };
            let mut oriented: Vec<(String, String, String, bool)> =
                Vec::with_capacity(eq_pairs.len());
            for (c1, c2) in eq_pairs {
                let right_uses_c2 = if let Some(ref rp) = r_pfx_opt {
                    if c2.to_ascii_lowercase().starts_with(rp)
                        && !c1.to_ascii_lowercase().starts_with(rp)
                    {
                        true
                    } else if c1.to_ascii_lowercase().starts_with(rp)
                        && !c2.to_ascii_lowercase().starts_with(rp)
                    {
                        false
                    } else {
                        let b1 = strip_r_pfx(&c1);
                        let b2 = strip_r_pfx(&c2);
                        right_rows
                            .first()
                            .map(|r| {
                                r.contains_key(&c2)
                                    || r.contains_key(&b2)
                                    || (!r.contains_key(&c1) && !r.contains_key(&b1))
                            })
                            .unwrap_or(true)
                    }
                } else {
                    right_rows
                        .first()
                        .map(|r| r.contains_key(&c2) || !r.contains_key(&c1))
                        .unwrap_or(true)
                };
                let (l_col, r_col) = if right_uses_c2 { (c1, c2) } else { (c2, c1) };
                let r_bare = strip_r_pfx(&r_col);
                let is_tid = l_col
                    .rsplit('.')
                    .next()
                    .unwrap_or(&l_col)
                    .eq_ignore_ascii_case("trace_id")
                    || r_bare.eq_ignore_ascii_case("trace_id");
                oriented.push((l_col, r_col, r_bare, is_tid));
            }

            let est_right_bytes = if right_rows.is_empty() {
                0usize
            } else {
                let sc = right_rows.len().min(8);
                let step = (right_rows.len() / sc).max(1);
                let sum: usize = (0..sc)
                    .map(|k| estimate_rowmap_mem_bytes(&right_rows[(k * step).min(right_rows.len() - 1)]))
                    .sum();
                (sum / sc).max(64).saturating_mul(right_rows.len())
            };

            // Route through `ExternalGraceHashJoin` when build payload exceeds spill budget!
            if let Some(ref spill_base) = cfg.spill_dir
                && est_right_bytes > cfg.spill_budget_bytes
                && !right_rows.is_empty()
            {
                let mut left_cols: Vec<String> = Vec::new();
                let mut left_col_idx: HashMap<String, usize> = HashMap::new();
                for r in &left_rows {
                    for k in r.keys() {
                        if !left_col_idx.contains_key(k) {
                            let idx = left_cols.len();
                            left_cols.push(k.clone());
                            left_col_idx.insert(k.clone(), idx);
                        }
                    }
                }
                let mut right_cols: Vec<String> = Vec::new();
                let mut right_col_idx: HashMap<String, usize> = HashMap::new();
                for r in &right_rows {
                    for k in r.keys() {
                        if !right_col_idx.contains_key(k) {
                            let idx = right_cols.len();
                            right_cols.push(k.clone());
                            right_col_idx.insert(k.clone(), idx);
                        }
                    }
                }

                let l_w = left_cols.len();
                let r_w = right_cols.len();
                let mut grace = ExternalGraceHashJoin::with_partitions(
                    spill_base,
                    grace_kind,
                    cfg.spill_budget_bytes,
                    cfg.num_partitions.max(2),
                )
                .with_key_ring(cfg.spill_key_ring.clone())
                .with_widths(l_w + l_w.div_ceil(64), r_w + r_w.div_ceil(64));

                for mut rr in right_rows {
                    let mut key = Vec::with_capacity(oriented.len());
                    for (_, r_col, r_bare, is_tid) in &oriented {
                        let cell = rr
                            .get(r_bare)
                            .or_else(|| rr.get(r_col))
                            .map(|v| normalize_shuffle_key_cell(v, *is_tid))
                            .unwrap_or(JsonValue::Null);
                        key.push(cell);
                    }
                    let vals = pack_sparse_rowmap(&mut rr, &right_col_idx, r_w);
                    grace
                        .push_build(key, vals)
                        .map_err(|e| (e.http_status(), e.to_string()))?;
                }

                for mut lr in left_rows {
                    let mut key = Vec::with_capacity(oriented.len());
                    for (l_col, _, _, is_tid) in &oriented {
                        let cell = lr
                            .get(l_col)
                            .map(|v| normalize_shuffle_key_cell(v, *is_tid))
                            .unwrap_or(JsonValue::Null);
                        key.push(cell);
                    }
                    let vals = pack_sparse_rowmap(&mut lr, &left_col_idx, l_w);
                    grace
                        .push_probe(key, vals)
                        .map_err(|e| (e.http_status(), e.to_string()))?;
                }

                let mut out_rows = Vec::new();
                let gm = grace
                    .finish_each_filtered(
                        |lv, rv| {
                            if residuals.is_empty() {
                                return true;
                            }
                            let merged = merge_sparse_qualified_pair(
                                &left_cols, lv, None, &right_cols, rv, r_alias,
                            );
                            residuals.iter().all(|p| eval_expr_bool_row(p, &merged))
                        },
                        |l_opt, r_opt| {
                            match (l_opt, r_opt) {
                                (Some(lv), Some(rv)) => {
                                    out_rows.push(merge_sparse_qualified_pair(
                                        &left_cols, lv, None, &right_cols, rv, r_alias,
                                    ));
                                }
                                (Some(lv), None) => {
                                    out_rows.push(qualify_sparse_row_with_alias(&left_cols, lv, None));
                                }
                                (None, Some(rv)) => {
                                    out_rows.push(qualify_sparse_row_with_alias(
                                        &right_cols,
                                        rv,
                                        r_alias,
                                    ));
                                }
                                (None, None) => {}
                            }
                            Ok(())
                        },
                    )
                    .map_err(|e| (e.http_status(), e.to_string()))?;

                return Ok((
                    out_rows,
                    ShuffleJoinMetrics {
                        partitions: gm.partitions,
                        spilled: gm.spilled,
                        spilled_bytes: gm.spilled_bytes,
                        left_rows: left_count,
                        right_rows: right_count,
                        output_rows: gm.output_rows as usize,
                    },
                ));
            }

            // Parallel hash-repartitioned execution over `P` BLAKE3 buckets!
            let p = cfg.num_partitions.clamp(1, 64);
            let keep_null_left = matches!(
                join_kind,
                ShuffleJoinKind::Left | ShuffleJoinKind::Full | ShuffleJoinKind::Anti
            );
            let keep_null_right =
                matches!(join_kind, ShuffleJoinKind::Right | ShuffleJoinKind::Full);

            let mut left_parts: KeyedRowMapPartitions = (0..p).map(|_| Vec::new()).collect();
            let mut right_parts: KeyedRowMapPartitions = (0..p).map(|_| Vec::new()).collect();
            let mut null_left: Vec<BTreeMap<String, JsonValue>> = Vec::new();
            let mut null_right: Vec<BTreeMap<String, JsonValue>> = Vec::new();

            for rr in right_rows {
                let mut raw_key = Vec::with_capacity(oriented.len());
                for (_, r_col, r_bare, is_tid) in &oriented {
                    let cell = rr
                        .get(r_bare)
                        .or_else(|| rr.get(r_col))
                        .map(|v| normalize_shuffle_key_cell(v, *is_tid))
                        .unwrap_or(JsonValue::Null);
                    raw_key.push(cell);
                }
                if let Some(ck) = canonicalize_join_key(&raw_key) {
                    let pid = blake3_join_partition(&ck, p);
                    right_parts[pid].push((ck, rr));
                } else if keep_null_right {
                    null_right.push(rr);
                }
            }

            for lr in left_rows {
                let mut raw_key = Vec::with_capacity(oriented.len());
                for (l_col, _, _, is_tid) in &oriented {
                    let cell = lr
                        .get(l_col)
                        .map(|v| normalize_shuffle_key_cell(v, *is_tid))
                        .unwrap_or(JsonValue::Null);
                    raw_key.push(cell);
                }
                if let Some(ck) = canonicalize_join_key(&raw_key) {
                    let pid = blake3_join_partition(&ck, p);
                    left_parts[pid].push((ck, lr));
                } else if keep_null_left {
                    null_left.push(lr);
                }
            }

            let residuals_ref = &residuals;
            let join_part = |lp: &[(Vec<JoinKeyAtom>, BTreeMap<String, JsonValue>)],
                             rp: &[(Vec<JoinKeyAtom>, BTreeMap<String, JsonValue>)]|
             -> Vec<BTreeMap<String, JsonValue>> {
                let mut out = Vec::new();
                if lp.is_empty() && rp.is_empty() {
                    return out;
                }
                if rp.is_empty() {
                    if keep_null_left {
                        for (_, lr) in lp {
                            out.push(lr.clone());
                        }
                    }
                    return out;
                }
                if lp.is_empty() {
                    if keep_null_right {
                        for (_, rr) in rp {
                            out.push(qualify_rowmap_with_alias(rr, r_alias));
                        }
                    }
                    return out;
                }

                let mut rmap: HashMap<&[JoinKeyAtom], Vec<usize>> = HashMap::with_capacity(rp.len());
                for (ri, (rk, _)) in rp.iter().enumerate() {
                    rmap.entry(rk.as_slice()).or_default().push(ri);
                }
                let mut r_matched = if keep_null_right {
                    vec![false; rp.len()]
                } else {
                    Vec::new()
                };

                for (lk, lrow) in lp {
                    let mut any = false;
                    if let Some(matches) = rmap.get(lk.as_slice()) {
                        for &ri in matches {
                            let merged = merge_rowmaps_with_right_alias(lrow, &rp[ri].1, r_alias);
                            if residuals_ref.is_empty()
                                || residuals_ref.iter().all(|p| eval_expr_bool_row(p, &merged))
                            {
                                any = true;
                                if keep_null_right {
                                    r_matched[ri] = true;
                                }
                                match join_kind {
                                    ShuffleJoinKind::Semi => {
                                        out.push(lrow.clone());
                                        break;
                                    }
                                    ShuffleJoinKind::Anti => break,
                                    _ => out.push(merged),
                                }
                            }
                        }
                    }
                    if !any && keep_null_left {
                        out.push(lrow.clone());
                    }
                }
                if keep_null_right {
                    for (ri, (_, rr)) in rp.iter().enumerate() {
                        if !r_matched[ri] {
                            out.push(qualify_rowmap_with_alias(rr, r_alias));
                        }
                    }
                }
                out
            };

            let hw = thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2);
            let workers = p.min(hw).clamp(1, MAX_SHUFFLE_WORKERS);
            let mut out_rows = if workers <= 1 || left_count.saturating_add(right_count) < 256 {
                let mut combined = Vec::new();
                for pid in 0..p {
                    combined.extend(join_part(&left_parts[pid], &right_parts[pid]));
                }
                combined
            } else {
                let next_pid = AtomicUsize::new(0);
                let lp_ref = &left_parts;
                let rp_ref = &right_parts;
                let chunks: Vec<Vec<BTreeMap<String, JsonValue>>> = thread::scope(|scope| {
                    let handles: Vec<_> = (0..workers)
                        .map(|_| {
                            let counter = &next_pid;
                            let f = &join_part;
                            scope.spawn(move || {
                                let mut local = Vec::new();
                                loop {
                                    let pid = counter.fetch_add(1, Ordering::Relaxed);
                                    if pid >= p {
                                        break;
                                    }
                                    local.extend(f(&lp_ref[pid], &rp_ref[pid]));
                                }
                                local
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("shuffle rowmap join worker panicked"))
                        .collect()
                });
                let total: usize = chunks.iter().map(Vec::len).sum();
                let mut combined = Vec::with_capacity(total + null_left.len() + null_right.len());
                for ch in chunks {
                    combined.extend(ch);
                }
                combined
            };

            if keep_null_left {
                out_rows.extend(null_left);
            }
            if keep_null_right {
                for rr in null_right {
                    out_rows.push(qualify_rowmap_with_alias(&rr, r_alias));
                }
            }
            let out_len = out_rows.len();
            return Ok((
                out_rows,
                ShuffleJoinMetrics {
                    partitions: p,
                    spilled: false,
                    spilled_bytes: 0,
                    left_rows: left_count,
                    right_rows: right_count,
                    output_rows: out_len,
                },
            ));
        }
    }

    // Fallback nested-loop join for `CROSS JOIN` or pure non-equi `ON` predicates.
    let mut out = Vec::new();
    let mut right_matched = vec![false; right_rows.len()];
    for l in &left_rows {
        let mut any = false;
        for (ri, r) in right_rows.iter().enumerate() {
            let merged = merge_rowmaps_with_right_alias(l, r, r_alias);
            let ok = match &jc.on {
                Some(cond) => eval_expr_bool_row(cond, &merged),
                None => true,
            };
            if ok {
                any = true;
                right_matched[ri] = true;
                out.push(merged);
            }
        }
        if !any && matches!(jc.kind, JoinKind::Left | JoinKind::Full) {
            out.push(l.clone());
        }
    }
    if matches!(jc.kind, JoinKind::Right | JoinKind::Full) {
        for (ri, r) in right_rows.iter().enumerate() {
            if !right_matched[ri] {
                out.push(qualify_rowmap_with_alias(r, r_alias));
            }
        }
    }
    let out_len = out.len();
    Ok((
        out,
        ShuffleJoinMetrics {
            partitions: 1,
            spilled: false,
            spilled_bytes: 0,
            left_rows: left_count,
            right_rows: right_count,
            output_rows: out_len,
        },
    ))
}

/// Execute a full multi-way arbitrary-key SQL `SelectStmt` (`CTEs`, `JOIN`s, `WHERE`, `GROUP BY`,
/// `HAVING`, `ORDER BY`, `LIMIT`, `SELECT` alias projections) over shuffled tables using
/// hash-repartitioned parallel / Grace-spill joins at every join stage!
pub fn execute_multiway_shuffle_select(
    sel: &SelectStmt,
    tables: &ShuffleTableMap,
    join_cfg: &ShuffleJoinConfig,
    start: Instant,
    qctx: Option<&QueryExecutionContext>,
) -> std::result::Result<QueryResult, (u16, String)> {
    let mut local_tables: ShuffleTableMap = tables.clone();
    for cte in &sel.ctes {
        let cte_res =
            execute_multiway_shuffle_select(&cte.query, &local_tables, join_cfg, start, qctx)?;
        let rows: Vec<BTreeMap<String, JsonValue>> = cte_res
            .rows
            .into_iter()
            .map(|vals| {
                let mut m = BTreeMap::new();
                for (c, v) in cte_res.columns.iter().zip(vals) {
                    m.insert(c.clone(), v);
                }
                m
            })
            .collect();
        local_tables.insert(cte.name.to_ascii_lowercase(), (cte_res.columns, rows));
    }

    let resolve_tref = |tref: &TableRef,
                        tmap: &ShuffleTableMap|
     -> std::result::Result<ShuffleTableData, (u16, String)> {
        if let TableRef::Subquery(sub) = tref {
            let sub_res =
                execute_multiway_shuffle_select(sub, tmap, join_cfg, start, qctx)?;
            let rows: Vec<BTreeMap<String, JsonValue>> = sub_res
                .rows
                .into_iter()
                .map(|vals| {
                    let mut m = BTreeMap::new();
                    for (c, v) in sub_res.columns.iter().zip(vals) {
                        m.insert(c.clone(), v);
                    }
                    m
                })
                .collect();
            return Ok((sub_res.columns, rows));
        }
        let key = table_ref_canonical_name(tref);
        if key.eq_ignore_ascii_case("__dual__") {
            return Ok((Vec::new(), vec![BTreeMap::new()]));
        }
        tmap.get(&key)
            .or_else(|| tmap.get(&key.to_ascii_lowercase()))
            .cloned()
            .ok_or_else(|| {
                (
                    400,
                    format!("unknown table or materialized view '{key}'"),
                )
            })
    };

    let (mut default_cols, mut source_rows) = resolve_tref(&sel.from, &local_tables)?;
    let left_alias = sel.from_alias.clone().or_else(|| {
        if sel.joins.is_empty() {
            None
        } else {
            let n = table_ref_canonical_name(&sel.from);
            if n.is_empty() || n.eq_ignore_ascii_case("__dual__") {
                None
            } else {
                Some(n)
            }
        }
    });
    if let Some(ref alias) = left_alias {
        for r in &mut source_rows {
            let pairs: Vec<(String, JsonValue)> = r
                .iter()
                .map(|(k, v)| (format!("{alias}.{k}"), v.clone()))
                .collect();
            for (k, v) in pairs {
                r.entry(k).or_insert(v);
            }
        }
    }

    for jc in &sel.joins {
        let (r_cols, r_rows) = resolve_tref(&jc.table, &local_tables)?;
        for c in &r_cols {
            if !default_cols.contains(c) {
                default_cols.push(c.clone());
            }
        }
        let mut eff_jc = jc.clone();
        if eff_jc.alias.is_none() {
            let rn = table_ref_canonical_name(&jc.table);
            if !rn.is_empty() && !rn.eq_ignore_ascii_case("__dual__") {
                eff_jc.alias = Some(rn);
            }
        }
        let (joined, _metrics) =
            execute_repartitioned_rowmap_join(source_rows, r_rows, &eff_jc, join_cfg)?;
        source_rows = joined;
    }

    finish_shuffled_select(sel.clone(), default_cols, source_rows, start, qctx)
        .map_err(|e| (e.http_status(), e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_arrow_ipc_roundtrip_all_types_and_guards() {
        let cols = vec![
            "id".to_string(),
            "score".to_string(),
            "ok".to_string(),
            "name".to_string(),
            "meta".to_string(),
            "all_null".to_string(),
        ];
        let mut obj = BTreeMap::new();
        obj.insert("k".into(), JsonValue::Int(7));
        let rows = vec![
            vec![
                JsonValue::Int(42),
                JsonValue::Float(0.95),
                JsonValue::Bool(true),
                JsonValue::String("alpha".into()),
                JsonValue::Object(obj.clone()),
                JsonValue::Null,
            ],
            vec![
                JsonValue::Null,
                JsonValue::Int(1),
                JsonValue::Bool(false),
                JsonValue::Null,
                JsonValue::Array(vec![JsonValue::String("x".into()), JsonValue::Int(2)]),
                JsonValue::Null,
            ],
        ];

        let ipc = encode_rows_to_arrow_ipc(&cols, &rows).unwrap();
        let (dec_cols, dec_rows) = decode_arrow_ipc_to_rows(&ipc).unwrap();
        assert_eq!(dec_cols, cols);
        assert_eq!(dec_rows.len(), 2);
        assert_eq!(dec_rows[0][0], JsonValue::Int(42));
        assert_eq!(dec_rows[0][1], JsonValue::Float(0.95));
        assert_eq!(dec_rows[0][2], JsonValue::Bool(true));
        assert_eq!(dec_rows[0][3], JsonValue::String("alpha".into()));
        assert_eq!(dec_rows[0][4], JsonValue::Object(obj));
        assert_eq!(dec_rows[0][5], JsonValue::Null);
        assert_eq!(dec_rows[1][0], JsonValue::Null);
        assert_eq!(dec_rows[1][1], JsonValue::Float(1.0));
        assert_eq!(dec_rows[1][2], JsonValue::Bool(false));
        assert_eq!(dec_rows[1][3], JsonValue::Null);
        assert_eq!(
            dec_rows[1][4],
            JsonValue::Array(vec![JsonValue::String("x".into()), JsonValue::Int(2)])
        );

        // Empty rows preserve schema column names
        let empty_ipc = encode_rows_to_arrow_ipc(&cols, &[]).unwrap();
        let (ecols, erows) = decode_arrow_ipc_to_rows(&empty_ipc).unwrap();
        assert_eq!(ecols, cols);
        assert!(erows.is_empty());

        // Strict row and byte guards prevent OOM
        assert!(encode_rows_to_arrow_ipc_bounded(&cols, &rows, 1, 1024 * 1024).is_err());
        assert!(encode_rows_to_arrow_ipc_bounded(&cols, &rows, 100, 16).is_err());
        assert!(decode_arrow_ipc_to_rows_bounded(&ipc, 1, 1024 * 1024).is_err());
        assert!(decode_arrow_ipc_to_rows_bounded(&ipc, 100, 16).is_err());
    }

    #[test]
    fn test_hash_partition_rows_deterministic() {
        let mut rows = Vec::new();
        for i in 0..100 {
            let key = format!("user_{}", i % 10);
            rows.push(vec![JsonValue::String(key), JsonValue::Int(i)]);
        }
        let parts = hash_partition_rows(&rows, 0, 4);
        assert_eq!(parts.len(), 4);
        let total: usize = parts.iter().map(|p| p.len()).sum();
        assert_eq!(total, 100);

        // Every distinct user_id MUST live in strictly ONE partition
        let mut seen_owner: HashMap<String, usize> = HashMap::new();
        for (pi, part) in parts.iter().enumerate() {
            for r in part {
                let u = r[0].as_str().unwrap().to_string();
                if let Some(&prev) = seen_owner.get(&u) {
                    assert_eq!(prev, pi, "key {u} split across partitions {prev} and {pi}");
                } else {
                    seen_owner.insert(u, pi);
                }
            }
        }
        assert_eq!(seen_owner.len(), 10);
    }

    #[allow(clippy::too_many_arguments)]
    fn naive_ipc_join_oracle(
        left_cols: &[String],
        left_rows: &[Vec<JsonValue>],
        right_cols: &[String],
        right_rows: &[Vec<JsonValue>],
        l_key_i: usize,
        r_key_i: usize,
        kind: ShuffleJoinKind,
        left_alias: Option<&str>,
        right_alias: Option<&str>,
    ) -> Vec<BTreeMap<String, JsonValue>> {
        let mut out = Vec::new();
        let mut r_matched = vec![false; right_rows.len()];
        for l in left_rows {
            let lk = canonicalize_join_key(&[l[l_key_i].clone()]);
            let mut matched = false;
            if let Some(ref lkc) = lk {
                for (ri, r) in right_rows.iter().enumerate() {
                    if let Some(rkc) = canonicalize_join_key(&[r[r_key_i].clone()])
                        && *lkc == rkc
                    {
                        matched = true;
                        r_matched[ri] = true;
                        match kind {
                            ShuffleJoinKind::Semi => {
                                out.push(qualify_row_with_alias(left_cols, l, left_alias));
                                break;
                            }
                            ShuffleJoinKind::Anti => break,
                            _ => {
                                out.push(merge_qualified_pair(
                                    left_cols,
                                    l,
                                    left_alias,
                                    right_cols,
                                    r,
                                    right_alias,
                                ));
                            }
                        }
                    }
                }
            }
            if !matched
                && matches!(
                    kind,
                    ShuffleJoinKind::Left | ShuffleJoinKind::Full | ShuffleJoinKind::Anti
                )
            {
                out.push(qualify_row_with_alias(left_cols, l, left_alias));
            }
        }
        if matches!(kind, ShuffleJoinKind::Right | ShuffleJoinKind::Full) {
            for (ri, r) in right_rows.iter().enumerate() {
                if !r_matched[ri] {
                    out.push(qualify_row_with_alias(right_cols, r, right_alias));
                }
            }
        }
        out
    }

    fn canonical_sort_rowmaps(rows: &mut [BTreeMap<String, JsonValue>]) {
        rows.sort_by(|a, b| {
            JsonValue::Object(a.clone())
                .to_canonical_string()
                .cmp(&JsonValue::Object(b.clone()).to_canonical_string())
        });
    }

    #[test]
    fn test_multi_shard_arbitrary_key_shuffle_join_4_shards_all_modes_and_spill() {
        let left_cols = vec![
            "event_id".to_string(),
            "user_id".to_string(),
            "cost".to_string(),
        ];
        let right_cols = vec![
            "profile_id".to_string(),
            "account_uid".to_string(),
            "tier".to_string(),
        ];

        // Scatter rows non-colocated across 4 shards with arbitrary join key (`user_id` = `account_uid`),
        // cross-shard duplicate keys, NULL keys on both sides, and unmatched keys on both sides!
        let mut left_shards_rows: Vec<Vec<Vec<JsonValue>>> = (0..4).map(|_| Vec::new()).collect();
        let mut all_left = Vec::new();
        for i in 0..160i64 {
            let uid = if i < 20 {
                JsonValue::Null
            } else if i < 50 {
                JsonValue::String("hot_user".into())
            } else if i < 120 {
                JsonValue::String(format!("u_{:03}", i % 35))
            } else {
                JsonValue::String(format!("left_only_{i}"))
            };
            let row = vec![
                JsonValue::Int(i),
                uid,
                JsonValue::Float((i as f64) * 0.5),
            ];
            // Deliberately scatter across 4 shards independent of `user_id`!
            left_shards_rows[(i as usize) % 4].push(row.clone());
            all_left.push(row);
        }

        let mut right_shards_rows: Vec<Vec<Vec<JsonValue>>> = (0..4).map(|_| Vec::new()).collect();
        let mut all_right = Vec::new();
        for j in 0..140i64 {
            let uid = if j < 16 {
                JsonValue::Null
            } else if j < 40 {
                JsonValue::String("hot_user".into())
            } else if j < 105 {
                JsonValue::String(format!("u_{:03}", j % 35))
            } else {
                JsonValue::String(format!("right_only_{j}"))
            };
            let row = vec![
                JsonValue::Int(1000 + j),
                uid,
                JsonValue::String(format!("tier_{}", j % 3)),
            ];
            // Different shard scattering pattern than left side!
            right_shards_rows[((j * 3 + 1) as usize) % 4].push(row.clone());
            all_right.push(row);
        }

        let left_ipc: Vec<Vec<u8>> = left_shards_rows
            .iter()
            .map(|rows| encode_rows_to_arrow_ipc(&left_cols, rows).unwrap())
            .collect();
        let right_ipc: Vec<Vec<u8>> = right_shards_rows
            .iter()
            .map(|rows| encode_rows_to_arrow_ipc(&right_cols, rows).unwrap())
            .collect();

        let key_pairs = vec![("user_id".to_string(), "account_uid".to_string())];
        let spill_base = std::env::temp_dir().join(format!(
            "tdb_shuffle_join_4s_{}",
            crate::model::ids::now_unix_nanos()
        ));
        let kr = KeyRing::new(1, [0x9Bu8; 32]);

        for kind in [
            ShuffleJoinKind::Inner,
            ShuffleJoinKind::Left,
            ShuffleJoinKind::Right,
            ShuffleJoinKind::Full,
            ShuffleJoinKind::Semi,
            ShuffleJoinKind::Anti,
        ] {
            let mut expected = naive_ipc_join_oracle(
                &left_cols,
                &all_left,
                &right_cols,
                &all_right,
                1,
                1,
                kind,
                Some("e"),
                Some("p"),
            );
            canonical_sort_rowmaps(&mut expected);

            // 1. Parallel 8-partition hash-repartitioned in-memory join
            let cfg_mem = ShuffleJoinConfig {
                num_partitions: 8,
                spill_dir: None,
                spill_budget_bytes: 32 * 1024 * 1024,
                spill_key_ring: None,
                max_rows: DEFAULT_SHUFFLE_MAX_ROWS,
                max_fanin_bytes: DEFAULT_SHUFFLE_MAX_BYTES,
            };
            let (_, mut actual_mem, metrics_mem) = execute_repartitioned_ipc_join(
                &left_ipc,
                &right_ipc,
                &key_pairs,
                kind,
                Some("e"),
                Some("p"),
                &cfg_mem,
            )
            .unwrap();
            assert_eq!(metrics_mem.partitions, 8);
            assert!(!metrics_mem.spilled);
            assert_eq!(metrics_mem.left_rows, 160);
            assert_eq!(metrics_mem.right_rows, 140);
            canonical_sort_rowmaps(&mut actual_mem);
            assert_eq!(actual_mem, expected, "4-shard parallel parity mismatch for {kind:?}");

            // 2. Forced out-of-core Grace-Hash Spill with KMS AEAD encryption (4096B budget!)
            let cfg_spill = ShuffleJoinConfig {
                num_partitions: 16,
                spill_dir: Some(spill_base.clone()),
                spill_budget_bytes: 4096,
                spill_key_ring: Some(kr.clone()),
                max_rows: DEFAULT_SHUFFLE_MAX_ROWS,
                max_fanin_bytes: DEFAULT_SHUFFLE_MAX_BYTES,
            };
            let (_, mut actual_spill, metrics_spill) = execute_repartitioned_ipc_join(
                &left_ipc,
                &right_ipc,
                &key_pairs,
                kind,
                Some("e"),
                Some("p"),
                &cfg_spill,
            )
            .unwrap();
            assert!(metrics_spill.spilled, "expected Grace-Hash spill for {kind:?}");
            assert!(metrics_spill.spilled_bytes > 0);
            canonical_sort_rowmaps(&mut actual_spill);
            assert_eq!(actual_spill, expected, "4-shard KMS spill parity mismatch for {kind:?}");
        }

        let _ = std::fs::remove_dir_all(&spill_base);
    }

    #[test]
    fn test_multiway_arbitrary_key_shuffle_select_sql_parity() {
        use crate::query::ast::Statement;
        use crate::query::executor::execute_select_over_table_rows;
        use crate::query::parser::parse_query;

        // Build 3 tables (`spans`, `scores`, `memories`) joined across arbitrary non-trace keys
        // with WHERE, GROUP BY, HAVING, ORDER BY, LIMIT, and SELECT alias projections!
        let mut spans_rows = Vec::new();
        for i in 0..90i64 {
            let mut m = BTreeMap::new();
            m.insert("trace_id".into(), JsonValue::String(format!("t_{i:04}")));
            m.insert("span_id".into(), JsonValue::String(format!("s_{i:04}")));
            m.insert(
                "user_id".into(),
                if i % 15 == 0 {
                    JsonValue::Null
                } else {
                    JsonValue::String(format!("user_{:02}", i % 12))
                },
            );
            m.insert("model".into(), JsonValue::String(format!("m_{}", i % 3)));
            m.insert("cost_usd".into(), JsonValue::Float((i % 10) as f64 + 1.0));
            spans_rows.push(m);
        }

        let mut scores_rows = Vec::new();
        for j in 0..60i64 {
            let mut m = BTreeMap::new();
            m.insert("score_id".into(), JsonValue::String(format!("sc_{j:04}")));
            m.insert("trace_id".into(), JsonValue::String(format!("other_{j:04}")));
            m.insert(
                "value_cat".into(),
                if j % 12 == 0 {
                    JsonValue::Null
                } else {
                    JsonValue::String(format!("user_{:02}", j % 10))
                },
            );
            m.insert("value_num".into(), JsonValue::Float(((j % 5) + 1) as f64 * 0.2));
            scores_rows.push(m);
        }

        let mut mem_rows = Vec::new();
        for k in 0..12i64 {
            let mut m = BTreeMap::new();
            m.insert("memory_id".into(), JsonValue::String(format!("mem_{k:02}")));
            m.insert("user_id".into(), JsonValue::String(format!("user_{k:02}")));
            m.insert("kind".into(), JsonValue::String(if k % 2 == 0 { "vip".into() } else { "std".into() }));
            mem_rows.push(m);
        }

        let mut tables: ShuffleTableMap = HashMap::new();
        tables.insert(
            "spans".into(),
            (
                vec![
                    "trace_id".into(),
                    "span_id".into(),
                    "user_id".into(),
                    "model".into(),
                    "cost_usd".into(),
                ],
                spans_rows,
            ),
        );
        tables.insert(
            "scores".into(),
            (
                vec![
                    "score_id".into(),
                    "trace_id".into(),
                    "value_cat".into(),
                    "value_num".into(),
                ],
                scores_rows,
            ),
        );
        tables.insert(
            "memories".into(),
            (
                vec!["memory_id".into(), "user_id".into(), "kind".into()],
                mem_rows,
            ),
        );

        let sql = "SELECT s.user_id AS uid, m.kind AS tier, COUNT(*) AS rows_cnt, \
            SUM(s.cost_usd) AS sum_cost, AVG(sc.value_num) AS avg_val \
            FROM spans s \
            LEFT JOIN scores sc ON s.user_id = sc.value_cat \
            INNER JOIN memories m ON s.user_id = m.user_id \
            WHERE s.cost_usd >= 2.0 \
            GROUP BY s.user_id, m.kind \
            HAVING COUNT(*) >= 2 \
            ORDER BY sum_cost DESC, uid ASC \
            LIMIT 8";

        let Statement::Select(sel) = parse_query(sql).unwrap() else {
            panic!("expected SELECT");
        };

        let oracle = execute_select_over_table_rows(sel.clone(), &tables, Instant::now()).unwrap();

        let cfg_mem = ShuffleJoinConfig {
            num_partitions: 8,
            ..ShuffleJoinConfig::default()
        };
        let res_mem =
            execute_multiway_shuffle_select(&sel, &tables, &cfg_mem, Instant::now(), None).unwrap();
        assert_eq!(res_mem.columns, oracle.columns);
        assert_eq!(res_mem.rows, oracle.rows);

        let spill_base = std::env::temp_dir().join(format!(
            "tdb_multiway_spill_{}",
            crate::model::ids::now_unix_nanos()
        ));
        let cfg_spill = ShuffleJoinConfig {
            num_partitions: 8,
            spill_dir: Some(spill_base.clone()),
            spill_budget_bytes: 2048,
            spill_key_ring: Some(KeyRing::new(1, [0x2Du8; 32])),
            max_rows: DEFAULT_SHUFFLE_MAX_ROWS,
            max_fanin_bytes: DEFAULT_SHUFFLE_MAX_BYTES,
        };
        let qctx = QueryExecutionContext::new(None, 16 * 1024 * 1024, None)
            .with_spill(spill_base.clone(), 4096)
            .with_spill_key_ring(Some(KeyRing::new(1, [0x2Du8; 32])));
        let res_spill =
            execute_multiway_shuffle_select(&sel, &tables, &cfg_spill, Instant::now(), Some(&qctx))
                .unwrap();
        assert_eq!(res_spill.columns, oracle.columns);
        assert_eq!(res_spill.rows, oracle.rows);
        let _ = std::fs::remove_dir_all(&spill_base);
    }

    #[test]
    fn test_p11_shuffle_wildcard_and_col_collection_preserves_columns() {
        use crate::query::ast::Statement;
        use crate::query::parser::parse_query;

        // 1. Qualified wildcard `s.*` must report has_wildcard = true
        let Statement::Select(s1) = parse_query(
            "SELECT s.*, m.content FROM spans s INNER JOIN memories m ON s.user_id = m.user_id",
        )
        .unwrap() else {
            panic!("expected SELECT");
        };
        assert!(
            stmt_has_wildcard(&s1),
            "SELECT s.*, m.content must be detected as wildcard"
        );

        // 2. `* EXCEPT (...)` and `s.* EXCEPT (...)` (`__WILDCARD_EXCEPT__`) must report has_wildcard = true
        let Statement::Select(s2) =
            parse_query("SELECT * EXCEPT (attributes) FROM spans").unwrap()
        else {
            panic!("expected SELECT");
        };
        assert!(
            stmt_has_wildcard(&s2),
            "SELECT * EXCEPT (...) must be detected as wildcard"
        );

        let Statement::Select(s3) = parse_query(
            "SELECT s.* EXCEPT (cost_usd), m.content FROM spans s INNER JOIN memories m ON s.user_id = m.user_id",
        )
        .unwrap() else {
            panic!("expected SELECT");
        };
        assert!(
            stmt_has_wildcard(&s3),
            "SELECT s.* EXCEPT (...) must be detected as wildcard"
        );

        // 3. Nested `s.attributes.foo` must preserve `"attributes"` column!
        let Statement::Select(s4) = parse_query(
            "SELECT s.attributes.foo, m.content FROM spans s INNER JOIN memories m ON s.user_id = m.user_id",
        )
        .unwrap() else {
            panic!("expected SELECT");
        };
        assert!(!stmt_has_wildcard(&s4));
        let mut cols4 = Vec::new();
        collect_stmt_col_names(&s4, &mut cols4);
        assert!(
            cols4.iter().any(|c| c.eq_ignore_ascii_case("attributes")),
            "expected 'attributes' in collected columns, got {cols4:?}"
        );
        assert!(
            cols4.iter().any(|c| c.eq_ignore_ascii_case("content")),
            "expected 'content' in collected columns, got {cols4:?}"
        );
        assert!(
            cols4.iter().any(|c| c.eq_ignore_ascii_case("user_id")),
            "expected 'user_id' in collected columns, got {cols4:?}"
        );

        // 4. `ARRAY JOIN` and `LIMIT ... BY ...` columns must also be collected!
        let Statement::Select(s5) = parse_query(
            "SELECT s.trace_id, tag FROM spans s ARRAY JOIN s.tags AS tag LIMIT 1 BY s.session_id",
        )
        .unwrap() else {
            panic!("expected SELECT");
        };
        assert!(!stmt_has_wildcard(&s5));
        let mut cols5 = Vec::new();
        collect_stmt_col_names(&s5, &mut cols5);
        assert!(
            cols5.iter().any(|c| c.eq_ignore_ascii_case("tags")),
            "expected ARRAY JOIN column 'tags' in {cols5:?}"
        );
        assert!(
            cols5.iter().any(|c| c.eq_ignore_ascii_case("session_id")),
            "expected LIMIT BY column 'session_id' in {cols5:?}"
        );
    }

    #[test]
    fn test_p12_shuffle_left_join_then_join_forced_spill_preserves_absent_vs_null() {
        use crate::query::ast::Statement;
        use crate::query::executor::execute_select_over_table_rows;
        use crate::query::parser::parse_query;

        let mut a_rows = Vec::new();
        let mut b_rows = Vec::new();
        let mut c_rows = Vec::new();
        for i in 0..60i64 {
            let uid = format!("u_{i:02}");
            let mut a = BTreeMap::new();
            a.insert("trace_id".into(), JsonValue::String(format!("t_{i:02}")));
            a.insert("user_id".into(), JsonValue::String(uid.clone()));
            a_rows.push(a);

            if i % 3 == 0 {
                let mut b = BTreeMap::new();
                b.insert("value_cat".into(), JsonValue::String(uid.clone()));
                b.insert("label".into(), JsonValue::String(format!("from_b_{i:02}")));
                b_rows.push(b);
            } else if i % 3 == 1 {
                let mut b = BTreeMap::new();
                b.insert("value_cat".into(), JsonValue::String(uid.clone()));
                b.insert("label".into(), JsonValue::Null);
                b_rows.push(b);
            }
            // i % 3 == 2: absent from b!

            let mut c = BTreeMap::new();
            c.insert("user_id".into(), JsonValue::String(uid));
            c.insert("label".into(), JsonValue::String(format!("from_c_{i:02}")));
            c_rows.push(c);
        }

        let mut tables: ShuffleTableMap = HashMap::new();
        tables.insert(
            "spans".into(),
            (vec!["trace_id".into(), "user_id".into()], a_rows),
        );
        tables.insert(
            "scores".into(),
            (vec!["value_cat".into(), "label".into()], b_rows),
        );
        tables.insert(
            "memories".into(),
            (vec!["user_id".into(), "label".into()], c_rows),
        );

        let sql = "SELECT s.user_id, label, sc.label AS b_label, m.label AS c_label \
                   FROM spans s \
                   LEFT JOIN scores sc ON s.user_id = sc.value_cat \
                   INNER JOIN memories m ON s.user_id = m.user_id \
                   ORDER BY s.user_id ASC";
        let Statement::Select(sel) = parse_query(sql).unwrap() else {
            panic!("expected SELECT");
        };

        let oracle = execute_select_over_table_rows(sel.clone(), &tables, Instant::now()).unwrap();

        let spill_base = std::env::temp_dir().join(format!(
            "tdb_p12_shuffle_spill_{}",
            crate::model::ids::now_unix_nanos()
        ));
        let cfg_spill = ShuffleJoinConfig {
            num_partitions: 8,
            spill_dir: Some(spill_base.clone()),
            spill_budget_bytes: 512,
            spill_key_ring: Some(KeyRing::new(1, [0x5Au8; 32])),
            max_rows: DEFAULT_SHUFFLE_MAX_ROWS,
            max_fanin_bytes: DEFAULT_SHUFFLE_MAX_BYTES,
        };
        let res_spill =
            execute_multiway_shuffle_select(&sel, &tables, &cfg_spill, Instant::now(), None)
                .unwrap();

        assert_eq!(res_spill.columns, oracle.columns);
        assert_eq!(res_spill.rows, oracle.rows);
        assert_eq!(res_spill.rows[0][1], JsonValue::String("from_b_00".into()));
        assert_eq!(res_spill.rows[1][1], JsonValue::Null);
        assert_eq!(res_spill.rows[2][1], JsonValue::String("from_c_02".into()));

        let _ = std::fs::remove_dir_all(&spill_base);
    }
}
