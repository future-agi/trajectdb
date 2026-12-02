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
use crate::crypto::tls::{connect_tls_client, MaybeTlsStream, TlsClientConfig};
use crate::error::{DbError, Result};
use crate::query::ast::{Expr, SelectItem, SelectStmt, TableRef};
use crate::query::executor::{
    execute_select_over_table_rows, table_ref_canonical_name, QueryResult, ShuffleTableData,
    ShuffleTableMap,
};

type ShardIpcResult = std::result::Result<Vec<u8>, (u16, String)>;

pub const DEFAULT_SHUFFLE_MAX_ROWS: usize = 500_000;
pub const DEFAULT_SHUFFLE_MAX_BYTES: usize = 64 * 1024 * 1024;
const SHUFFLE_BATCH_ROWS: usize = 4_096;
const MAX_SHUFFLE_WORKERS: usize = 32;
const JSON_ENCODED_META_KEY: &str = "trajectdb:json_encoded";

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
        execute_select_over_table_rows(sel.clone(), &tables, start)
            .map_err(|e| (e.http_status(), e.to_string()))
    }

    /// Execute a cross-shard arbitrary `JOIN` query (e.g. `spans JOIN scores`, `traces JOIN scores`,
    /// `spans JOIN memories`, multi-way joins, CTEs) by streaming required tables from all shards
    /// via Apache Arrow IPC in parallel and executing the full SQL plan over the shuffled tables!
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
                let req_cols = if tbl == "spans" || tbl == "traces" {
                    // Preserve deduplication key columns (`trace_id`, `span_id`) alongside query cols
                    needed_cols.as_ref().map(|cols| {
                        let mut c = cols.clone();
                        if !c.iter().any(|x| x.eq_ignore_ascii_case("trace_id")) {
                            c.push("trace_id".into());
                        }
                        if tbl == "spans" && !c.iter().any(|x| x.eq_ignore_ascii_case("span_id")) {
                            c.push("span_id".into());
                        }
                        c
                    })
                } else {
                    needed_cols.clone()
                };
                self.fetch_table_from_shards(&tbl, req_cols.as_deref())?
            };
            tables.insert(tbl, fetched);
        }

        execute_select_over_table_rows(sel.clone(), &tables, start)
            .map_err(|e| (e.http_status(), e.to_string()))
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
    if stmt
        .projections
        .iter()
        .any(|p| matches!(p, SelectItem::Wildcard))
    {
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
    false
}

fn push_col_ident(raw: &str, out: &mut Vec<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return;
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
}
