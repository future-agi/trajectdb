//! Production Streaming Zstd Apache Parquet v2 Writer, Zero-Copy Apache Arrow IPC Stream
//! (for PyTorch / JAX / Ray / veRL / DuckDB / PyArrow GPU dataloaders), and Official Apache
//! Parquet Interoperability Verification!

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use arrow_array::builder::{
    BooleanBuilder, Float64Builder, Int64Builder, ListBuilder, StringBuilder,
};
use arrow_array::{Array, ArrayRef, Int64Array, ListArray, RecordBatch};
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_ipc::writer::StreamWriter as ArrowIpcStreamWriter;
use arrow_schema::{DataType, Field, Schema};
use bytes::Bytes;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::{EnabledStatistics, WriterProperties, WriterVersion};

use crate::codec::json::JsonValue;
use crate::codec::parquet::ParquetWriteReport;
use crate::error::{DbError, Result};

/// Default HTTP export memory-safety guardrails (prevents OOM DoS on petabyte tables).
pub const MAX_HTTP_EXPORT_ROWS: usize = 250_000;
pub const MAX_HTTP_EXPORT_BYTES: usize = 64 * 1024 * 1024;
const MAX_ARROW_STRING_BATCH_BYTES: usize = 1024 * 1024 * 1024;
const DEFAULT_STREAM_BATCH_ROWS: usize = 32_768;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArrowColKind {
    Int64,
    Float64,
    Bool,
    Utf8,
    ListInt64,
    ListFloat64,
    ListUtf8,
}

pub(crate) fn infer_arrow_col_kind(rows: &[Vec<JsonValue>], col_idx: usize) -> ArrowColKind {
    let mut saw_int = false;
    let mut saw_float = false;
    let mut saw_bool = false;
    let mut saw_str = false;
    let mut saw_arr = false;
    let mut arr_int = false;
    let mut arr_float = false;
    let mut arr_other = false;

    for r in rows {
        match r.get(col_idx) {
            None | Some(JsonValue::Null) => {}
            Some(JsonValue::Int(_)) => saw_int = true,
            Some(JsonValue::Float(_)) => saw_float = true,
            Some(JsonValue::Bool(_)) => saw_bool = true,
            Some(JsonValue::String(_))
            | Some(JsonValue::Object(_))
            | Some(JsonValue::UInt(_)) => saw_str = true,
            Some(JsonValue::Array(elems)) => {
                saw_arr = true;
                for e in elems {
                    match e {
                        JsonValue::Null => {}
                        JsonValue::Int(_) => arr_int = true,
                        JsonValue::Float(_) => arr_float = true,
                        _ => arr_other = true,
                    }
                }
            }
        }
    }

    if saw_arr && !saw_int && !saw_float && !saw_bool && !saw_str {
        if arr_other {
            ArrowColKind::ListUtf8
        } else if arr_float {
            ArrowColKind::ListFloat64
        } else if arr_int {
            ArrowColKind::ListInt64
        } else {
            ArrowColKind::ListFloat64
        }
    } else if saw_arr || saw_str || (saw_bool && (saw_int || saw_float)) {
        ArrowColKind::Utf8
    } else if saw_float {
        ArrowColKind::Float64
    } else if saw_int {
        ArrowColKind::Int64
    } else if saw_bool {
        ArrowColKind::Bool
    } else {
        ArrowColKind::Utf8
    }
}

pub(crate) fn build_arrow_schema(columns: &[String], kinds: &[ArrowColKind]) -> Result<Arc<Schema>> {
    if columns.is_empty() {
        return Err(DbError::InvalidArgument(
            "cannot build Arrow schema with 0 columns".into(),
        ));
    }
    let mut seen = std::collections::HashSet::with_capacity(columns.len());
    let mut fields = Vec::with_capacity(columns.len());
    for (name, &kind) in columns.iter().zip(kinds.iter()) {
        if name.is_empty() {
            return Err(DbError::InvalidArgument(
                "Arrow/Parquet column name cannot be empty".into(),
            ));
        }
        if !seen.insert(name.as_str()) {
            return Err(DbError::InvalidArgument(format!(
                "duplicate Arrow/Parquet column name '{name}'"
            )));
        }
        let dt = match kind {
            ArrowColKind::Int64 => DataType::Int64,
            ArrowColKind::Float64 => DataType::Float64,
            ArrowColKind::Bool => DataType::Boolean,
            ArrowColKind::Utf8 => DataType::Utf8,
            ArrowColKind::ListInt64 => {
                DataType::List(Arc::new(Field::new("item", DataType::Int64, true)))
            }
            ArrowColKind::ListFloat64 => {
                DataType::List(Arc::new(Field::new("item", DataType::Float64, true)))
            }
            ArrowColKind::ListUtf8 => {
                DataType::List(Arc::new(Field::new("item", DataType::Utf8, true)))
            }
        };
        fields.push(Field::new(name, dt, true));
    }
    Ok(Arc::new(Schema::new(fields)))
}

fn build_record_batch(
    schema: &Arc<Schema>,
    kinds: &[ArrowColKind],
    rows: &[Vec<JsonValue>],
) -> Result<RecordBatch> {
    let mut arrays: Vec<ArrayRef> = Vec::with_capacity(kinds.len());
    for (ci, &kind) in kinds.iter().enumerate() {
        let arr: ArrayRef = match kind {
            ArrowColKind::Int64 => {
                let mut b = Int64Builder::with_capacity(rows.len());
                for r in rows {
                    match r.get(ci) {
                        Some(JsonValue::Int(i)) => b.append_value(*i),
                        _ => b.append_null(),
                    }
                }
                Arc::new(b.finish())
            }
            ArrowColKind::Float64 => {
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
            ArrowColKind::Bool => {
                let mut b = BooleanBuilder::with_capacity(rows.len());
                for r in rows {
                    match r.get(ci) {
                        Some(JsonValue::Bool(v)) => b.append_value(*v),
                        _ => b.append_null(),
                    }
                }
                Arc::new(b.finish())
            }
            ArrowColKind::Utf8 => {
                let mut b = StringBuilder::with_capacity(rows.len(), rows.len().min(4096) * 16);
                let mut total_bytes = 0usize;
                for r in rows {
                    match r.get(ci) {
                        None | Some(JsonValue::Null) => b.append_null(),
                        Some(JsonValue::String(s)) => {
                            total_bytes = total_bytes.saturating_add(s.len());
                            if total_bytes > MAX_ARROW_STRING_BATCH_BYTES {
                                return Err(DbError::InvalidArgument(
                                    "Arrow Utf8 batch exceeds 1 GiB safety cap; paginate with LIMIT/OFFSET".into(),
                                ));
                            }
                            b.append_value(s);
                        }
                        Some(other) => {
                            let s = other.to_canonical_string();
                            total_bytes = total_bytes.saturating_add(s.len());
                            if total_bytes > MAX_ARROW_STRING_BATCH_BYTES {
                                return Err(DbError::InvalidArgument(
                                    "Arrow Utf8 batch exceeds 1 GiB safety cap; paginate with LIMIT/OFFSET".into(),
                                ));
                            }
                            b.append_value(s);
                        }
                    }
                }
                Arc::new(b.finish())
            }
            ArrowColKind::ListInt64 => {
                let DataType::List(item) = schema.field(ci).data_type() else {
                    return Err(DbError::Storage("expected Arrow list field".into()));
                };
                let mut b = ListBuilder::new(Int64Builder::new()).with_field(item.clone());
                for r in rows {
                    match r.get(ci) {
                        Some(JsonValue::Array(elems)) => {
                            for e in elems {
                                match e {
                                    JsonValue::Int(i) => b.values().append_value(*i),
                                    _ => b.values().append_null(),
                                }
                            }
                            b.append(true);
                        }
                        _ => b.append(false),
                    }
                }
                Arc::new(b.finish())
            }
            ArrowColKind::ListFloat64 => {
                let DataType::List(item) = schema.field(ci).data_type() else {
                    return Err(DbError::Storage("expected Arrow list field".into()));
                };
                let mut b = ListBuilder::new(Float64Builder::new()).with_field(item.clone());
                for r in rows {
                    match r.get(ci) {
                        Some(JsonValue::Array(elems)) => {
                            for e in elems {
                                match e {
                                    JsonValue::Float(f) => b.values().append_value(*f),
                                    JsonValue::Int(i) => b.values().append_value(*i as f64),
                                    _ => b.values().append_null(),
                                }
                            }
                            b.append(true);
                        }
                        _ => b.append(false),
                    }
                }
                Arc::new(b.finish())
            }
            ArrowColKind::ListUtf8 => {
                let DataType::List(item) = schema.field(ci).data_type() else {
                    return Err(DbError::Storage("expected Arrow list field".into()));
                };
                let mut b = ListBuilder::new(StringBuilder::new()).with_field(item.clone());
                for r in rows {
                    match r.get(ci) {
                        Some(JsonValue::Array(elems)) => {
                            for e in elems {
                                match e {
                                    JsonValue::Null => b.values().append_null(),
                                    JsonValue::String(s) => b.values().append_value(s),
                                    other => b.values().append_value(other.to_canonical_string()),
                                }
                            }
                            b.append(true);
                        }
                        _ => b.append(false),
                    }
                }
                Arc::new(b.finish())
            }
        };
        arrays.push(arr);
    }
    RecordBatch::try_new(schema.clone(), arrays)
        .map_err(|e| DbError::Storage(format!("Arrow RecordBatch build error: {e}")))
}

fn zstd_parquet_props(max_row_group_rows: usize) -> Result<WriterProperties> {
    let level = ZstdLevel::try_new(3)
        .map_err(|e| DbError::Storage(format!("invalid Zstd level: {e}")))?;
    Ok(WriterProperties::builder()
        .set_writer_version(WriterVersion::PARQUET_2_0)
        .set_compression(Compression::ZSTD(level))
        .set_dictionary_enabled(true)
        .set_statistics_enabled(EnabledStatistics::Page)
        .set_max_row_group_row_count(Some(max_row_group_rows.max(1024)))
        .set_created_by(
            concat!("TrajectDB ", env!("CARGO_PKG_VERSION"), " (Apache Arrow + Zstd Parquet v2)")
                .to_string(),
        )
        .build())
}

/// Stream rows directly to disk as a Zstd-compressed Apache Parquet v2 file with bounded row-group memory,
/// dictionary encoding, page statistics, atomic rename, and checked directory fsync!
pub fn write_zstd_parquet_file(
    path: impl AsRef<Path>,
    columns: &[String],
    rows: &[Vec<JsonValue>],
) -> Result<ParquetWriteReport> {
    let path = path.as_ref();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let kinds: Vec<ArrowColKind> = (0..columns.len())
        .map(|ci| infer_arrow_col_kind(rows, ci))
        .collect();
    let schema = build_arrow_schema(columns, &kinds)?;
    let props = zstd_parquet_props(DEFAULT_STREAM_BATCH_ROWS)?;

    let tmp = path.with_extension("parquet.tmp");
    let write_res: Result<u64> = (|| {
        let f = File::create(&tmp)?;
        let mut writer = ArrowWriter::try_new(f, schema.clone(), Some(props))
            .map_err(|e| DbError::Storage(format!("Parquet ArrowWriter init error: {e}")))?;
        if rows.is_empty() {
            let empty_batch = build_record_batch(&schema, &kinds, &[])?;
            writer
                .write(&empty_batch)
                .map_err(|e| DbError::Storage(format!("Parquet write error: {e}")))?;
        } else {
            for chunk in rows.chunks(DEFAULT_STREAM_BATCH_ROWS) {
                let batch = build_record_batch(&schema, &kinds, chunk)?;
                writer
                    .write(&batch)
                    .map_err(|e| DbError::Storage(format!("Parquet write error: {e}")))?;
            }
        }
        let mut f = writer
            .into_inner()
            .map_err(|e| DbError::Storage(format!("Parquet footer flush error: {e}")))?;
        f.flush()?;
        f.sync_data()?;
        let sz = f.metadata()?.len();
        Ok(sz)
    })();

    let bytes_written = match write_res {
        Ok(sz) => sz,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    };
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        crate::storage::kernel_io::sync_dir(parent)?;
    }

    Ok(ParquetWriteReport {
        path: path.display().to_string(),
        num_rows: rows.len(),
        num_columns: columns.len(),
        file_bytes: bytes_written,
    })
}

/// Bounded writer refusing to grow beyond `max_bytes` (prevents HTTP export OOM DoS!).
struct BoundedVecWriter {
    buf: Vec<u8>,
    max_bytes: usize,
}

impl std::io::Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "413 export payload exceeds {} byte HTTP budget; use LIMIT/OFFSET or file export",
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

/// Encode rows into an in-memory Zstd-compressed Apache Parquet v2 byte buffer (bounded by default HTTP limits).
pub fn encode_zstd_parquet_bytes(
    columns: &[String],
    rows: &[Vec<JsonValue>],
) -> Result<Vec<u8>> {
    encode_zstd_parquet_bytes_bounded(columns, rows, MAX_HTTP_EXPORT_ROWS, MAX_HTTP_EXPORT_BYTES)
}

/// Encode rows into Zstd Parquet v2 enforcing strict row & output byte budgets (anti-OOM).
pub fn encode_zstd_parquet_bytes_bounded(
    columns: &[String],
    rows: &[Vec<JsonValue>],
    max_rows: usize,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    check_parquet_row_limit(rows, max_rows)?;
    let kinds: Vec<ArrowColKind> = (0..columns.len())
        .map(|ci| infer_arrow_col_kind(rows, ci))
        .collect();
    let schema = build_arrow_schema(columns, &kinds)?;
    encode_zstd_parquet_with_schema(schema, &kinds, rows, max_bytes)
}

pub(crate) fn check_parquet_row_limit(rows: &[Vec<JsonValue>], max_rows: usize) -> Result<()> {
    if rows.len() > max_rows {
        return Err(DbError::InvalidArgument(format!(
            "413 export row count {} exceeds HTTP limit {max_rows}; paginate with LIMIT/OFFSET or export to file",
            rows.len()
        )));
    }
    Ok(())
}

/// Encode a planned schema, retaining custom field metadata on list elements.
pub(crate) fn encode_zstd_parquet_with_schema(
    schema: Arc<Schema>,
    kinds: &[ArrowColKind],
    rows: &[Vec<JsonValue>],
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let props = zstd_parquet_props(DEFAULT_STREAM_BATCH_ROWS)?;

    let mut sink = BoundedVecWriter {
        buf: Vec::new(),
        max_bytes,
    };
    let mut writer = ArrowWriter::try_new(&mut sink, schema.clone(), Some(props))
        .map_err(|e| DbError::Storage(format!("Parquet ArrowWriter init error: {e}")))?;
    if rows.is_empty() {
        let empty = build_record_batch(&schema, kinds, &[])?;
        writer
            .write(&empty)
            .map_err(|e| DbError::Storage(format!("Parquet write error: {e}")))?;
    } else {
        for chunk in rows.chunks(DEFAULT_STREAM_BATCH_ROWS) {
            let batch = build_record_batch(&schema, kinds, chunk)?;
            writer
                .write(&batch)
                .map_err(|e| DbError::Storage(format!("Parquet write error: {e}")))?;
        }
    }
    writer
        .close()
        .map_err(|e| DbError::Storage(format!("Parquet close error: {e}")))?;
    Ok(sink.buf)
}

/// Encode rows into a zero-copy **Apache Arrow IPC Stream** (`application/vnd.apache.arrow.stream`)
/// enforcing strict HTTP row & byte budgets against memory exhaustion!
pub fn encode_arrow_ipc_stream(columns: &[String], rows: &[Vec<JsonValue>]) -> Result<Vec<u8>> {
    encode_arrow_ipc_stream_bounded(columns, rows, MAX_HTTP_EXPORT_ROWS, MAX_HTTP_EXPORT_BYTES)
}

pub fn encode_arrow_ipc_stream_bounded(
    columns: &[String],
    rows: &[Vec<JsonValue>],
    max_rows: usize,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if rows.len() > max_rows {
        return Err(DbError::InvalidArgument(format!(
            "413 Arrow Flight row count {} exceeds HTTP limit {max_rows}; paginate with LIMIT/OFFSET",
            rows.len()
        )));
    }
    let kinds: Vec<ArrowColKind> = (0..columns.len())
        .map(|ci| infer_arrow_col_kind(rows, ci))
        .collect();
    let schema = build_arrow_schema(columns, &kinds)?;

    let mut sink = BoundedVecWriter {
        buf: Vec::new(),
        max_bytes,
    };
    let mut writer = ArrowIpcStreamWriter::try_new(&mut sink, &schema)
        .map_err(|e| DbError::Storage(format!("Arrow IPC StreamWriter init error: {e}")))?;
    if !rows.is_empty() {
        for chunk in rows.chunks(DEFAULT_STREAM_BATCH_ROWS) {
            let batch = build_record_batch(&schema, &kinds, chunk)?;
            writer
                .write(&batch)
                .map_err(|e| DbError::Storage(format!("Arrow IPC write error: {e}")))?;
        }
    }
    writer
        .finish()
        .map_err(|e| DbError::Storage(format!("Arrow IPC finish error: {e}")))?;
    Ok(sink.buf)
}

/// Bounded streaming writer feeding 64 KiB chunks into a backpressured `sync_channel(4)`
/// so Arrow IPC & Zstd Parquet v2 HTTP responses stream via `Transfer-Encoding: chunked`
/// with ~256 KiB peak encoding buffer RAM (zero monolithic 64 MiB response buffering!).
struct ChannelChunkWriter {
    tx: std::sync::mpsc::SyncSender<Result<Vec<u8>>>,
    buf: Vec<u8>,
    flush_threshold: usize,
}

impl ChannelChunkWriter {
    fn new(tx: std::sync::mpsc::SyncSender<Result<Vec<u8>>>, flush_threshold: usize) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(flush_threshold.min(64 * 1024)),
            flush_threshold: flush_threshold.max(4096),
        }
    }

    fn flush_buf(&mut self) -> std::io::Result<()> {
        if !self.buf.is_empty() {
            let chunk = std::mem::take(&mut self.buf);
            self.tx
                .send(Ok(chunk))
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "HTTP stream closed"))?;
        }
        Ok(())
    }
}

impl Write for ChannelChunkWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= self.flush_threshold {
            self.flush_buf()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_buf()
    }
}

pub type ChunkStreamIter = Box<dyn Iterator<Item = Result<Vec<u8>>> + Send>;

/// Stream rows as an **Apache Arrow IPC Stream** (`application/vnd.apache.arrow.stream`)
/// emitting one `RecordBatch` per HTTP chunk (`batch_rows` = 4096 default) with zero monolithic buffering!
pub fn stream_arrow_ipc_chunks(
    columns: Vec<String>,
    rows: Vec<Vec<JsonValue>>,
    batch_rows: usize,
) -> Result<ChunkStreamIter> {
    let kinds: Vec<ArrowColKind> = (0..columns.len())
        .map(|ci| infer_arrow_col_kind(&rows, ci))
        .collect();
    let schema = build_arrow_schema(&columns, &kinds)?;
    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Vec<u8>>>(4);
    let step = batch_rows.max(256);

    std::thread::Builder::new()
        .name("trajectdb-arrow-stream".into())
        .spawn(move || {
            let run = (|| -> Result<()> {
                let sink = ChannelChunkWriter::new(tx.clone(), 64 * 1024);
                let mut writer = ArrowIpcStreamWriter::try_new(sink, &schema)
                    .map_err(|e| DbError::Storage(format!("Arrow IPC stream init error: {e}")))?;
                for chunk in rows.chunks(step) {
                    let batch = build_record_batch(&schema, &kinds, chunk)?;
                    writer
                        .write(&batch)
                        .map_err(|e| DbError::Storage(format!("Arrow IPC write error: {e}")))?;
                    writer
                        .flush()
                        .map_err(|e| DbError::Storage(format!("Arrow IPC flush error: {e}")))?;
                }
                writer
                    .finish()
                    .map_err(|e| DbError::Storage(format!("Arrow IPC finish error: {e}")))?;
                let mut sink = writer
                    .into_inner()
                    .map_err(|e| DbError::Storage(format!("Arrow IPC inner error: {e}")))?;
                sink.flush()?;
                Ok(())
            })();
            if let Err(e) = run {
                let _ = tx.send(Err(e));
            }
        })
        .map_err(|e| DbError::Storage(format!("spawn arrow stream producer: {e}")))?;

    Ok(Box::new(rx.into_iter()))
}

/// Stream rows as a **Zstd-compressed Apache Parquet v2** file over HTTP `Transfer-Encoding: chunked`,
/// streaming row groups as they compress without a 64 MiB in-memory buffer cap!
pub fn stream_zstd_parquet_chunks(
    columns: Vec<String>,
    rows: Vec<Vec<JsonValue>>,
) -> Result<ChunkStreamIter> {
    let kinds: Vec<ArrowColKind> = (0..columns.len())
        .map(|ci| infer_arrow_col_kind(&rows, ci))
        .collect();
    let schema = build_arrow_schema(&columns, &kinds)?;
    let props = zstd_parquet_props(DEFAULT_STREAM_BATCH_ROWS)?;
    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Vec<u8>>>(4);

    std::thread::Builder::new()
        .name("trajectdb-parquet-stream".into())
        .spawn(move || {
            let run = (|| -> Result<()> {
                let sink = ChannelChunkWriter::new(tx.clone(), 64 * 1024);
                let mut writer = ArrowWriter::try_new(sink, schema.clone(), Some(props))
                    .map_err(|e| DbError::Storage(format!("Parquet stream init error: {e}")))?;
                if rows.is_empty() {
                    let empty = build_record_batch(&schema, &kinds, &[])?;
                    writer
                        .write(&empty)
                        .map_err(|e| DbError::Storage(format!("Parquet write error: {e}")))?;
                } else {
                    for chunk in rows.chunks(DEFAULT_STREAM_BATCH_ROWS) {
                        let batch = build_record_batch(&schema, &kinds, chunk)?;
                        writer
                            .write(&batch)
                            .map_err(|e| DbError::Storage(format!("Parquet write error: {e}")))?;
                    }
                }
                let mut sink = writer
                    .into_inner()
                    .map_err(|e| DbError::Storage(format!("Parquet footer flush error: {e}")))?;
                sink.flush()?;
                Ok(())
            })();
            if let Err(e) = run {
                let _ = tx.send(Err(e));
            }
        })
        .map_err(|e| DbError::Storage(format!("spawn parquet stream producer: {e}")))?;

    Ok(Box::new(rx.into_iter()))
}

fn is_list_of(dt: &DataType, inner: &DataType) -> bool {
    matches!(dt, DataType::List(f) if f.data_type() == inner)
}

fn unify_arrow_data_types(
    field_name: &str,
    non_null_types: &[DataType],
    fallback: &DataType,
) -> Result<DataType> {
    if non_null_types.is_empty() {
        return Ok(fallback.clone());
    }
    let mut distinct: Vec<&DataType> = Vec::new();
    for dt in non_null_types {
        if !distinct.contains(&dt) {
            distinct.push(dt);
        }
    }
    if distinct.len() == 1 {
        return Ok(distinct[0].clone());
    }
    if distinct.len() == 2 {
        let a = distinct[0];
        let b = distinct[1];
        if (a == &DataType::Int64 && b == &DataType::Float64)
            || (a == &DataType::Float64 && b == &DataType::Int64)
        {
            return Ok(DataType::Float64);
        }
        if (is_list_of(a, &DataType::Int64) && is_list_of(b, &DataType::Float64))
            || (is_list_of(a, &DataType::Float64) && is_list_of(b, &DataType::Int64))
        {
            return Ok(DataType::List(Arc::new(Field::new(
                "item",
                DataType::Float64,
                true,
            ))));
        }
    }
    Err(DbError::Codec(format!(
        "cannot unify incompatible Arrow column '{field_name}' types across shards: {distinct:?}"
    )))
}

fn cast_arrow_array(arr: &ArrayRef, target_dt: &DataType) -> Result<ArrayRef> {
    if arr.data_type() == target_dt {
        return Ok(Arc::clone(arr));
    }
    if arr.null_count() == arr.len() || arr.data_type() == &DataType::Null {
        return Ok(arrow_array::new_null_array(target_dt, arr.len()));
    }
    if arr.data_type() == &DataType::Int64 && target_dt == &DataType::Float64 {
        let ia = arr
            .as_any()
            .downcast_ref::<Int64Array>()
            .ok_or_else(|| DbError::Codec("expected Int64Array for Int64->Float64 cast".into()))?;
        let mut b = Float64Builder::with_capacity(ia.len());
        for i in 0..ia.len() {
            if ia.is_null(i) {
                b.append_null();
            } else {
                b.append_value(ia.value(i) as f64);
            }
        }
        return Ok(Arc::new(b.finish()));
    }
    if is_list_of(arr.data_type(), &DataType::Int64) && is_list_of(target_dt, &DataType::Float64) {
        let la = arr
            .as_any()
            .downcast_ref::<ListArray>()
            .ok_or_else(|| DbError::Codec("expected ListArray for List<Int64>->List<Float64> cast".into()))?;
        let mut lb = ListBuilder::new(Float64Builder::new());
        for i in 0..la.len() {
            if la.is_null(i) {
                lb.append(false);
            } else {
                let vals = la.value(i);
                let ia = vals
                    .as_any()
                    .downcast_ref::<Int64Array>()
                    .ok_or_else(|| DbError::Codec("expected Int64Array inside ListArray".into()))?;
                for j in 0..ia.len() {
                    if ia.is_null(j) {
                        lb.values().append_null();
                    } else {
                        lb.values().append_value(ia.value(j) as f64);
                    }
                }
                lb.append(true);
            }
        }
        return Ok(Arc::new(lb.finish()));
    }
    Err(DbError::Codec(format!(
        "unsupported Arrow column cast from {:?} to {:?}",
        arr.data_type(),
        target_dt
    )))
}

/// Decode all shard Arrow IPC streams, build one order-independent unified schema (treating
/// all-NULL columns as untyped and widening `Int64 + Float64 -> Float64`), and cast every batch
/// synchronously BEFORE any HTTP 200 streaming begins (`TRA-352`).
fn reconcile_and_align_arrow_batches(
    streams: &[Vec<u8>],
) -> Result<Option<(Arc<Schema>, Vec<RecordBatch>)>> {
    let mut fallback_schema: Option<Arc<Schema>> = None;
    let mut raw_batches: Vec<RecordBatch> = Vec::new();
    let mut expected_cols: Option<usize> = None;

    for raw in streams {
        if raw.is_empty() {
            continue;
        }
        let reader = ArrowIpcStreamReader::try_new(std::io::Cursor::new(raw.as_slice()), None)
            .map_err(|e| DbError::Codec(format!("invalid shard Arrow IPC stream: {e}")))?;
        let schema = reader.schema();
        if fallback_schema.is_none() {
            fallback_schema = Some(schema.clone());
        }
        for batch in reader {
            let b = batch.map_err(|e| DbError::Codec(format!("shard Arrow IPC batch error: {e}")))?;
            if b.num_rows() > 0 {
                let ncols = b.schema().fields().len();
                if let Some(exp) = expected_cols {
                    if exp != ncols {
                        return Err(DbError::Codec(
                            "shard Arrow IPC schema column-count mismatch during cluster merge"
                                .into(),
                        ));
                    }
                } else {
                    expected_cols = Some(ncols);
                }
                raw_batches.push(b);
            }
        }
    }

    if raw_batches.is_empty() {
        return Ok(fallback_schema.map(|s| (s, Vec::new())));
    }

    let ncols = expected_cols.unwrap_or(0);
    let mut unified_fields: Vec<Field> = Vec::with_capacity(ncols);
    for col_idx in 0..ncols {
        let first_field = raw_batches[0].schema().field(col_idx).clone();
        let mut non_null_types: Vec<DataType> = Vec::new();
        let mut nullable = first_field.is_nullable();
        for b in &raw_batches {
            let f = b.schema().field(col_idx).clone();
            let col = b.column(col_idx);
            if f.is_nullable() || col.null_count() > 0 {
                nullable = true;
            }
            if col.null_count() < col.len() && col.data_type() != &DataType::Null {
                non_null_types.push(col.data_type().clone());
            }
        }
        let target_dt =
            unify_arrow_data_types(first_field.name(), &non_null_types, first_field.data_type())?;
        unified_fields.push(Field::new(first_field.name(), target_dt, nullable));
    }
    let unified_schema = Arc::new(Schema::new(unified_fields));

    let mut aligned_batches = Vec::with_capacity(raw_batches.len());
    for b in &raw_batches {
        if b.schema() == unified_schema {
            aligned_batches.push(b.clone());
        } else {
            let mut cols = Vec::with_capacity(ncols);
            for col_idx in 0..ncols {
                let target_dt = unified_schema.field(col_idx).data_type();
                cols.push(cast_arrow_array(b.column(col_idx), target_dt)?);
            }
            let aligned = RecordBatch::try_new(unified_schema.clone(), cols)
                .map_err(|e| DbError::Codec(format!("Arrow schema align error: {e}")))?;
            aligned_batches.push(aligned);
        }
    }
    Ok(Some((unified_schema, aligned_batches)))
}

/// Concatenate multiple per-shard Arrow IPC streams into a single unified Arrow IPC stream
/// (used by the Cluster Coordinator to scatter-gather `/api/v1/flight/query` and `/api/v1/flight/rl`!).
/// Empty shards and all-NULL columns never poison the unified schema (`TRA-352`).
pub fn merge_arrow_ipc_streams(streams: &[Vec<u8>]) -> Result<Vec<u8>> {
    let Some((schema, aligned_batches)) = reconcile_and_align_arrow_batches(streams)? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    let mut writer = ArrowIpcStreamWriter::try_new(&mut out, &schema)
        .map_err(|e| DbError::Storage(format!("merged Arrow IPC init error: {e}")))?;
    for aligned in &aligned_batches {
        writer
            .write(aligned)
            .map_err(|e| DbError::Storage(format!("merged Arrow IPC write error: {e}")))?;
    }
    writer
        .finish()
        .map_err(|e| DbError::Storage(format!("merged Arrow IPC finish error: {e}")))?;
    Ok(out)
}

/// Stream merged per-shard Arrow IPC streams over HTTP chunked encoding!
/// Reconciles schemas and casts all batches BEFORE returning `Ok` so HTTP 200 is never sent
/// for unmergeable shard schemas (`TRA-352`).
pub fn stream_merged_arrow_ipc(streams: Vec<Vec<u8>>) -> Result<ChunkStreamIter> {
    let Some((schema, aligned_batches)) = reconcile_and_align_arrow_batches(&streams)? else {
        return Ok(Box::new(std::iter::empty()));
    };
    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Vec<u8>>>(4);
    std::thread::Builder::new()
        .name("trajectdb-coord-arrow-merge".into())
        .spawn(move || {
            let run = (|| -> Result<()> {
                let sink = ChannelChunkWriter::new(tx.clone(), 64 * 1024);
                let mut writer = ArrowIpcStreamWriter::try_new(sink, &schema)
                    .map_err(|e| DbError::Storage(format!("merged Arrow IPC init error: {e}")))?;
                for aligned in &aligned_batches {
                    writer
                        .write(aligned)
                        .map_err(|e| DbError::Storage(format!("merged Arrow IPC write error: {e}")))?;
                    writer
                        .flush()
                        .map_err(|e| DbError::Storage(format!("merged Arrow IPC flush error: {e}")))?;
                }
                writer
                    .finish()
                    .map_err(|e| DbError::Storage(format!("merged Arrow IPC finish error: {e}")))?;
                let mut sink = writer
                    .into_inner()
                    .map_err(|e| DbError::Storage(format!("merged Arrow IPC inner error: {e}")))?;
                sink.flush()?;
                Ok(())
            })();
            if let Err(e) = run {
                let _ = tx.send(Err(e));
            }
        })
        .map_err(|e| DbError::Storage(format!("spawn merged arrow stream: {e}")))?;
    Ok(Box::new(rx.into_iter()))
}

/// Verify ANY `.parquet` byte slice using the **official Apache Parquet Arrow reader**
/// (identical binary spec parser to PyArrow/DataFusion/DuckDB/Spark) returning `(num_rows, column_names)`!
pub fn verify_with_apache_parquet_reader(bytes: &[u8]) -> Result<(usize, Vec<String>)> {
    let builder = ParquetRecordBatchReaderBuilder::try_new(Bytes::copy_from_slice(bytes))
        .map_err(|e| DbError::Corruption(format!("Apache Parquet reader rejected file: {e}")))?;
    let col_names: Vec<String> = builder
        .schema()
        .fields()
        .iter()
        .map(|f| f.name().clone())
        .collect();
    let reader = builder
        .build()
        .map_err(|e| DbError::Corruption(format!("Apache Parquet reader build failed: {e}")))?;
    let mut total_rows = 0usize;
    for batch_res in reader {
        let batch = batch_res
            .map_err(|e| DbError::Corruption(format!("Apache Parquet batch decode failed: {e}")))?;
        total_rows += batch.num_rows();
    }
    Ok((total_rows, col_names))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::parquet::encode_parquet_bytes;
    use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;

    #[test]
    fn test_apache_parquet_interop_zstd_v2_pure_rust_v1_and_arrow_ipc_stream() {
        let cols = vec![
            "trace_id".into(),
            "reward".into(),
            "policy_version".into(),
            "passed".into(),
            "token_ids".into(),
            "sampler_logprobs".into(),
        ];
        let rows = vec![
            vec![
                JsonValue::String("t_001".into()),
                JsonValue::Float(0.95),
                JsonValue::Int(42),
                JsonValue::Bool(true),
                JsonValue::Array(vec![JsonValue::Int(101), JsonValue::Int(202), JsonValue::Int(303)]),
                JsonValue::Array(vec![
                    JsonValue::Float(-0.12),
                    JsonValue::Float(-0.34),
                    JsonValue::Float(-0.05),
                ]),
            ],
            vec![
                JsonValue::String("t_002".into()),
                JsonValue::Null,
                JsonValue::Int(42),
                JsonValue::Bool(false),
                JsonValue::Array(vec![]),
                JsonValue::Null,
            ],
        ];

        // 1. Verify our Zstd Parquet v2 writer with official Apache Parquet reader!
        let zstd_bytes = encode_zstd_parquet_bytes(&cols, &rows).unwrap();
        let (n_zstd, names_zstd) = verify_with_apache_parquet_reader(&zstd_bytes).unwrap();
        assert_eq!(n_zstd, 2);
        assert_eq!(names_zstd, cols);

        // 2. Verify our pure-Rust Parquet v1 writer (including 3-level LIST!) with OFFICIAL Apache Parquet reader!
        let pure_v1_bytes = encode_parquet_bytes(&cols, &rows).unwrap();
        let (n_v1, names_v1) = verify_with_apache_parquet_reader(&pure_v1_bytes).unwrap();
        assert_eq!(n_v1, 2);
        assert_eq!(names_v1, cols);

        // 3. Verify Apache Arrow IPC Flight stream roundtrip!
        let ipc_bytes = encode_arrow_ipc_stream(&cols, &rows).unwrap();
        let reader = ArrowIpcStreamReader::try_new(std::io::Cursor::new(ipc_bytes), None).unwrap();
        let mut ipc_rows = 0usize;
        for b in reader {
            ipc_rows += b.unwrap().num_rows();
        }
        assert_eq!(ipc_rows, 2);
    }
}
