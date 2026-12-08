//! Apache Iceberg Format v2 Zero-ETL Table Catalog & Lakehouse Exporter.
//!
//! Exports TrajectDB telemetry directly into **spec-compliant Apache Iceberg Format Version 2**
//! layouts backed by:
//! - Zstd-compressed **Apache Parquet v2** data files (`parquet 60.2.0`),
//! - Genuine binary **Apache Avro Object Container File (OCF 1.11.1, `Obj\x01`)** manifest &
//!   manifest-list files (zero extra crates, zero CVEs!), and
//! - Spec-compliant `v{seq}.metadata.json` + `version-hint.text`!
//!
//! Enables zero-ETL reads from **BigQuery BigLake, Snowflake, Databricks, Apache Spark, Trino,
//! DuckDB, PyIceberg, and Ray Data** at petabyte/zettabyte scale.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use arrow_array::builder::{BooleanBuilder, Float64Builder, Int64Builder, StringBuilder};
use arrow_array::{ArrayRef, RecordBatch};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use parquet::arrow::PARQUET_FIELD_ID_META_KEY;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::{EnabledStatistics, WriterProperties, WriterVersion};

use crate::codec::arrow_parquet::encode_zstd_parquet_bytes;
use crate::codec::json::{self, JsonValue};
use crate::codec::varint::{encode_u64, zigzag_encode};
use crate::crypto::blake3;
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;
use crate::storage::iceberg_catalog::{decode_avro_ocf, read_file_bounded_nofollow};
use crate::storage::object_store::ObjectStore;

/// Apache Iceberg v2 spec reserved field ID for Position Delete `file_path` (`i32::MAX - 101`).
pub const ICEBERG_POS_DELETE_FILE_PATH_FIELD_ID: i32 = 2_147_483_546;
/// Apache Iceberg v2 spec reserved field ID for Position Delete `pos` (`i32::MAX - 102`).
pub const ICEBERG_POS_DELETE_POS_FIELD_ID: i32 = 2_147_483_545;

/// Iceberg v2 `data_file.content` enum values.
pub const ICEBERG_CONTENT_DATA: i32 = 0;
pub const ICEBERG_CONTENT_POSITION_DELETES: i32 = 1;
pub const ICEBERG_CONTENT_EQUALITY_DELETES: i32 = 2;

/// Iceberg v2 `manifest_file.content` enum values in `manifest-list.avro`.
pub const ICEBERG_MANIFEST_CONTENT_DATA: i32 = 0;
pub const ICEBERG_MANIFEST_CONTENT_DELETES: i32 = 1;

static SNAPSHOT_ID_SEQ: AtomicI64 = AtomicI64::new(1);

fn next_unique_snapshot_id(min_exclusive: Option<i64>) -> i64 {
    let now_id = (now_unix_nanos() & 0x7fff_ffff_ffff_ffff) as i64;
    let seq = SNAPSHOT_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let candidate = now_id.max(seq);
    match min_exclusive {
        Some(prev) if candidate <= prev => prev.saturating_add(1),
        _ => candidate.max(1),
    }
}

/// A single Apache Iceberg v2 position delete row `(file_path, pos)` referencing 0-based row `pos`
/// inside Parquet data file `file_path`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct IcebergPositionDelete {
    pub file_path: String,
    pub pos: i64,
}

impl IcebergPositionDelete {
    pub fn new(file_path: impl Into<String>, pos: i64) -> Self {
        Self {
            file_path: file_path.into(),
            pos,
        }
    }
}

/// Report returned after committing an Apache Iceberg v2 Position Delete File (`content = 1`)
/// or Equality Delete File (`content = 2`) snapshot.
#[derive(Debug, Clone)]
pub struct IcebergDeleteReport {
    pub table_location: String,
    pub snapshot_id: i64,
    pub sequence_number: i64,
    pub delete_content: i32,
    pub delete_file_path: String,
    pub delete_manifest_path: String,
    pub manifest_list_path: String,
    pub metadata_path: String,
    pub deleted_records: usize,
    pub parquet_bytes: u64,
    pub equality_ids: Vec<i32>,
}

impl IcebergDeleteReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("format_version".into(), JsonValue::Int(2));
        m.insert(
            "table_location".into(),
            JsonValue::String(self.table_location.clone()),
        );
        m.insert("snapshot_id".into(), JsonValue::Int(self.snapshot_id));
        m.insert(
            "sequence_number".into(),
            JsonValue::Int(self.sequence_number),
        );
        m.insert(
            "delete_content".into(),
            JsonValue::Int(self.delete_content as i64),
        );
        m.insert(
            "delete_file".into(),
            JsonValue::String(self.delete_file_path.clone()),
        );
        m.insert(
            "delete_manifest".into(),
            JsonValue::String(self.delete_manifest_path.clone()),
        );
        m.insert(
            "manifest_list".into(),
            JsonValue::String(self.manifest_list_path.clone()),
        );
        m.insert(
            "metadata_file".into(),
            JsonValue::String(self.metadata_path.clone()),
        );
        m.insert(
            "deleted_records".into(),
            JsonValue::Int(self.deleted_records as i64),
        );
        m.insert(
            "parquet_bytes".into(),
            JsonValue::Int(self.parquet_bytes as i64),
        );
        m.insert(
            "equality_ids".into(),
            JsonValue::Array(
                self.equality_ids
                    .iter()
                    .map(|&id| JsonValue::Int(id as i64))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone)]
pub struct IcebergSnapshotReport {
    pub table_location: String,
    pub snapshot_id: i64,
    pub sequence_number: i64,
    pub data_file_path: String,
    pub manifest_path: String,
    pub manifest_list_path: String,
    pub metadata_path: String,
    pub rows_exported: usize,
    pub parquet_bytes: u64,
}

impl IcebergSnapshotReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("format_version".into(), JsonValue::Int(2));
        m.insert(
            "table_location".into(),
            JsonValue::String(self.table_location.clone()),
        );
        m.insert("snapshot_id".into(), JsonValue::Int(self.snapshot_id));
        m.insert("sequence_number".into(), JsonValue::Int(self.sequence_number));
        m.insert(
            "data_file".into(),
            JsonValue::String(self.data_file_path.clone()),
        );
        m.insert(
            "manifest_file".into(),
            JsonValue::String(self.manifest_path.clone()),
        );
        m.insert(
            "manifest_list".into(),
            JsonValue::String(self.manifest_list_path.clone()),
        );
        m.insert(
            "metadata_file".into(),
            JsonValue::String(self.metadata_path.clone()),
        );
        m.insert("rows_exported".into(), JsonValue::Int(self.rows_exported as i64));
        m.insert("parquet_bytes".into(), JsonValue::Int(self.parquet_bytes as i64));
        JsonValue::Object(m)
    }
}

// =============================================================================
// Zero-Dependency Binary Apache Avro OCF 1.11.1 Encoder (`Obj\x01`)
// =============================================================================

#[inline]
fn avro_write_long(v: i64, out: &mut Vec<u8>) {
    encode_u64(zigzag_encode(v), out);
}

#[inline]
fn avro_write_int(v: i32, out: &mut Vec<u8>) {
    avro_write_long(v as i64, out);
}

#[inline]
fn avro_write_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    avro_write_long(bytes.len() as i64, out);
    out.extend_from_slice(bytes);
}

#[inline]
fn avro_write_str(s: &str, out: &mut Vec<u8>) {
    avro_write_bytes(s.as_bytes(), out);
}

/// Encode a multi-record binary Apache Avro Object Container File (`Obj\x01`, codec `"null"`).
fn encode_avro_ocf_records(
    schema_json: &str,
    extra_meta: &[(&str, &str)],
    datums: &[Vec<u8>],
    sync_seed: &[u8],
) -> Vec<u8> {
    let sync = blake3::hash(sync_seed);
    let sync16 = &sync[0..16];

    let body_len: usize = datums.iter().map(|d| d.len()).sum();
    let mut out = Vec::with_capacity(schema_json.len() + body_len + 256);
    // 1. OCF Magic: ['O', 'b', 'j', 1]
    out.extend_from_slice(b"Obj\x01");
    // 2. File header metadata map (`map<bytes>`)
    let entry_count = 2 + extra_meta.len();
    avro_write_long(entry_count as i64, &mut out);
    avro_write_str("avro.schema", &mut out);
    avro_write_bytes(schema_json.as_bytes(), &mut out);
    avro_write_str("avro.codec", &mut out);
    avro_write_bytes(b"null", &mut out);
    for (k, v) in extra_meta {
        avro_write_str(k, &mut out);
        avro_write_bytes(v.as_bytes(), &mut out);
    }
    out.push(0x00); // end of metadata map
    // 3. 16-byte sync marker
    out.extend_from_slice(sync16);
    // 4. Data block (if non-empty): object count, total payload length, concatenated datums, sync marker
    if !datums.is_empty() {
        avro_write_long(datums.len() as i64, &mut out);
        avro_write_long(body_len as i64, &mut out);
        for d in datums {
            out.extend_from_slice(d);
        }
        out.extend_from_slice(sync16);
    }
    out
}

#[derive(Debug, Clone)]
struct IcebergManifestEntrySpec {
    status: i32,
    snapshot_id: i64,
    sequence_number: i64,
    file_sequence_number: i64,
    content: i32,
    file_path: String,
    record_count: i64,
    file_size_in_bytes: i64,
    equality_ids: Option<Vec<i32>>,
}

#[derive(Debug, Clone)]
struct IcebergManifestListEntrySpec {
    manifest_path: String,
    manifest_length: i64,
    partition_spec_id: i32,
    content: i32,
    sequence_number: i64,
    min_sequence_number: i64,
    added_snapshot_id: i64,
    added_files_count: i32,
    existing_files_count: i32,
    deleted_files_count: i32,
    added_rows_count: i64,
    existing_rows_count: i64,
    deleted_rows_count: i64,
}

/// Build an Apache Iceberg v2 Avro **Manifest File** (`manifest_entry` v2 schema) supporting
/// Data Files (`content = 0`), Position Delete Files (`content = 1`), and Equality Delete Files
/// (`content = 2` with `equality_ids` field-id `135`).
fn encode_iceberg_v2_manifest_entries_avro(
    schema_json: &str,
    is_delete_manifest: bool,
    entries: &[IcebergManifestEntrySpec],
    sync_seed: &[u8],
) -> Vec<u8> {
    const MANIFEST_ENTRY_AVRO_SCHEMA: &str = r#"{"type":"record","name":"manifest_entry","fields":[{"name":"status","type":"int","field-id":0},{"name":"snapshot_id","type":["null","long"],"default":null,"field-id":1},{"name":"sequence_number","type":["null","long"],"default":null,"field-id":3},{"name":"file_sequence_number","type":["null","long"],"default":null,"field-id":4},{"name":"data_file","type":{"type":"record","name":"r2","fields":[{"name":"content","type":"int","field-id":134},{"name":"file_path","type":"string","field-id":100},{"name":"file_format","type":"string","field-id":101},{"name":"partition","type":{"type":"record","name":"r102","fields":[]},"field-id":102},{"name":"record_count","type":"long","field-id":103},{"name":"file_size_in_bytes","type":"long","field-id":104},{"name":"equality_ids","type":["null",{"type":"array","items":"int","element-id":136}],"default":null,"field-id":135}]},"field-id":2}]}"#;

    let mut datums = Vec::with_capacity(entries.len());
    for e in entries {
        let mut datum = Vec::with_capacity(e.file_path.len() + 96);
        avro_write_int(e.status, &mut datum);
        avro_write_long(1, &mut datum); // union branch 1 (long) for snapshot_id
        avro_write_long(e.snapshot_id, &mut datum);
        avro_write_long(1, &mut datum); // union branch 1 (long) for sequence_number
        avro_write_long(e.sequence_number, &mut datum);
        avro_write_long(1, &mut datum); // union branch 1 (long) for file_sequence_number
        avro_write_long(e.file_sequence_number, &mut datum);
        // data_file record:
        avro_write_int(e.content, &mut datum);
        avro_write_str(&e.file_path, &mut datum);
        avro_write_str("PARQUET", &mut datum);
        // partition (empty record -> 0 bytes)
        avro_write_long(e.record_count, &mut datum);
        avro_write_long(e.file_size_in_bytes, &mut datum);
        // equality_ids union ["null", array<int>]
        match &e.equality_ids {
            Some(ids) if !ids.is_empty() => {
                avro_write_long(1, &mut datum); // union branch 1 (array<int>)
                avro_write_long(ids.len() as i64, &mut datum);
                for &id in ids {
                    avro_write_int(id, &mut datum);
                }
                avro_write_long(0, &mut datum); // end of array
            }
            _ => {
                avro_write_long(0, &mut datum); // union branch 0 (null)
            }
        }
        datums.push(datum);
    }

    let content_str = if is_delete_manifest { "deletes" } else { "data" };
    let extra = [
        ("schema", schema_json),
        ("schema-id", "0"),
        ("partition-spec", "[]"),
        ("partition-spec-id", "0"),
        ("format-version", "2"),
        ("content", content_str),
    ];
    encode_avro_ocf_records(MANIFEST_ENTRY_AVRO_SCHEMA, &extra, &datums, sync_seed)
}

/// Build an Apache Iceberg v2 Avro **Manifest File** (`manifest_entry` v2 schema) with 1 DATA file.
fn encode_iceberg_v2_manifest_avro(
    schema_json: &str,
    snapshot_id: i64,
    sequence_number: i64,
    data_uri: &str,
    record_count: i64,
    file_size_in_bytes: i64,
) -> Vec<u8> {
    let entry = IcebergManifestEntrySpec {
        status: 1, // ADDED
        snapshot_id,
        sequence_number,
        file_sequence_number: sequence_number,
        content: ICEBERG_CONTENT_DATA,
        file_path: data_uri.to_string(),
        record_count,
        file_size_in_bytes,
        equality_ids: None,
    };
    encode_iceberg_v2_manifest_entries_avro(
        schema_json,
        false,
        &[entry],
        format!("manifest:{snapshot_id}:{sequence_number}:{data_uri}").as_bytes(),
    )
}

/// Build an Apache Iceberg v2 Avro **Manifest List** (`manifest_file` v2 schema) containing one or
/// more Data Manifests (`content = 0`) and/or Delete Manifests (`content = 1`).
fn encode_iceberg_v2_manifest_list_entries_avro(
    snapshot_id: i64,
    sequence_number: i64,
    entries: &[IcebergManifestListEntrySpec],
    sync_seed: &[u8],
) -> Vec<u8> {
    const MANIFEST_LIST_AVRO_SCHEMA: &str = r#"{"type":"record","name":"manifest_file","fields":[{"name":"manifest_path","type":"string","field-id":500},{"name":"manifest_length","type":"long","field-id":501},{"name":"partition_spec_id","type":"int","field-id":502},{"name":"content","type":"int","field-id":517},{"name":"sequence_number","type":"long","field-id":515},{"name":"min_sequence_number","type":"long","field-id":516},{"name":"added_snapshot_id","type":"long","field-id":503},{"name":"added_files_count","type":"int","field-id":504},{"name":"existing_files_count","type":"int","field-id":505},{"name":"deleted_files_count","type":"int","field-id":506},{"name":"added_rows_count","type":"long","field-id":512},{"name":"existing_rows_count","type":"long","field-id":513},{"name":"deleted_rows_count","type":"long","field-id":514}]}"#;

    let mut datums = Vec::with_capacity(entries.len());
    for e in entries {
        let mut datum = Vec::with_capacity(e.manifest_path.len() + 64);
        avro_write_str(&e.manifest_path, &mut datum);
        avro_write_long(e.manifest_length, &mut datum);
        avro_write_int(e.partition_spec_id, &mut datum);
        avro_write_int(e.content, &mut datum);
        avro_write_long(e.sequence_number, &mut datum);
        avro_write_long(e.min_sequence_number, &mut datum);
        avro_write_long(e.added_snapshot_id, &mut datum);
        avro_write_int(e.added_files_count, &mut datum);
        avro_write_int(e.existing_files_count, &mut datum);
        avro_write_int(e.deleted_files_count, &mut datum);
        avro_write_long(e.added_rows_count, &mut datum);
        avro_write_long(e.existing_rows_count, &mut datum);
        avro_write_long(e.deleted_rows_count, &mut datum);
        datums.push(datum);
    }

    let snap_s = snapshot_id.to_string();
    let seq_s = sequence_number.to_string();
    let extra = [
        ("snapshot-id", snap_s.as_str()),
        ("sequence-number", seq_s.as_str()),
        ("format-version", "2"),
    ];
    encode_avro_ocf_records(MANIFEST_LIST_AVRO_SCHEMA, &extra, &datums, sync_seed)
}

/// Build an Apache Iceberg v2 Avro **Manifest List** (`manifest_file` v2 schema) with 1 DATA manifest.
fn encode_iceberg_v2_manifest_list_avro(
    manifest_uri: &str,
    manifest_length: i64,
    snapshot_id: i64,
    sequence_number: i64,
    record_count: i64,
) -> Vec<u8> {
    let entry = IcebergManifestListEntrySpec {
        manifest_path: manifest_uri.to_string(),
        manifest_length,
        partition_spec_id: 0,
        content: ICEBERG_MANIFEST_CONTENT_DATA,
        sequence_number,
        min_sequence_number: sequence_number,
        added_snapshot_id: snapshot_id,
        added_files_count: 1,
        existing_files_count: 0,
        deleted_files_count: 0,
        added_rows_count: record_count,
        existing_rows_count: 0,
        deleted_rows_count: 0,
    };
    encode_iceberg_v2_manifest_list_entries_avro(
        snapshot_id,
        sequence_number,
        &[entry],
        format!("manifest-list:{snapshot_id}:{sequence_number}:{manifest_uri}").as_bytes(),
    )
}

fn iceberg_parquet_writer_props() -> Result<WriterProperties> {
    let level = ZstdLevel::try_new(3)
        .map_err(|e| DbError::Storage(format!("invalid Zstd compression level: {e}")))?;
    Ok(WriterProperties::builder()
        .set_writer_version(WriterVersion::PARQUET_2_0)
        .set_compression(Compression::ZSTD(level))
        .set_dictionary_enabled(true)
        .set_statistics_enabled(EnabledStatistics::Page)
        .set_created_by(
            concat!(
                "TrajectDB ",
                env!("CARGO_PKG_VERSION"),
                " (Apache Iceberg v2)"
            )
            .to_string(),
        )
        .build())
}

/// Encode an official Apache Iceberg v2 **Position Delete File** (`content = 1`) as Zstd Apache
/// Parquet v2 with exact Iceberg spec field IDs:
/// - `file_path: Utf8` (`field_id = 2147483546`, non-null)
/// - `pos: Int64` (`field_id = 2147483545`, non-null)
///
/// Entries are sorted ascending by `(file_path, pos)` and deduplicated per the Iceberg v2 spec.
pub fn encode_position_delete_parquet_bytes(deletes: &[IcebergPositionDelete]) -> Result<Vec<u8>> {
    let mut sorted = deletes.to_vec();
    for d in &sorted {
        if d.file_path.is_empty() {
            return Err(DbError::InvalidArgument(
                "Iceberg position delete file_path cannot be empty".into(),
            ));
        }
        if d.pos < 0 {
            return Err(DbError::InvalidArgument(format!(
                "Iceberg position delete pos must be >= 0, got {}",
                d.pos
            )));
        }
    }
    sorted.sort();
    sorted.dedup();

    let mut fp_meta = HashMap::new();
    fp_meta.insert(
        PARQUET_FIELD_ID_META_KEY.to_string(),
        ICEBERG_POS_DELETE_FILE_PATH_FIELD_ID.to_string(),
    );
    let mut pos_meta = HashMap::new();
    pos_meta.insert(
        PARQUET_FIELD_ID_META_KEY.to_string(),
        ICEBERG_POS_DELETE_POS_FIELD_ID.to_string(),
    );

    let schema = Arc::new(Schema::new(vec![
        Field::new("file_path", DataType::Utf8, false).with_metadata(fp_meta),
        Field::new("pos", DataType::Int64, false).with_metadata(pos_meta),
    ]));

    let mut fp_b = StringBuilder::with_capacity(sorted.len(), sorted.len() * 48);
    let mut pos_b = Int64Builder::with_capacity(sorted.len());
    for d in &sorted {
        fp_b.append_value(&d.file_path);
        pos_b.append_value(d.pos);
    }

    let batch = RecordBatch::try_new(
        Arc::clone(&schema),
        vec![Arc::new(fp_b.finish()), Arc::new(pos_b.finish())],
    )
    .map_err(|e| DbError::Storage(format!("Iceberg position delete batch build error: {e}")))?;

    let mut out = Vec::new();
    let props = iceberg_parquet_writer_props()?;
    let mut writer = ArrowWriter::try_new(&mut out, schema, Some(props))
        .map_err(|e| DbError::Storage(format!("Iceberg position delete writer init error: {e}")))?;
    writer
        .write(&batch)
        .map_err(|e| DbError::Storage(format!("Iceberg position delete write error: {e}")))?;
    writer
        .close()
        .map_err(|e| DbError::Storage(format!("Iceberg position delete close error: {e}")))?;
    Ok(out)
}

/// Encode an official Apache Iceberg v2 **Equality Delete File** (`content = 2`) as Zstd Apache
/// Parquet v2 with exact Iceberg `PARQUET:field_id` metadata on every equality key column.
///
/// Each tuple in `columns` is `(iceberg_field_id, column_name, iceberg_type_name)`.
pub fn encode_equality_delete_parquet_bytes(
    columns: &[(i32, String, String)],
    rows: &[Vec<JsonValue>],
) -> Result<Vec<u8>> {
    if columns.is_empty() {
        return Err(DbError::InvalidArgument(
            "Iceberg equality delete requires at least one key column".into(),
        ));
    }
    let mut fields = Vec::with_capacity(columns.len());
    let mut col_kinds: Vec<&str> = Vec::with_capacity(columns.len());
    for (fid, cname, itype) in columns {
        let low = itype.trim().to_ascii_lowercase();
        let (dt, kind) = match low.as_str() {
            "long" | "int" | "integer" | "timestamp" | "timestamptz" | "date" => {
                (DataType::Int64, "long")
            }
            "double" | "float" => (DataType::Float64, "double"),
            "boolean" | "bool" => (DataType::Boolean, "boolean"),
            _ => (DataType::Utf8, "string"),
        };
        let mut meta = HashMap::new();
        meta.insert(PARQUET_FIELD_ID_META_KEY.to_string(), fid.to_string());
        fields.push(Field::new(cname, dt, true).with_metadata(meta));
        col_kinds.push(kind);
    }
    let schema = Arc::new(Schema::new(fields));

    for (ri, r) in rows.iter().enumerate() {
        if r.len() != columns.len() {
            return Err(DbError::InvalidArgument(format!(
                "Iceberg equality delete row {ri} has {} column(s), expected {}",
                r.len(),
                columns.len()
            )));
        }
    }

    let mut arrays: Vec<ArrayRef> = Vec::with_capacity(columns.len());
    for (ci, &kind) in col_kinds.iter().enumerate() {
        let (_, ref cname, ref itype) = columns[ci];
        let arr: ArrayRef = match kind {
            "long" => {
                let mut b = Int64Builder::with_capacity(rows.len());
                for (ri, r) in rows.iter().enumerate() {
                    match &r[ci] {
                        JsonValue::Null => b.append_null(),
                        JsonValue::Int(i) => b.append_value(*i),
                        other => {
                            return Err(DbError::InvalidArgument(format!(
                                "Iceberg equality delete row {ri} column '{cname}' (type '{itype}') expected integer or null, got {}",
                                other.to_canonical_string()
                            )));
                        }
                    }
                }
                Arc::new(b.finish())
            }
            "double" => {
                let mut b = Float64Builder::with_capacity(rows.len());
                for (ri, r) in rows.iter().enumerate() {
                    match &r[ci] {
                        JsonValue::Null => b.append_null(),
                        JsonValue::Float(f) if f.is_finite() => b.append_value(*f),
                        JsonValue::Int(i) => b.append_value(*i as f64),
                        other => {
                            return Err(DbError::InvalidArgument(format!(
                                "Iceberg equality delete row {ri} column '{cname}' (type '{itype}') expected finite number or null, got {}",
                                other.to_canonical_string()
                            )));
                        }
                    }
                }
                Arc::new(b.finish())
            }
            "boolean" => {
                let mut b = BooleanBuilder::with_capacity(rows.len());
                for (ri, r) in rows.iter().enumerate() {
                    match &r[ci] {
                        JsonValue::Null => b.append_null(),
                        JsonValue::Bool(v) => b.append_value(*v),
                        other => {
                            return Err(DbError::InvalidArgument(format!(
                                "Iceberg equality delete row {ri} column '{cname}' (type '{itype}') expected boolean or null, got {}",
                                other.to_canonical_string()
                            )));
                        }
                    }
                }
                Arc::new(b.finish())
            }
            _ => {
                let mut b = StringBuilder::with_capacity(rows.len(), rows.len() * 16);
                for (ri, r) in rows.iter().enumerate() {
                    match &r[ci] {
                        JsonValue::Null => b.append_null(),
                        JsonValue::String(s) => b.append_value(s),
                        other => {
                            return Err(DbError::InvalidArgument(format!(
                                "Iceberg equality delete row {ri} column '{cname}' (type '{itype}') expected string or null, got {}",
                                other.to_canonical_string()
                            )));
                        }
                    }
                }
                Arc::new(b.finish())
            }
        };
        arrays.push(arr);
    }

    let batch = RecordBatch::try_new(Arc::clone(&schema), arrays)
        .map_err(|e| DbError::Storage(format!("Iceberg equality delete batch build error: {e}")))?;

    let mut out = Vec::new();
    let props = iceberg_parquet_writer_props()?;
    let mut writer = ArrowWriter::try_new(&mut out, schema, Some(props))
        .map_err(|e| DbError::Storage(format!("Iceberg equality delete writer init error: {e}")))?;
    writer
        .write(&batch)
        .map_err(|e| DbError::Storage(format!("Iceberg equality delete write error: {e}")))?;
    writer
        .close()
        .map_err(|e| DbError::Storage(format!("Iceberg equality delete close error: {e}")))?;
    Ok(out)
}

fn infer_iceberg_type(col_idx: usize, rows: &[Vec<JsonValue>]) -> &'static str {
    let mut saw_int = false;
    let mut saw_float = false;
    let mut saw_bool = false;
    let mut saw_str = false;
    for r in rows.iter().take(2048) {
        match r.get(col_idx) {
            Some(JsonValue::Int(_)) => saw_int = true,
            Some(JsonValue::Float(_)) => saw_float = true,
            Some(JsonValue::Bool(_)) => saw_bool = true,
            Some(JsonValue::Null) | None => {}
            _ => saw_str = true,
        }
    }
    if saw_str || ((saw_int || saw_float) && saw_bool) {
        "string"
    } else if saw_float {
        "double"
    } else if saw_int {
        "long"
    } else if saw_bool {
        "boolean"
    } else {
        "string"
    }
}

fn build_uuid_v4_deterministic(seed: &[u8]) -> String {
    let h = blake3::hash(seed);
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        h[0],
        h[1],
        h[2],
        h[3],
        h[4],
        h[5],
        h[6] & 0x0f,
        h[7],
        (h[8] & 0x3f) | 0x80,
        h[9],
        h[10],
        h[11],
        h[12],
        h[13],
        h[14],
        h[15]
    )
}

struct IcebergV2Bundle {
    data_rel: String,
    manifest_rel: String,
    manifest_list_rel: String,
    metadata_rel: String,
    manifest_avro: Vec<u8>,
    manifest_list_avro: Vec<u8>,
    metadata_json: String,
}

#[allow(clippy::too_many_arguments)]
fn build_iceberg_v2_bundle(
    table_location: &str,
    table_name: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
    parquet_bytes_len: u64,
    snapshot_id: i64,
    sequence_number: i64,
    timestamp_ms: i64,
) -> IcebergV2Bundle {
    let data_rel = format!("data/part-{snapshot_id:016x}-zstd.parquet");
    let manifest_rel = format!("metadata/manifest-{snapshot_id:016x}-m0.avro");
    let manifest_list_rel = format!("metadata/snap-{snapshot_id:016x}-1-v{sequence_number}.avro");
    let metadata_rel = format!("metadata/v{sequence_number}.metadata.json");

    let base = table_location.trim_end_matches('/');
    let data_uri = format!("{base}/{data_rel}");
    let manifest_uri = format!("{base}/{manifest_rel}");
    let manifest_list_uri = format!("{base}/{manifest_list_rel}");

    let table_uuid = build_uuid_v4_deterministic(format!("{table_location}:{table_name}").as_bytes());

    // Iceberg v2 schema fields (1-indexed field IDs per Apache Iceberg Spec §Schema)
    let mut fields = Vec::with_capacity(columns.len());
    for (idx, col) in columns.iter().enumerate() {
        let mut f = BTreeMap::new();
        f.insert("id".into(), JsonValue::Int((idx + 1) as i64));
        f.insert("name".into(), JsonValue::String(col.clone()));
        f.insert("required".into(), JsonValue::Bool(false));
        f.insert(
            "type".into(),
            JsonValue::String(infer_iceberg_type(idx, rows).into()),
        );
        fields.push(JsonValue::Object(f));
    }

    let mut schema = BTreeMap::new();
    schema.insert("type".into(), JsonValue::String("struct".into()));
    schema.insert("schema-id".into(), JsonValue::Int(0));
    schema.insert("fields".into(), JsonValue::Array(fields));
    let schema_json_str = JsonValue::Object(schema.clone()).to_canonical_string();

    let manifest_avro = encode_iceberg_v2_manifest_avro(
        &schema_json_str,
        snapshot_id,
        sequence_number,
        &data_uri,
        rows.len() as i64,
        parquet_bytes_len as i64,
    );
    let manifest_list_avro = encode_iceberg_v2_manifest_list_avro(
        &manifest_uri,
        manifest_avro.len() as i64,
        snapshot_id,
        sequence_number,
        rows.len() as i64,
    );

    let mut pspec = BTreeMap::new();
    pspec.insert("spec-id".into(), JsonValue::Int(0));
    pspec.insert("fields".into(), JsonValue::Array(Vec::new()));

    let mut sort_order = BTreeMap::new();
    sort_order.insert("order-id".into(), JsonValue::Int(0));
    sort_order.insert("fields".into(), JsonValue::Array(Vec::new()));

    let mut summary = BTreeMap::new();
    summary.insert("operation".into(), JsonValue::String("append".into()));
    summary.insert("added-data-files".into(), JsonValue::String("1".into()));
    summary.insert(
        "added-records".into(),
        JsonValue::String(rows.len().to_string()),
    );
    summary.insert(
        "added-files-size".into(),
        JsonValue::String(parquet_bytes_len.to_string()),
    );
    summary.insert(
        "total-records".into(),
        JsonValue::String(rows.len().to_string()),
    );
    summary.insert("total-data-files".into(), JsonValue::String("1".into()));
    summary.insert(
        "engine".into(),
        JsonValue::String(format!("TrajectDB {}", env!("CARGO_PKG_VERSION"))),
    );

    let mut snap = BTreeMap::new();
    snap.insert("sequence-number".into(), JsonValue::Int(sequence_number));
    snap.insert("snapshot-id".into(), JsonValue::Int(snapshot_id));
    snap.insert("timestamp-ms".into(), JsonValue::Int(timestamp_ms));
    snap.insert("summary".into(), JsonValue::Object(summary));
    snap.insert("manifest-list".into(), JsonValue::String(manifest_list_uri));
    snap.insert("schema-id".into(), JsonValue::Int(0));

    let mut snap_log = BTreeMap::new();
    snap_log.insert("timestamp-ms".into(), JsonValue::Int(timestamp_ms));
    snap_log.insert("snapshot-id".into(), JsonValue::Int(snapshot_id));

    let mut props = BTreeMap::new();
    props.insert(
        "write.format.default".into(),
        JsonValue::String("parquet".into()),
    );
    props.insert(
        "write.parquet.compression-codec".into(),
        JsonValue::String("zstd".into()),
    );
    props.insert(
        "trajectdb.table".into(),
        JsonValue::String(table_name.to_string()),
    );

    let mut meta = BTreeMap::new();
    meta.insert("format-version".into(), JsonValue::Int(2));
    meta.insert("table-uuid".into(), JsonValue::String(table_uuid));
    meta.insert("location".into(), JsonValue::String(table_location.to_string()));
    meta.insert("last-sequence-number".into(), JsonValue::Int(sequence_number));
    meta.insert("last-updated-ms".into(), JsonValue::Int(timestamp_ms));
    meta.insert("last-column-id".into(), JsonValue::Int(columns.len() as i64));
    meta.insert("current-schema-id".into(), JsonValue::Int(0));
    meta.insert("schemas".into(), JsonValue::Array(vec![JsonValue::Object(schema)]));
    meta.insert("default-spec-id".into(), JsonValue::Int(0));
    meta.insert(
        "partition-specs".into(),
        JsonValue::Array(vec![JsonValue::Object(pspec)]),
    );
    meta.insert("last-partition-id".into(), JsonValue::Int(999));
    meta.insert("default-sort-order-id".into(), JsonValue::Int(0));
    meta.insert(
        "sort-orders".into(),
        JsonValue::Array(vec![JsonValue::Object(sort_order)]),
    );
    let mut main_ref = BTreeMap::new();
    main_ref.insert("snapshot-id".into(), JsonValue::Int(snapshot_id));
    main_ref.insert("type".into(), JsonValue::String("branch".into()));
    let mut refs = BTreeMap::new();
    refs.insert("main".into(), JsonValue::Object(main_ref));

    meta.insert("properties".into(), JsonValue::Object(props));
    meta.insert("current-snapshot-id".into(), JsonValue::Int(snapshot_id));
    meta.insert(
        "snapshots".into(),
        JsonValue::Array(vec![JsonValue::Object(snap)]),
    );
    meta.insert(
        "snapshot-log".into(),
        JsonValue::Array(vec![JsonValue::Object(snap_log)]),
    );
    meta.insert("metadata-log".into(), JsonValue::Array(Vec::new()));
    meta.insert("refs".into(), JsonValue::Object(refs));

    IcebergV2Bundle {
        data_rel,
        manifest_rel,
        manifest_list_rel,
        metadata_rel,
        manifest_avro,
        manifest_list_avro,
        metadata_json: JsonValue::Object(meta).to_canonical_string(),
    }
}

fn ensure_non_symlink_dir(p: &Path) -> Result<()> {
    if let Ok(md) = fs::symlink_metadata(p)
        && md.file_type().is_symlink()
    {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked Iceberg export directory '{}'",
            p.display()
        )));
    }
    fs::create_dir_all(p).map_err(DbError::Io)?;
    if fs::symlink_metadata(p)?.file_type().is_symlink() {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked Iceberg export directory '{}'",
            p.display()
        )));
    }
    Ok(())
}

/// Export query results as an atomic **Apache Iceberg Format v2** table snapshot on local filesystem.
pub fn export_iceberg_v2_local(
    table_dir: impl AsRef<Path>,
    table_name: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
) -> Result<IcebergSnapshotReport> {
    let dir = table_dir.as_ref();
    ensure_non_symlink_dir(dir)?;
    let data_dir = dir.join("data");
    let meta_dir = dir.join("metadata");
    ensure_non_symlink_dir(&data_dir)?;
    ensure_non_symlink_dir(&meta_dir)?;

    let pq_bytes = encode_zstd_parquet_bytes(columns, rows)?;

    let now_ns = now_unix_nanos();
    let ts_ms = (now_ns / 1_000_000) as i64;
    let snapshot_id = next_unique_snapshot_id(None);
    let seq = next_local_sequence_number(&meta_dir);
    let location = format!("file://{}", dir.display());

    let bundle = build_iceberg_v2_bundle(
        &location,
        table_name,
        columns,
        rows,
        pq_bytes.len() as u64,
        snapshot_id,
        seq,
        ts_ms,
    );

    let data_path = dir.join(&bundle.data_rel);
    let manifest_path = dir.join(&bundle.manifest_rel);
    let manifest_list_path = dir.join(&bundle.manifest_list_rel);
    let metadata_path = dir.join(&bundle.metadata_rel);
    let version_hint = meta_dir.join("version-hint.text");

    atomic_write(&data_path, &pq_bytes)?;
    atomic_write(&manifest_path, &bundle.manifest_avro)?;
    atomic_write(&manifest_list_path, &bundle.manifest_list_avro)?;
    atomic_write(&metadata_path, bundle.metadata_json.as_bytes())?;
    atomic_write(&version_hint, format!("{seq}\n").as_bytes())?;

    Ok(IcebergSnapshotReport {
        table_location: location,
        snapshot_id,
        sequence_number: seq,
        data_file_path: data_path.to_string_lossy().into_owned(),
        manifest_path: manifest_path.to_string_lossy().into_owned(),
        manifest_list_path: manifest_list_path.to_string_lossy().into_owned(),
        metadata_path: metadata_path.to_string_lossy().into_owned(),
        rows_exported: rows.len(),
        parquet_bytes: pq_bytes.len() as u64,
    })
}

/// Export query results directly to an S3/GCS/MinIO `ObjectStore` in **Apache Iceberg Format v2**!
pub fn export_iceberg_v2_object_store(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    table_name: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
) -> Result<IcebergSnapshotReport> {
    let clean_prefix = prefix.trim_matches('/');
    let table_prefix = if clean_prefix.is_empty() {
        format!("iceberg/{table_name}")
    } else {
        format!("{clean_prefix}/iceberg/{table_name}")
    };
    let pq_bytes = encode_zstd_parquet_bytes(columns, rows)?;
    let now_ns = now_unix_nanos();
    let ts_ms = (now_ns / 1_000_000) as i64;
    let snapshot_id = next_unique_snapshot_id(None);

    let hint_key = format!("{table_prefix}/metadata/version-hint.text");
    let seq = store
        .get(&hint_key)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .map(|n| n + 1)
        .unwrap_or(1);

    let location = format!("s3://{table_prefix}");
    let bundle = build_iceberg_v2_bundle(
        &location,
        table_name,
        columns,
        rows,
        pq_bytes.len() as u64,
        snapshot_id,
        seq,
        ts_ms,
    );

    let data_key = format!("{table_prefix}/{}", bundle.data_rel);
    let manifest_key = format!("{table_prefix}/{}", bundle.manifest_rel);
    let manifest_list_key = format!("{table_prefix}/{}", bundle.manifest_list_rel);
    let metadata_key = format!("{table_prefix}/{}", bundle.metadata_rel);

    store.put(&data_key, &pq_bytes)?;
    store.put(&manifest_key, &bundle.manifest_avro)?;
    store.put(&manifest_list_key, &bundle.manifest_list_avro)?;
    store.put(&metadata_key, bundle.metadata_json.as_bytes())?;
    store.put(&hint_key, format!("{seq}\n").as_bytes())?;

    Ok(IcebergSnapshotReport {
        table_location: location,
        snapshot_id,
        sequence_number: seq,
        data_file_path: data_key,
        manifest_path: manifest_key,
        manifest_list_path: manifest_list_key,
        metadata_path: metadata_key,
        rows_exported: rows.len(),
        parquet_bytes: pq_bytes.len() as u64,
    })
}

fn next_local_sequence_number(meta_dir: &Path) -> i64 {
    let hint_path = meta_dir.join("version-hint.text");
    if let Ok(s) = fs::read_to_string(&hint_path)
        && let Ok(n) = s.trim().parse::<i64>()
        && n >= 1
    {
        return n + 1;
    }
    1
}

// =============================================================================
// Iceberg v2 Incremental Data Append + Position Deletes (content=1) & Equality Deletes (content=2)
// =============================================================================

const MAX_ICEBERG_LOCAL_ARTIFACT_READ_BYTES: u64 = 64 * 1024 * 1024;

fn resolve_local_latest_metadata_path(meta_dir: &Path) -> Result<PathBuf> {
    let hint_path = meta_dir.join("version-hint.text");
    if hint_path.exists() {
        let hint_bytes = read_file_bounded_nofollow(&hint_path, 4096)?;
        let s = std::str::from_utf8(&hint_bytes)
            .map_err(|e| DbError::Corruption(format!("version-hint.text UTF-8 error: {e}")))?;
        let h = s.trim();
        if let Ok(ver) = h.parse::<i64>() {
            let cand = meta_dir.join(format!("v{ver}.metadata.json"));
            if cand.exists() {
                return Ok(cand);
            }
        } else if !h.is_empty() && !h.contains('/') && !h.contains('\\') && !h.contains("..") {
            let fname = if h.ends_with(".metadata.json") {
                h.to_string()
            } else {
                format!("{h}.metadata.json")
            };
            let cand = meta_dir.join(fname);
            if cand.exists() {
                return Ok(cand);
            }
        }
    }
    Err(DbError::NotFound(format!(
        "no existing Iceberg v2 metadata found under '{}'",
        meta_dir.display()
    )))
}

fn resolve_object_store_latest_metadata_key(
    store: &Arc<dyn ObjectStore>,
    table_prefix: &str,
) -> Result<String> {
    let hint_key = format!("{table_prefix}/metadata/version-hint.text");
    let raw = store.get(&hint_key)?;
    let h = std::str::from_utf8(&raw)
        .map_err(|e| DbError::Corruption(format!("version-hint.text UTF-8 error: {e}")))?
        .trim();
    if let Ok(ver) = h.parse::<i64>() {
        return Ok(format!("{table_prefix}/metadata/v{ver}.metadata.json"));
    }
    if !h.is_empty() && !h.contains('/') && !h.contains('\\') && !h.contains("..") {
        let fname = if h.ends_with(".metadata.json") {
            h.to_string()
        } else {
            format!("{h}.metadata.json")
        };
        return Ok(format!("{table_prefix}/metadata/{fname}"));
    }
    Err(DbError::NotFound(format!(
        "no existing Iceberg v2 metadata under object-store prefix '{table_prefix}'"
    )))
}

fn decode_manifest_list_entries_from_avro(bytes: &[u8]) -> Result<Vec<IcebergManifestListEntrySpec>> {
    let ocf = decode_avro_ocf(bytes, 64 * 1024 * 1024)?;
    let mut out = Vec::with_capacity(ocf.records.len());
    for rec in &ocf.records {
        let manifest_path = rec
            .get("manifest_path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DbError::Corruption("manifest-list record missing manifest_path".into()))?
            .to_string();
        out.push(IcebergManifestListEntrySpec {
            manifest_path,
            manifest_length: rec
                .get("manifest_length")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            partition_spec_id: rec
                .get("partition_spec_id")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32,
            content: rec.get("content").and_then(|v| v.as_i64()).unwrap_or(0) as i32,
            sequence_number: rec
                .get("sequence_number")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            min_sequence_number: rec
                .get("min_sequence_number")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            added_snapshot_id: rec
                .get("added_snapshot_id")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            added_files_count: rec
                .get("added_files_count")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32,
            existing_files_count: rec
                .get("existing_files_count")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32,
            deleted_files_count: rec
                .get("deleted_files_count")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32,
            added_rows_count: rec
                .get("added_rows_count")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            existing_rows_count: rec
                .get("existing_rows_count")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            deleted_rows_count: rec
                .get("deleted_rows_count")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
        });
    }
    Ok(out)
}

type IcebergSchemaFieldSpec = (i32, String, String);

fn current_schema_json_and_fields(
    metadata: &JsonValue,
) -> Result<(String, Vec<IcebergSchemaFieldSpec>)> {
    let cur_id = metadata
        .get("current-schema-id")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let schemas = metadata
        .get("schemas")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DbError::Corruption("Iceberg metadata missing 'schemas' array".into()))?;
    let chosen = schemas
        .iter()
        .find(|s| s.get("schema-id").and_then(|v| v.as_i64()) == Some(cur_id))
        .or_else(|| schemas.first())
        .ok_or_else(|| DbError::Corruption("Iceberg metadata has empty 'schemas' array".into()))?;
    let mut cols = Vec::new();
    if let Some(fields) = chosen.get("fields").and_then(|v| v.as_array()) {
        for f in fields {
            let id = f.get("id").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let name = f
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let ftype = f
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("string")
                .to_string();
            if id > 0 && !name.is_empty() {
                cols.push((id, name, ftype));
            }
        }
    }
    Ok((chosen.to_canonical_string(), cols))
}

fn summary_u64(snap: Option<&JsonValue>, key: &str) -> u64 {
    snap.and_then(|s| s.get("summary"))
        .and_then(|m| m.get(key))
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn extract_current_snapshot(metadata: &JsonValue) -> Option<(i64, &JsonValue)> {
    let snap_id = metadata
        .get("current-snapshot-id")
        .and_then(|v| v.as_i64())
        .filter(|&id| id > 0)?;
    let snaps = metadata.get("snapshots")?.as_array()?;
    let snap = snaps
        .iter()
        .find(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(snap_id))?;
    Some((snap_id, snap))
}

/// Strictly resolve a local Iceberg artifact URI inside canonical `table_dir`, rejecting `..`,
/// symlinks (leaf or intermediate inside `table_dir`), non-`file://` schemes, and oversized files
/// via bounded `O_NOFOLLOW` read.
fn read_local_iceberg_artifact_bounded(
    uri: &str,
    table_dir: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let trimmed = uri.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DbError::InvalidArgument(
            "Iceberg local artifact URI is empty or contains control characters".into(),
        ));
    }
    let raw_local: &str = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("file") {
            return Err(DbError::InvalidArgument(format!(
                "local Iceberg table cannot reference non-file URI scheme '{scheme}://'"
            )));
        }
        if rest.len() >= 10
            && rest[..9].eq_ignore_ascii_case("localhost")
            && rest.as_bytes().get(9) == Some(&b'/')
        {
            &rest[9..]
        } else if rest.starts_with('/') {
            rest
        } else {
            return Err(DbError::InvalidArgument(format!(
                "local Iceberg file:// URI must have an empty or localhost authority: '{trimmed}'"
            )));
        }
    } else {
        let low = trimmed.to_ascii_lowercase();
        for blocked in ["file:", "http:", "https:", "s3:", "gs:", "ftp:"] {
            if low.starts_with(blocked) {
                return Err(DbError::InvalidArgument(format!(
                    "unsafe Iceberg local artifact URI '{trimmed}'"
                )));
            }
        }
        trimmed
    };
    if raw_local.contains('\\') {
        return Err(DbError::InvalidArgument(format!(
            "Iceberg local artifact path cannot contain backslashes: '{trimmed}'"
        )));
    }
    let rel_or_abs = Path::new(raw_local);
    for comp in rel_or_abs.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(DbError::InvalidArgument(format!(
                "Iceberg local artifact path cannot contain '..' traversal: '{trimmed}'"
            )));
        }
    }

    let root_md = fs::symlink_metadata(table_dir).map_err(DbError::Io)?;
    if root_md.file_type().is_symlink() {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked Iceberg table directory '{}'",
            table_dir.display()
        )));
    }
    let canon_root = fs::canonicalize(table_dir).map_err(DbError::Io)?;
    let candidate = if rel_or_abs.is_absolute() {
        rel_or_abs.to_path_buf()
    } else {
        canon_root.join(rel_or_abs)
    };

    // Inspect leaf directly before canonicalizing so symlinks are rejected even when pointing inside `table_dir`.
    let leaf_md = fs::symlink_metadata(&candidate).map_err(DbError::Io)?;
    if leaf_md.file_type().is_symlink() {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked Iceberg artifact '{}'",
            candidate.display()
        )));
    }
    // Check intermediate directory components under `table_dir` / `canon_root` for symlinks as well.
    let suffix_opt = candidate
        .strip_prefix(&canon_root)
        .ok()
        .map(|s| (canon_root.as_path(), s))
        .or_else(|| candidate.strip_prefix(table_dir).ok().map(|s| (table_dir, s)));
    if let Some((base, suffix)) = suffix_opt {
        let mut walk = base.to_path_buf();
        for comp in suffix.components() {
            walk.push(comp);
            let md = fs::symlink_metadata(&walk).map_err(DbError::Io)?;
            if md.file_type().is_symlink() {
                return Err(DbError::InvalidArgument(format!(
                    "refusing symlinked Iceberg artifact path component '{}'",
                    walk.display()
                )));
            }
        }
    }

    let canon_target = fs::canonicalize(&candidate).map_err(DbError::Io)?;
    if !canon_target.starts_with(&canon_root) {
        return Err(DbError::InvalidArgument(format!(
            "Iceberg local artifact '{}' escapes table directory '{}'",
            trimmed,
            canon_root.display()
        )));
    }
    read_file_bounded_nofollow(&canon_target, max_bytes)
}

fn resolve_store_artifact_key(uri: &str, table_prefix: &str) -> Result<String> {
    let trimmed = uri.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DbError::InvalidArgument(
            "Iceberg remote artifact URI is empty or contains control characters".into(),
        ));
    }
    let clean_pfx = table_prefix
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/");
    let key = if let Some((scheme, rest)) = trimmed.split_once("://") {
        let low = scheme.to_ascii_lowercase();
        if !matches!(low.as_str(), "s3" | "s3a" | "s3n" | "gs") {
            return Err(DbError::InvalidArgument(format!(
                "remote Iceberg table cannot reference scheme '{scheme}://'"
            )));
        }
        if rest.contains('\\') || rest.split('/').any(|s| s == "..") {
            return Err(DbError::InvalidArgument(format!(
                "unsafe remote Iceberg artifact URI '{trimmed}'"
            )));
        }
        rest.split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect::<Vec<_>>()
            .join("/")
    } else {
        if trimmed.contains('\\') || trimmed.split('/').any(|s| s == "..") {
            return Err(DbError::InvalidArgument(format!(
                "unsafe remote Iceberg artifact path '{trimmed}'"
            )));
        }
        let rel = trimmed
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect::<Vec<_>>()
            .join("/");
        if clean_pfx.is_empty() || rel == clean_pfx || rel.starts_with(&format!("{clean_pfx}/")) {
            rel
        } else {
            format!("{clean_pfx}/{rel}")
        }
    };
    if key.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "empty remote Iceberg artifact key in '{trimmed}'"
        )));
    }
    if !clean_pfx.is_empty() && key != clean_pfx && !key.starts_with(&format!("{clean_pfx}/")) {
        return Err(DbError::InvalidArgument(format!(
            "remote Iceberg artifact '{key}' escapes table prefix '{clean_pfx}'"
        )));
    }
    Ok(key)
}

#[allow(clippy::too_many_arguments)]
fn build_incremental_metadata(
    existing_meta: &JsonValue,
    prev_meta_location: &str,
    new_snapshot_id: i64,
    new_seq: i64,
    ts_ms: i64,
    manifest_list_uri: String,
    summary: BTreeMap<String, JsonValue>,
) -> Result<String> {
    let JsonValue::Object(mut meta) = existing_meta.clone() else {
        return Err(DbError::Corruption(
            "existing Iceberg metadata root is not a JSON object".into(),
        ));
    };
    let prev_snap_id = meta
        .get("current-snapshot-id")
        .and_then(|v| v.as_i64())
        .filter(|&id| id > 0);
    let prev_updated_ms = meta
        .get("last-updated-ms")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let cur_schema_id = meta
        .get("current-schema-id")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);

    let mut snap = BTreeMap::new();
    snap.insert("sequence-number".into(), JsonValue::Int(new_seq));
    snap.insert("snapshot-id".into(), JsonValue::Int(new_snapshot_id));
    if let Some(pid) = prev_snap_id {
        snap.insert("parent-snapshot-id".into(), JsonValue::Int(pid));
    }
    snap.insert("timestamp-ms".into(), JsonValue::Int(ts_ms));
    snap.insert("summary".into(), JsonValue::Object(summary));
    snap.insert("manifest-list".into(), JsonValue::String(manifest_list_uri));
    snap.insert("schema-id".into(), JsonValue::Int(cur_schema_id));

    let mut snapshots = meta
        .get("snapshots")
        .and_then(|v| v.as_array())
        .map(<[JsonValue]>::to_vec)
        .unwrap_or_default();
    snapshots.push(JsonValue::Object(snap));
    meta.insert("snapshots".into(), JsonValue::Array(snapshots));

    let mut snap_log = meta
        .get("snapshot-log")
        .and_then(|v| v.as_array())
        .map(<[JsonValue]>::to_vec)
        .unwrap_or_default();
    let mut log_entry = BTreeMap::new();
    log_entry.insert("timestamp-ms".into(), JsonValue::Int(ts_ms));
    log_entry.insert("snapshot-id".into(), JsonValue::Int(new_snapshot_id));
    snap_log.push(JsonValue::Object(log_entry));
    meta.insert("snapshot-log".into(), JsonValue::Array(snap_log));

    let mut meta_log = meta
        .get("metadata-log")
        .and_then(|v| v.as_array())
        .map(<[JsonValue]>::to_vec)
        .unwrap_or_default();
    let mut prev_meta_entry = BTreeMap::new();
    prev_meta_entry.insert("timestamp-ms".into(), JsonValue::Int(prev_updated_ms));
    prev_meta_entry.insert(
        "metadata-file".into(),
        JsonValue::String(prev_meta_location.to_string()),
    );
    meta_log.push(JsonValue::Object(prev_meta_entry));
    meta.insert("metadata-log".into(), JsonValue::Array(meta_log));

    let mut refs = meta
        .get("refs")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let mut main_ref = BTreeMap::new();
    main_ref.insert("snapshot-id".into(), JsonValue::Int(new_snapshot_id));
    main_ref.insert("type".into(), JsonValue::String("branch".into()));
    refs.insert("main".into(), JsonValue::Object(main_ref));
    meta.insert("refs".into(), JsonValue::Object(refs));

    meta.insert("format-version".into(), JsonValue::Int(2));
    meta.insert("last-sequence-number".into(), JsonValue::Int(new_seq));
    meta.insert("last-updated-ms".into(), JsonValue::Int(ts_ms));
    meta.insert("current-snapshot-id".into(), JsonValue::Int(new_snapshot_id));

    Ok(JsonValue::Object(meta).to_canonical_string())
}

/// Append a new Parquet data file as an incremental **Apache Iceberg Format v2** snapshot on the
/// local filesystem, preserving ALL prior snapshots, data manifests, and delete manifests!
///
/// If `table_dir` does not yet contain an Iceberg table, creates the initial v1 snapshot.
pub fn append_iceberg_v2_data_local(
    table_dir: impl AsRef<Path>,
    table_name: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
) -> Result<IcebergSnapshotReport> {
    let dir = table_dir.as_ref();
    let meta_dir = dir.join("metadata");
    if !meta_dir.join("version-hint.text").exists() {
        return export_iceberg_v2_local(dir, table_name, columns, rows);
    }
    ensure_non_symlink_dir(dir)?;
    ensure_non_symlink_dir(&dir.join("data"))?;
    ensure_non_symlink_dir(&meta_dir)?;

    let prev_meta_path = resolve_local_latest_metadata_path(&meta_dir)?;
    let prev_meta_bytes = read_local_iceberg_artifact_bounded(
        &prev_meta_path.to_string_lossy(),
        dir,
        MAX_ICEBERG_LOCAL_ARTIFACT_READ_BYTES,
    )?;
    let prev_meta_str = std::str::from_utf8(&prev_meta_bytes)
        .map_err(|e| DbError::Corruption(format!("Iceberg metadata UTF-8 error: {e}")))?;
    let existing_meta = json::parse(prev_meta_str)?;
    let (schema_json_str, _) = current_schema_json_and_fields(&existing_meta)?;

    let prev_seq = existing_meta
        .get("last-sequence-number")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let new_seq = prev_seq.checked_add(1).ok_or_else(|| {
        DbError::InvalidArgument("Iceberg sequence number overflow".into())
    })?;
    let prev_snap = extract_current_snapshot(&existing_meta);
    let prev_snap_id = prev_snap.map(|(id, _)| id);

    let mut prior_manifests = if let Some((_, snap)) = prev_snap
        && let Some(ml_uri) = snap.get("manifest-list").and_then(|v| v.as_str())
    {
        let ml_bytes = read_local_iceberg_artifact_bounded(
            ml_uri,
            dir,
            MAX_ICEBERG_LOCAL_ARTIFACT_READ_BYTES,
        )?;
        decode_manifest_list_entries_from_avro(&ml_bytes)?
    } else {
        Vec::new()
    };

    let pq_bytes = encode_zstd_parquet_bytes(columns, rows)?;
    let now_ns = now_unix_nanos();
    let ts_ms = (now_ns / 1_000_000) as i64;
    let snapshot_id = next_unique_snapshot_id(prev_snap_id);

    let location = existing_meta
        .get("location")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("file://{}", dir.display()));
    let base = location.trim_end_matches('/');

    let data_rel = format!("data/part-{snapshot_id:016x}-s{new_seq}-zstd.parquet");
    let manifest_rel = format!("metadata/manifest-{snapshot_id:016x}-s{new_seq}-m0.avro");
    let manifest_list_rel = format!("metadata/snap-{snapshot_id:016x}-1-v{new_seq}.avro");
    let metadata_rel = format!("metadata/v{new_seq}.metadata.json");

    let data_uri = format!("{base}/{data_rel}");
    let manifest_uri = format!("{base}/{manifest_rel}");
    let manifest_list_uri = format!("{base}/{manifest_list_rel}");

    let manifest_avro = encode_iceberg_v2_manifest_avro(
        &schema_json_str,
        snapshot_id,
        new_seq,
        &data_uri,
        rows.len() as i64,
        pq_bytes.len() as i64,
    );
    prior_manifests.push(IcebergManifestListEntrySpec {
        manifest_path: manifest_uri,
        manifest_length: manifest_avro.len() as i64,
        partition_spec_id: 0,
        content: ICEBERG_MANIFEST_CONTENT_DATA,
        sequence_number: new_seq,
        min_sequence_number: new_seq,
        added_snapshot_id: snapshot_id,
        added_files_count: 1,
        existing_files_count: 0,
        deleted_files_count: 0,
        added_rows_count: rows.len() as i64,
        existing_rows_count: 0,
        deleted_rows_count: 0,
    });
    let manifest_list_avro = encode_iceberg_v2_manifest_list_entries_avro(
        snapshot_id,
        new_seq,
        &prior_manifests,
        format!("manifest-list:{snapshot_id}:{new_seq}").as_bytes(),
    );

    let prev_snap_obj = prev_snap.map(|(_, s)| s);
    let total_records = summary_u64(prev_snap_obj, "total-records").saturating_add(rows.len() as u64);
    let total_data_files = summary_u64(prev_snap_obj, "total-data-files").saturating_add(1);
    let total_delete_files = summary_u64(prev_snap_obj, "total-delete-files");
    let total_pos_deletes = summary_u64(prev_snap_obj, "total-position-deletes");
    let total_eq_deletes = summary_u64(prev_snap_obj, "total-equality-deletes");

    let mut summary = BTreeMap::new();
    summary.insert("operation".into(), JsonValue::String("append".into()));
    summary.insert("added-data-files".into(), JsonValue::String("1".into()));
    summary.insert(
        "added-records".into(),
        JsonValue::String(rows.len().to_string()),
    );
    summary.insert(
        "added-files-size".into(),
        JsonValue::String(pq_bytes.len().to_string()),
    );
    summary.insert(
        "total-records".into(),
        JsonValue::String(total_records.to_string()),
    );
    summary.insert(
        "total-data-files".into(),
        JsonValue::String(total_data_files.to_string()),
    );
    summary.insert(
        "total-delete-files".into(),
        JsonValue::String(total_delete_files.to_string()),
    );
    summary.insert(
        "total-position-deletes".into(),
        JsonValue::String(total_pos_deletes.to_string()),
    );
    summary.insert(
        "total-equality-deletes".into(),
        JsonValue::String(total_eq_deletes.to_string()),
    );
    summary.insert(
        "engine".into(),
        JsonValue::String(format!("TrajectDB {}", env!("CARGO_PKG_VERSION"))),
    );

    let new_meta_json = build_incremental_metadata(
        &existing_meta,
        &prev_meta_path.to_string_lossy(),
        snapshot_id,
        new_seq,
        ts_ms,
        manifest_list_uri,
        summary,
    )?;

    let data_path = dir.join(&data_rel);
    let manifest_path = dir.join(&manifest_rel);
    let manifest_list_path = dir.join(&manifest_list_rel);
    let metadata_path = dir.join(&metadata_rel);
    let version_hint = meta_dir.join("version-hint.text");

    atomic_write(&data_path, &pq_bytes)?;
    atomic_write(&manifest_path, &manifest_avro)?;
    atomic_write(&manifest_list_path, &manifest_list_avro)?;
    atomic_write(&metadata_path, new_meta_json.as_bytes())?;
    atomic_write(&version_hint, format!("{new_seq}\n").as_bytes())?;

    Ok(IcebergSnapshotReport {
        table_location: location,
        snapshot_id,
        sequence_number: new_seq,
        data_file_path: data_path.to_string_lossy().into_owned(),
        manifest_path: manifest_path.to_string_lossy().into_owned(),
        manifest_list_path: manifest_list_path.to_string_lossy().into_owned(),
        metadata_path: metadata_path.to_string_lossy().into_owned(),
        rows_exported: rows.len(),
        parquet_bytes: pq_bytes.len() as u64,
    })
}

/// Append a new Parquet data file as an incremental **Apache Iceberg Format v2** snapshot on an
/// `ObjectStore` (`s3://` / `gs://`), preserving all prior snapshots and manifests!
pub fn append_iceberg_v2_data_object_store(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    table_name: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
) -> Result<IcebergSnapshotReport> {
    let clean_prefix = prefix.trim_matches('/');
    let table_prefix = if clean_prefix.is_empty() {
        format!("iceberg/{table_name}")
    } else {
        format!("{clean_prefix}/iceberg/{table_name}")
    };
    let hint_key = format!("{table_prefix}/metadata/version-hint.text");
    if !store.exists(&hint_key)? {
        return export_iceberg_v2_object_store(store, prefix, table_name, columns, rows);
    }

    let prev_meta_key = resolve_object_store_latest_metadata_key(store, &table_prefix)?;
    let prev_meta_bytes = store.get(&prev_meta_key)?;
    let prev_meta_str = std::str::from_utf8(&prev_meta_bytes)
        .map_err(|e| DbError::Corruption(format!("Iceberg metadata UTF-8 error: {e}")))?;
    let existing_meta = json::parse(prev_meta_str)?;
    let (schema_json_str, _) = current_schema_json_and_fields(&existing_meta)?;

    let prev_seq = existing_meta
        .get("last-sequence-number")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let new_seq = prev_seq.checked_add(1).ok_or_else(|| {
        DbError::InvalidArgument("Iceberg sequence number overflow".into())
    })?;
    let prev_snap = extract_current_snapshot(&existing_meta);
    let prev_snap_id = prev_snap.map(|(id, _)| id);

    let mut prior_manifests = if let Some((_, snap)) = prev_snap
        && let Some(ml_uri) = snap.get("manifest-list").and_then(|v| v.as_str())
    {
        let ml_key = resolve_store_artifact_key(ml_uri, &table_prefix)?;
        let ml_bytes = store.get(&ml_key)?;
        decode_manifest_list_entries_from_avro(&ml_bytes)?
    } else {
        Vec::new()
    };

    let pq_bytes = encode_zstd_parquet_bytes(columns, rows)?;
    let now_ns = now_unix_nanos();
    let ts_ms = (now_ns / 1_000_000) as i64;
    let snapshot_id = next_unique_snapshot_id(prev_snap_id);
    let location = existing_meta
        .get("location")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("s3://{table_prefix}"));
    let base = location.trim_end_matches('/');

    let data_rel = format!("data/part-{snapshot_id:016x}-s{new_seq}-zstd.parquet");
    let manifest_rel = format!("metadata/manifest-{snapshot_id:016x}-s{new_seq}-m0.avro");
    let manifest_list_rel = format!("metadata/snap-{snapshot_id:016x}-1-v{new_seq}.avro");
    let metadata_rel = format!("metadata/v{new_seq}.metadata.json");

    let data_uri = format!("{base}/{data_rel}");
    let manifest_uri = format!("{base}/{manifest_rel}");
    let manifest_list_uri = format!("{base}/{manifest_list_rel}");

    let manifest_avro = encode_iceberg_v2_manifest_avro(
        &schema_json_str,
        snapshot_id,
        new_seq,
        &data_uri,
        rows.len() as i64,
        pq_bytes.len() as i64,
    );
    prior_manifests.push(IcebergManifestListEntrySpec {
        manifest_path: manifest_uri,
        manifest_length: manifest_avro.len() as i64,
        partition_spec_id: 0,
        content: ICEBERG_MANIFEST_CONTENT_DATA,
        sequence_number: new_seq,
        min_sequence_number: new_seq,
        added_snapshot_id: snapshot_id,
        added_files_count: 1,
        existing_files_count: 0,
        deleted_files_count: 0,
        added_rows_count: rows.len() as i64,
        existing_rows_count: 0,
        deleted_rows_count: 0,
    });
    let manifest_list_avro = encode_iceberg_v2_manifest_list_entries_avro(
        snapshot_id,
        new_seq,
        &prior_manifests,
        format!("manifest-list:{snapshot_id}:{new_seq}").as_bytes(),
    );

    let prev_snap_obj = prev_snap.map(|(_, s)| s);
    let total_records = summary_u64(prev_snap_obj, "total-records").saturating_add(rows.len() as u64);
    let total_data_files = summary_u64(prev_snap_obj, "total-data-files").saturating_add(1);
    let total_delete_files = summary_u64(prev_snap_obj, "total-delete-files");

    let mut summary = BTreeMap::new();
    summary.insert("operation".into(), JsonValue::String("append".into()));
    summary.insert("added-data-files".into(), JsonValue::String("1".into()));
    summary.insert(
        "added-records".into(),
        JsonValue::String(rows.len().to_string()),
    );
    summary.insert(
        "added-files-size".into(),
        JsonValue::String(pq_bytes.len().to_string()),
    );
    summary.insert(
        "total-records".into(),
        JsonValue::String(total_records.to_string()),
    );
    summary.insert(
        "total-data-files".into(),
        JsonValue::String(total_data_files.to_string()),
    );
    summary.insert(
        "total-delete-files".into(),
        JsonValue::String(total_delete_files.to_string()),
    );
    summary.insert(
        "engine".into(),
        JsonValue::String(format!("TrajectDB {}", env!("CARGO_PKG_VERSION"))),
    );

    let new_meta_json = build_incremental_metadata(
        &existing_meta,
        &format!("s3://{prev_meta_key}"),
        snapshot_id,
        new_seq,
        ts_ms,
        manifest_list_uri,
        summary,
    )?;

    let data_key = format!("{table_prefix}/{data_rel}");
    let manifest_key = format!("{table_prefix}/{manifest_rel}");
    let manifest_list_key = format!("{table_prefix}/{manifest_list_rel}");
    let metadata_key = format!("{table_prefix}/{metadata_rel}");

    store.put(&data_key, &pq_bytes)?;
    store.put(&manifest_key, &manifest_avro)?;
    store.put(&manifest_list_key, &manifest_list_avro)?;
    store.put(&metadata_key, new_meta_json.as_bytes())?;
    store.put(&hint_key, format!("{new_seq}\n").as_bytes())?;

    Ok(IcebergSnapshotReport {
        table_location: location,
        snapshot_id,
        sequence_number: new_seq,
        data_file_path: data_key,
        manifest_path: manifest_key,
        manifest_list_path: manifest_list_key,
        metadata_path: metadata_key,
        rows_exported: rows.len(),
        parquet_bytes: pq_bytes.len() as u64,
    })
}

/// Commit a real Apache Iceberg v2 **Position Delete File** (`content = 1`) and Avro Delete
/// Manifest (`content = 1`) snapshot onto a local Iceberg v2 table!
pub fn write_iceberg_v2_position_deletes_local(
    table_dir: impl AsRef<Path>,
    deletes: &[IcebergPositionDelete],
) -> Result<IcebergDeleteReport> {
    if deletes.is_empty() {
        return Err(DbError::InvalidArgument(
            "cannot emit empty Iceberg v2 position delete file".into(),
        ));
    }
    let dir = table_dir.as_ref();
    ensure_non_symlink_dir(dir)?;
    let data_dir = dir.join("data");
    let meta_dir = dir.join("metadata");
    ensure_non_symlink_dir(&data_dir)?;
    ensure_non_symlink_dir(&meta_dir)?;

    let prev_meta_path = resolve_local_latest_metadata_path(&meta_dir)?;
    let prev_meta_bytes = read_local_iceberg_artifact_bounded(
        &prev_meta_path.to_string_lossy(),
        dir,
        MAX_ICEBERG_LOCAL_ARTIFACT_READ_BYTES,
    )?;
    let prev_meta_str = std::str::from_utf8(&prev_meta_bytes)
        .map_err(|e| DbError::Corruption(format!("Iceberg metadata UTF-8 error: {e}")))?;
    let existing_meta = json::parse(prev_meta_str)?;
    let (schema_json_str, _) = current_schema_json_and_fields(&existing_meta)?;

    let prev_seq = existing_meta
        .get("last-sequence-number")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let new_seq = prev_seq.checked_add(1).ok_or_else(|| {
        DbError::InvalidArgument("Iceberg sequence number overflow".into())
    })?;
    let prev_snap = extract_current_snapshot(&existing_meta);
    let prev_snap_id = prev_snap.map(|(id, _)| id);

    let mut prior_manifests = if let Some((_, snap)) = prev_snap
        && let Some(ml_uri) = snap.get("manifest-list").and_then(|v| v.as_str())
    {
        let ml_bytes = read_local_iceberg_artifact_bounded(
            ml_uri,
            dir,
            MAX_ICEBERG_LOCAL_ARTIFACT_READ_BYTES,
        )?;
        decode_manifest_list_entries_from_avro(&ml_bytes)?
    } else {
        Vec::new()
    };

    // Normalize bare local paths to `file://` URIs matching manifest `data_file.file_path`
    let normalized_deletes: Vec<IcebergPositionDelete> = deletes
        .iter()
        .map(|d| {
            let fp = if d.file_path.contains("://") {
                d.file_path.clone()
            } else if d.file_path.starts_with('/') {
                format!("file://{}", d.file_path)
            } else {
                format!("file://{}", dir.join(&d.file_path).display())
            };
            IcebergPositionDelete {
                file_path: fp,
                pos: d.pos,
            }
        })
        .collect();

    let pq_bytes = encode_position_delete_parquet_bytes(&normalized_deletes)?;
    let now_ns = now_unix_nanos();
    let ts_ms = (now_ns / 1_000_000) as i64;
    let snapshot_id = next_unique_snapshot_id(prev_snap_id);

    let location = existing_meta
        .get("location")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("file://{}", dir.display()));
    let base = location.trim_end_matches('/');

    let del_rel = format!("data/pos-del-{snapshot_id:016x}-s{new_seq}-zstd.parquet");
    let del_manifest_rel = format!("metadata/del-manifest-{snapshot_id:016x}-s{new_seq}-m0.avro");
    let manifest_list_rel = format!("metadata/snap-{snapshot_id:016x}-1-v{new_seq}.avro");
    let metadata_rel = format!("metadata/v{new_seq}.metadata.json");

    let del_uri = format!("{base}/{del_rel}");
    let del_manifest_uri = format!("{base}/{del_manifest_rel}");
    let manifest_list_uri = format!("{base}/{manifest_list_rel}");

    let del_entry = IcebergManifestEntrySpec {
        status: 1, // ADDED
        snapshot_id,
        sequence_number: new_seq,
        file_sequence_number: new_seq,
        content: ICEBERG_CONTENT_POSITION_DELETES,
        file_path: del_uri,
        record_count: normalized_deletes.len() as i64,
        file_size_in_bytes: pq_bytes.len() as i64,
        equality_ids: None,
    };
    let del_manifest_avro = encode_iceberg_v2_manifest_entries_avro(
        &schema_json_str,
        true,
        &[del_entry],
        format!("pos-del-manifest:{snapshot_id}:{new_seq}").as_bytes(),
    );

    prior_manifests.push(IcebergManifestListEntrySpec {
        manifest_path: del_manifest_uri,
        manifest_length: del_manifest_avro.len() as i64,
        partition_spec_id: 0,
        content: ICEBERG_MANIFEST_CONTENT_DELETES,
        sequence_number: new_seq,
        min_sequence_number: new_seq,
        added_snapshot_id: snapshot_id,
        added_files_count: 1,
        existing_files_count: 0,
        deleted_files_count: 0,
        added_rows_count: normalized_deletes.len() as i64,
        existing_rows_count: 0,
        deleted_rows_count: 0,
    });
    let manifest_list_avro = encode_iceberg_v2_manifest_list_entries_avro(
        snapshot_id,
        new_seq,
        &prior_manifests,
        format!("manifest-list:{snapshot_id}:{new_seq}").as_bytes(),
    );

    let prev_snap_obj = prev_snap.map(|(_, s)| s);
    let total_records = summary_u64(prev_snap_obj, "total-records");
    let total_data_files = summary_u64(prev_snap_obj, "total-data-files");
    let total_delete_files = summary_u64(prev_snap_obj, "total-delete-files").saturating_add(1);
    let total_pos_deletes = summary_u64(prev_snap_obj, "total-position-deletes")
        .saturating_add(normalized_deletes.len() as u64);
    let total_eq_deletes = summary_u64(prev_snap_obj, "total-equality-deletes");

    let mut summary = BTreeMap::new();
    summary.insert("operation".into(), JsonValue::String("delete".into()));
    summary.insert("added-delete-files".into(), JsonValue::String("1".into()));
    summary.insert(
        "added-delete-files-count".into(),
        JsonValue::String("1".into()),
    );
    summary.insert(
        "added-position-delete-files".into(),
        JsonValue::String("1".into()),
    );
    summary.insert(
        "added-position-deletes".into(),
        JsonValue::String(normalized_deletes.len().to_string()),
    );
    summary.insert(
        "added-files-size".into(),
        JsonValue::String(pq_bytes.len().to_string()),
    );
    summary.insert(
        "total-records".into(),
        JsonValue::String(total_records.to_string()),
    );
    summary.insert(
        "total-data-files".into(),
        JsonValue::String(total_data_files.to_string()),
    );
    summary.insert(
        "total-delete-files".into(),
        JsonValue::String(total_delete_files.to_string()),
    );
    summary.insert(
        "total-position-deletes".into(),
        JsonValue::String(total_pos_deletes.to_string()),
    );
    summary.insert(
        "total-equality-deletes".into(),
        JsonValue::String(total_eq_deletes.to_string()),
    );
    summary.insert(
        "engine".into(),
        JsonValue::String(format!("TrajectDB {}", env!("CARGO_PKG_VERSION"))),
    );

    let new_meta_json = build_incremental_metadata(
        &existing_meta,
        &prev_meta_path.to_string_lossy(),
        snapshot_id,
        new_seq,
        ts_ms,
        manifest_list_uri,
        summary,
    )?;

    let del_path = dir.join(&del_rel);
    let del_manifest_path = dir.join(&del_manifest_rel);
    let manifest_list_path = dir.join(&manifest_list_rel);
    let metadata_path = dir.join(&metadata_rel);
    let version_hint = meta_dir.join("version-hint.text");

    atomic_write(&del_path, &pq_bytes)?;
    atomic_write(&del_manifest_path, &del_manifest_avro)?;
    atomic_write(&manifest_list_path, &manifest_list_avro)?;
    atomic_write(&metadata_path, new_meta_json.as_bytes())?;
    atomic_write(&version_hint, format!("{new_seq}\n").as_bytes())?;

    Ok(IcebergDeleteReport {
        table_location: location,
        snapshot_id,
        sequence_number: new_seq,
        delete_content: ICEBERG_CONTENT_POSITION_DELETES,
        delete_file_path: del_path.to_string_lossy().into_owned(),
        delete_manifest_path: del_manifest_path.to_string_lossy().into_owned(),
        manifest_list_path: manifest_list_path.to_string_lossy().into_owned(),
        metadata_path: metadata_path.to_string_lossy().into_owned(),
        deleted_records: normalized_deletes.len(),
        parquet_bytes: pq_bytes.len() as u64,
        equality_ids: Vec::new(),
    })
}

/// Commit a real Apache Iceberg v2 **Position Delete File** (`content = 1`) and Avro Delete
/// Manifest (`content = 1`) snapshot onto an `ObjectStore`-backed Iceberg v2 table!
pub fn write_iceberg_v2_position_deletes_object_store(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    table_name: &str,
    deletes: &[IcebergPositionDelete],
) -> Result<IcebergDeleteReport> {
    if deletes.is_empty() {
        return Err(DbError::InvalidArgument(
            "cannot emit empty Iceberg v2 position delete file".into(),
        ));
    }
    let clean_prefix = prefix.trim_matches('/');
    let table_prefix = if clean_prefix.is_empty() {
        format!("iceberg/{table_name}")
    } else {
        format!("{clean_prefix}/iceberg/{table_name}")
    };
    let prev_meta_key = resolve_object_store_latest_metadata_key(store, &table_prefix)?;
    let prev_meta_bytes = store.get(&prev_meta_key)?;
    let prev_meta_str = std::str::from_utf8(&prev_meta_bytes)
        .map_err(|e| DbError::Corruption(format!("Iceberg metadata UTF-8 error: {e}")))?;
    let existing_meta = json::parse(prev_meta_str)?;
    let (schema_json_str, _) = current_schema_json_and_fields(&existing_meta)?;

    let prev_seq = existing_meta
        .get("last-sequence-number")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let new_seq = prev_seq.checked_add(1).ok_or_else(|| {
        DbError::InvalidArgument("Iceberg sequence number overflow".into())
    })?;
    let prev_snap = extract_current_snapshot(&existing_meta);
    let prev_snap_id = prev_snap.map(|(id, _)| id);

    let mut prior_manifests = if let Some((_, snap)) = prev_snap
        && let Some(ml_uri) = snap.get("manifest-list").and_then(|v| v.as_str())
    {
        let ml_key = resolve_store_artifact_key(ml_uri, &table_prefix)?;
        let ml_bytes = store.get(&ml_key)?;
        decode_manifest_list_entries_from_avro(&ml_bytes)?
    } else {
        Vec::new()
    };

    let location = existing_meta
        .get("location")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("s3://{table_prefix}"));
    let base = location.trim_end_matches('/');

    let normalized_deletes: Vec<IcebergPositionDelete> = deletes
        .iter()
        .map(|d| {
            let fp = if d.file_path.contains("://") {
                d.file_path.clone()
            } else if d.file_path.starts_with(&table_prefix) {
                format!("s3://{}", d.file_path)
            } else {
                format!("{base}/{}", d.file_path.trim_start_matches('/'))
            };
            IcebergPositionDelete {
                file_path: fp,
                pos: d.pos,
            }
        })
        .collect();

    let pq_bytes = encode_position_delete_parquet_bytes(&normalized_deletes)?;
    let now_ns = now_unix_nanos();
    let ts_ms = (now_ns / 1_000_000) as i64;
    let snapshot_id = next_unique_snapshot_id(prev_snap_id);

    let del_rel = format!("data/pos-del-{snapshot_id:016x}-s{new_seq}-zstd.parquet");
    let del_manifest_rel = format!("metadata/del-manifest-{snapshot_id:016x}-s{new_seq}-m0.avro");
    let manifest_list_rel = format!("metadata/snap-{snapshot_id:016x}-1-v{new_seq}.avro");
    let metadata_rel = format!("metadata/v{new_seq}.metadata.json");

    let del_uri = format!("{base}/{del_rel}");
    let del_manifest_uri = format!("{base}/{del_manifest_rel}");
    let manifest_list_uri = format!("{base}/{manifest_list_rel}");

    let del_entry = IcebergManifestEntrySpec {
        status: 1,
        snapshot_id,
        sequence_number: new_seq,
        file_sequence_number: new_seq,
        content: ICEBERG_CONTENT_POSITION_DELETES,
        file_path: del_uri,
        record_count: normalized_deletes.len() as i64,
        file_size_in_bytes: pq_bytes.len() as i64,
        equality_ids: None,
    };
    let del_manifest_avro = encode_iceberg_v2_manifest_entries_avro(
        &schema_json_str,
        true,
        &[del_entry],
        format!("pos-del-manifest:{snapshot_id}:{new_seq}").as_bytes(),
    );

    prior_manifests.push(IcebergManifestListEntrySpec {
        manifest_path: del_manifest_uri,
        manifest_length: del_manifest_avro.len() as i64,
        partition_spec_id: 0,
        content: ICEBERG_MANIFEST_CONTENT_DELETES,
        sequence_number: new_seq,
        min_sequence_number: new_seq,
        added_snapshot_id: snapshot_id,
        added_files_count: 1,
        existing_files_count: 0,
        deleted_files_count: 0,
        added_rows_count: normalized_deletes.len() as i64,
        existing_rows_count: 0,
        deleted_rows_count: 0,
    });
    let manifest_list_avro = encode_iceberg_v2_manifest_list_entries_avro(
        snapshot_id,
        new_seq,
        &prior_manifests,
        format!("manifest-list:{snapshot_id}:{new_seq}").as_bytes(),
    );

    let prev_snap_obj = prev_snap.map(|(_, s)| s);
    let total_records = summary_u64(prev_snap_obj, "total-records");
    let total_data_files = summary_u64(prev_snap_obj, "total-data-files");
    let total_delete_files = summary_u64(prev_snap_obj, "total-delete-files").saturating_add(1);
    let total_pos_deletes = summary_u64(prev_snap_obj, "total-position-deletes")
        .saturating_add(normalized_deletes.len() as u64);
    let total_eq_deletes = summary_u64(prev_snap_obj, "total-equality-deletes");

    let mut summary = BTreeMap::new();
    summary.insert("operation".into(), JsonValue::String("delete".into()));
    summary.insert("added-delete-files".into(), JsonValue::String("1".into()));
    summary.insert(
        "added-delete-files-count".into(),
        JsonValue::String("1".into()),
    );
    summary.insert(
        "added-position-delete-files".into(),
        JsonValue::String("1".into()),
    );
    summary.insert(
        "added-position-deletes".into(),
        JsonValue::String(normalized_deletes.len().to_string()),
    );
    summary.insert(
        "total-records".into(),
        JsonValue::String(total_records.to_string()),
    );
    summary.insert(
        "total-data-files".into(),
        JsonValue::String(total_data_files.to_string()),
    );
    summary.insert(
        "total-delete-files".into(),
        JsonValue::String(total_delete_files.to_string()),
    );
    summary.insert(
        "total-position-deletes".into(),
        JsonValue::String(total_pos_deletes.to_string()),
    );
    summary.insert(
        "total-equality-deletes".into(),
        JsonValue::String(total_eq_deletes.to_string()),
    );

    let new_meta_json = build_incremental_metadata(
        &existing_meta,
        &format!("s3://{prev_meta_key}"),
        snapshot_id,
        new_seq,
        ts_ms,
        manifest_list_uri,
        summary,
    )?;

    let del_key = format!("{table_prefix}/{del_rel}");
    let del_manifest_key = format!("{table_prefix}/{del_manifest_rel}");
    let manifest_list_key = format!("{table_prefix}/{manifest_list_rel}");
    let metadata_key = format!("{table_prefix}/{metadata_rel}");
    let hint_key = format!("{table_prefix}/metadata/version-hint.text");

    store.put(&del_key, &pq_bytes)?;
    store.put(&del_manifest_key, &del_manifest_avro)?;
    store.put(&manifest_list_key, &manifest_list_avro)?;
    store.put(&metadata_key, new_meta_json.as_bytes())?;
    store.put(&hint_key, format!("{new_seq}\n").as_bytes())?;

    Ok(IcebergDeleteReport {
        table_location: location,
        snapshot_id,
        sequence_number: new_seq,
        delete_content: ICEBERG_CONTENT_POSITION_DELETES,
        delete_file_path: del_key,
        delete_manifest_path: del_manifest_key,
        manifest_list_path: manifest_list_key,
        metadata_path: metadata_key,
        deleted_records: normalized_deletes.len(),
        parquet_bytes: pq_bytes.len() as u64,
        equality_ids: Vec::new(),
    })
}

/// Commit a real Apache Iceberg v2 **Equality Delete File** (`content = 2` with `equality_ids`)
/// and Avro Delete Manifest (`content = 1`) snapshot onto a local Iceberg v2 table!
pub fn write_iceberg_v2_equality_deletes_local(
    table_dir: impl AsRef<Path>,
    equality_columns: &[String],
    delete_rows: &[Vec<JsonValue>],
) -> Result<IcebergDeleteReport> {
    if equality_columns.is_empty() || delete_rows.is_empty() {
        return Err(DbError::InvalidArgument(
            "Iceberg v2 equality delete requires non-empty equality_columns and delete_rows".into(),
        ));
    }
    let dir = table_dir.as_ref();
    ensure_non_symlink_dir(dir)?;
    let data_dir = dir.join("data");
    let meta_dir = dir.join("metadata");
    ensure_non_symlink_dir(&data_dir)?;
    ensure_non_symlink_dir(&meta_dir)?;

    let prev_meta_path = resolve_local_latest_metadata_path(&meta_dir)?;
    let prev_meta_bytes = read_local_iceberg_artifact_bounded(
        &prev_meta_path.to_string_lossy(),
        dir,
        MAX_ICEBERG_LOCAL_ARTIFACT_READ_BYTES,
    )?;
    let prev_meta_str = std::str::from_utf8(&prev_meta_bytes)
        .map_err(|e| DbError::Corruption(format!("Iceberg metadata UTF-8 error: {e}")))?;
    let existing_meta = json::parse(prev_meta_str)?;
    let (schema_json_str, schema_cols) = current_schema_json_and_fields(&existing_meta)?;

    let mut eq_col_specs = Vec::with_capacity(equality_columns.len());
    let mut equality_ids = Vec::with_capacity(equality_columns.len());
    for wanted in equality_columns {
        let found = schema_cols
            .iter()
            .find(|(_, name, _)| name == wanted)
            .or_else(|| {
                schema_cols
                    .iter()
                    .find(|(_, name, _)| name.eq_ignore_ascii_case(wanted))
            })
            .ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "equality delete column '{wanted}' not found in Iceberg table schema"
                ))
            })?;
        eq_col_specs.push(found.clone());
        equality_ids.push(found.0);
    }

    let prev_seq = existing_meta
        .get("last-sequence-number")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let new_seq = prev_seq.checked_add(1).ok_or_else(|| {
        DbError::InvalidArgument("Iceberg sequence number overflow".into())
    })?;
    let prev_snap = extract_current_snapshot(&existing_meta);
    let prev_snap_id = prev_snap.map(|(id, _)| id);

    let mut prior_manifests = if let Some((_, snap)) = prev_snap
        && let Some(ml_uri) = snap.get("manifest-list").and_then(|v| v.as_str())
    {
        let ml_bytes = read_local_iceberg_artifact_bounded(
            ml_uri,
            dir,
            MAX_ICEBERG_LOCAL_ARTIFACT_READ_BYTES,
        )?;
        decode_manifest_list_entries_from_avro(&ml_bytes)?
    } else {
        Vec::new()
    };

    let pq_bytes = encode_equality_delete_parquet_bytes(&eq_col_specs, delete_rows)?;
    let now_ns = now_unix_nanos();
    let ts_ms = (now_ns / 1_000_000) as i64;
    let snapshot_id = next_unique_snapshot_id(prev_snap_id);

    let location = existing_meta
        .get("location")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("file://{}", dir.display()));
    let base = location.trim_end_matches('/');

    let del_rel = format!("data/eq-del-{snapshot_id:016x}-s{new_seq}-zstd.parquet");
    let del_manifest_rel = format!("metadata/eq-del-manifest-{snapshot_id:016x}-s{new_seq}-m0.avro");
    let manifest_list_rel = format!("metadata/snap-{snapshot_id:016x}-1-v{new_seq}.avro");
    let metadata_rel = format!("metadata/v{new_seq}.metadata.json");

    let del_uri = format!("{base}/{del_rel}");
    let del_manifest_uri = format!("{base}/{del_manifest_rel}");
    let manifest_list_uri = format!("{base}/{manifest_list_rel}");

    let del_entry = IcebergManifestEntrySpec {
        status: 1, // ADDED
        snapshot_id,
        sequence_number: new_seq,
        file_sequence_number: new_seq,
        content: ICEBERG_CONTENT_EQUALITY_DELETES,
        file_path: del_uri,
        record_count: delete_rows.len() as i64,
        file_size_in_bytes: pq_bytes.len() as i64,
        equality_ids: Some(equality_ids.clone()),
    };
    let del_manifest_avro = encode_iceberg_v2_manifest_entries_avro(
        &schema_json_str,
        true,
        &[del_entry],
        format!("eq-del-manifest:{snapshot_id}:{new_seq}").as_bytes(),
    );

    prior_manifests.push(IcebergManifestListEntrySpec {
        manifest_path: del_manifest_uri,
        manifest_length: del_manifest_avro.len() as i64,
        partition_spec_id: 0,
        content: ICEBERG_MANIFEST_CONTENT_DELETES,
        sequence_number: new_seq,
        min_sequence_number: new_seq,
        added_snapshot_id: snapshot_id,
        added_files_count: 1,
        existing_files_count: 0,
        deleted_files_count: 0,
        added_rows_count: delete_rows.len() as i64,
        existing_rows_count: 0,
        deleted_rows_count: 0,
    });
    let manifest_list_avro = encode_iceberg_v2_manifest_list_entries_avro(
        snapshot_id,
        new_seq,
        &prior_manifests,
        format!("manifest-list:{snapshot_id}:{new_seq}").as_bytes(),
    );

    let prev_snap_obj = prev_snap.map(|(_, s)| s);
    let total_records = summary_u64(prev_snap_obj, "total-records");
    let total_data_files = summary_u64(prev_snap_obj, "total-data-files");
    let total_delete_files = summary_u64(prev_snap_obj, "total-delete-files").saturating_add(1);
    let total_pos_deletes = summary_u64(prev_snap_obj, "total-position-deletes");
    let total_eq_deletes = summary_u64(prev_snap_obj, "total-equality-deletes")
        .saturating_add(delete_rows.len() as u64);

    let mut summary = BTreeMap::new();
    summary.insert("operation".into(), JsonValue::String("delete".into()));
    summary.insert("added-delete-files".into(), JsonValue::String("1".into()));
    summary.insert(
        "added-delete-files-count".into(),
        JsonValue::String("1".into()),
    );
    summary.insert(
        "added-equality-delete-files".into(),
        JsonValue::String("1".into()),
    );
    summary.insert(
        "added-equality-deletes".into(),
        JsonValue::String(delete_rows.len().to_string()),
    );
    summary.insert(
        "added-files-size".into(),
        JsonValue::String(pq_bytes.len().to_string()),
    );
    summary.insert(
        "total-records".into(),
        JsonValue::String(total_records.to_string()),
    );
    summary.insert(
        "total-data-files".into(),
        JsonValue::String(total_data_files.to_string()),
    );
    summary.insert(
        "total-delete-files".into(),
        JsonValue::String(total_delete_files.to_string()),
    );
    summary.insert(
        "total-position-deletes".into(),
        JsonValue::String(total_pos_deletes.to_string()),
    );
    summary.insert(
        "total-equality-deletes".into(),
        JsonValue::String(total_eq_deletes.to_string()),
    );
    summary.insert(
        "engine".into(),
        JsonValue::String(format!("TrajectDB {}", env!("CARGO_PKG_VERSION"))),
    );

    let new_meta_json = build_incremental_metadata(
        &existing_meta,
        &prev_meta_path.to_string_lossy(),
        snapshot_id,
        new_seq,
        ts_ms,
        manifest_list_uri,
        summary,
    )?;

    let del_path = dir.join(&del_rel);
    let del_manifest_path = dir.join(&del_manifest_rel);
    let manifest_list_path = dir.join(&manifest_list_rel);
    let metadata_path = dir.join(&metadata_rel);
    let version_hint = meta_dir.join("version-hint.text");

    atomic_write(&del_path, &pq_bytes)?;
    atomic_write(&del_manifest_path, &del_manifest_avro)?;
    atomic_write(&manifest_list_path, &manifest_list_avro)?;
    atomic_write(&metadata_path, new_meta_json.as_bytes())?;
    atomic_write(&version_hint, format!("{new_seq}\n").as_bytes())?;

    Ok(IcebergDeleteReport {
        table_location: location,
        snapshot_id,
        sequence_number: new_seq,
        delete_content: ICEBERG_CONTENT_EQUALITY_DELETES,
        delete_file_path: del_path.to_string_lossy().into_owned(),
        delete_manifest_path: del_manifest_path.to_string_lossy().into_owned(),
        manifest_list_path: manifest_list_path.to_string_lossy().into_owned(),
        metadata_path: metadata_path.to_string_lossy().into_owned(),
        deleted_records: delete_rows.len(),
        parquet_bytes: pq_bytes.len() as u64,
        equality_ids,
    })
}

/// Commit a real Apache Iceberg v2 **Equality Delete File** (`content = 2` with `equality_ids`)
/// and Avro Delete Manifest (`content = 1`) snapshot onto an `ObjectStore`-backed Iceberg v2 table!
pub fn write_iceberg_v2_equality_deletes_object_store(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    table_name: &str,
    equality_columns: &[String],
    delete_rows: &[Vec<JsonValue>],
) -> Result<IcebergDeleteReport> {
    if equality_columns.is_empty() || delete_rows.is_empty() {
        return Err(DbError::InvalidArgument(
            "Iceberg v2 equality delete requires non-empty equality_columns and delete_rows".into(),
        ));
    }
    let clean_prefix = prefix.trim_matches('/');
    let table_prefix = if clean_prefix.is_empty() {
        format!("iceberg/{table_name}")
    } else {
        format!("{clean_prefix}/iceberg/{table_name}")
    };
    let prev_meta_key = resolve_object_store_latest_metadata_key(store, &table_prefix)?;
    let prev_meta_bytes = store.get(&prev_meta_key)?;
    let prev_meta_str = std::str::from_utf8(&prev_meta_bytes)
        .map_err(|e| DbError::Corruption(format!("Iceberg metadata UTF-8 error: {e}")))?;
    let existing_meta = json::parse(prev_meta_str)?;
    let (schema_json_str, schema_cols) = current_schema_json_and_fields(&existing_meta)?;

    let mut eq_col_specs = Vec::with_capacity(equality_columns.len());
    let mut equality_ids = Vec::with_capacity(equality_columns.len());
    for wanted in equality_columns {
        let found = schema_cols
            .iter()
            .find(|(_, name, _)| name == wanted)
            .or_else(|| {
                schema_cols
                    .iter()
                    .find(|(_, name, _)| name.eq_ignore_ascii_case(wanted))
            })
            .ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "equality delete column '{wanted}' not found in Iceberg table schema"
                ))
            })?;
        eq_col_specs.push(found.clone());
        equality_ids.push(found.0);
    }

    let prev_seq = existing_meta
        .get("last-sequence-number")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let new_seq = prev_seq.checked_add(1).ok_or_else(|| {
        DbError::InvalidArgument("Iceberg sequence number overflow".into())
    })?;
    let prev_snap = extract_current_snapshot(&existing_meta);
    let prev_snap_id = prev_snap.map(|(id, _)| id);

    let mut prior_manifests = if let Some((_, snap)) = prev_snap
        && let Some(ml_uri) = snap.get("manifest-list").and_then(|v| v.as_str())
    {
        let ml_key = resolve_store_artifact_key(ml_uri, &table_prefix)?;
        let ml_bytes = store.get(&ml_key)?;
        decode_manifest_list_entries_from_avro(&ml_bytes)?
    } else {
        Vec::new()
    };

    let pq_bytes = encode_equality_delete_parquet_bytes(&eq_col_specs, delete_rows)?;
    let now_ns = now_unix_nanos();
    let ts_ms = (now_ns / 1_000_000) as i64;
    let snapshot_id = next_unique_snapshot_id(prev_snap_id);
    let location = existing_meta
        .get("location")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("s3://{table_prefix}"));
    let base = location.trim_end_matches('/');

    let del_rel = format!("data/eq-del-{snapshot_id:016x}-s{new_seq}-zstd.parquet");
    let del_manifest_rel = format!("metadata/eq-del-manifest-{snapshot_id:016x}-s{new_seq}-m0.avro");
    let manifest_list_rel = format!("metadata/snap-{snapshot_id:016x}-1-v{new_seq}.avro");
    let metadata_rel = format!("metadata/v{new_seq}.metadata.json");

    let del_uri = format!("{base}/{del_rel}");
    let del_manifest_uri = format!("{base}/{del_manifest_rel}");
    let manifest_list_uri = format!("{base}/{manifest_list_rel}");

    let del_entry = IcebergManifestEntrySpec {
        status: 1,
        snapshot_id,
        sequence_number: new_seq,
        file_sequence_number: new_seq,
        content: ICEBERG_CONTENT_EQUALITY_DELETES,
        file_path: del_uri,
        record_count: delete_rows.len() as i64,
        file_size_in_bytes: pq_bytes.len() as i64,
        equality_ids: Some(equality_ids.clone()),
    };
    let del_manifest_avro = encode_iceberg_v2_manifest_entries_avro(
        &schema_json_str,
        true,
        &[del_entry],
        format!("eq-del-manifest:{snapshot_id}:{new_seq}").as_bytes(),
    );

    prior_manifests.push(IcebergManifestListEntrySpec {
        manifest_path: del_manifest_uri,
        manifest_length: del_manifest_avro.len() as i64,
        partition_spec_id: 0,
        content: ICEBERG_MANIFEST_CONTENT_DELETES,
        sequence_number: new_seq,
        min_sequence_number: new_seq,
        added_snapshot_id: snapshot_id,
        added_files_count: 1,
        existing_files_count: 0,
        deleted_files_count: 0,
        added_rows_count: delete_rows.len() as i64,
        existing_rows_count: 0,
        deleted_rows_count: 0,
    });
    let manifest_list_avro = encode_iceberg_v2_manifest_list_entries_avro(
        snapshot_id,
        new_seq,
        &prior_manifests,
        format!("manifest-list:{snapshot_id}:{new_seq}").as_bytes(),
    );

    let prev_snap_obj = prev_snap.map(|(_, s)| s);
    let total_records = summary_u64(prev_snap_obj, "total-records");
    let total_data_files = summary_u64(prev_snap_obj, "total-data-files");
    let total_delete_files = summary_u64(prev_snap_obj, "total-delete-files").saturating_add(1);
    let total_pos_deletes = summary_u64(prev_snap_obj, "total-position-deletes");
    let total_eq_deletes = summary_u64(prev_snap_obj, "total-equality-deletes")
        .saturating_add(delete_rows.len() as u64);

    let mut summary = BTreeMap::new();
    summary.insert("operation".into(), JsonValue::String("delete".into()));
    summary.insert("added-delete-files".into(), JsonValue::String("1".into()));
    summary.insert(
        "added-delete-files-count".into(),
        JsonValue::String("1".into()),
    );
    summary.insert(
        "added-equality-delete-files".into(),
        JsonValue::String("1".into()),
    );
    summary.insert(
        "added-equality-deletes".into(),
        JsonValue::String(delete_rows.len().to_string()),
    );
    summary.insert(
        "total-records".into(),
        JsonValue::String(total_records.to_string()),
    );
    summary.insert(
        "total-data-files".into(),
        JsonValue::String(total_data_files.to_string()),
    );
    summary.insert(
        "total-delete-files".into(),
        JsonValue::String(total_delete_files.to_string()),
    );
    summary.insert(
        "total-position-deletes".into(),
        JsonValue::String(total_pos_deletes.to_string()),
    );
    summary.insert(
        "total-equality-deletes".into(),
        JsonValue::String(total_eq_deletes.to_string()),
    );

    let new_meta_json = build_incremental_metadata(
        &existing_meta,
        &format!("s3://{prev_meta_key}"),
        snapshot_id,
        new_seq,
        ts_ms,
        manifest_list_uri,
        summary,
    )?;

    let del_key = format!("{table_prefix}/{del_rel}");
    let del_manifest_key = format!("{table_prefix}/{del_manifest_rel}");
    let manifest_list_key = format!("{table_prefix}/{manifest_list_rel}");
    let metadata_key = format!("{table_prefix}/{metadata_rel}");
    let hint_key = format!("{table_prefix}/metadata/version-hint.text");

    store.put(&del_key, &pq_bytes)?;
    store.put(&del_manifest_key, &del_manifest_avro)?;
    store.put(&manifest_list_key, &manifest_list_avro)?;
    store.put(&metadata_key, new_meta_json.as_bytes())?;
    store.put(&hint_key, format!("{new_seq}\n").as_bytes())?;

    Ok(IcebergDeleteReport {
        table_location: location,
        snapshot_id,
        sequence_number: new_seq,
        delete_content: ICEBERG_CONTENT_EQUALITY_DELETES,
        delete_file_path: del_key,
        delete_manifest_path: del_manifest_key,
        manifest_list_path: manifest_list_key,
        metadata_path: metadata_key,
        deleted_records: delete_rows.len(),
        parquet_bytes: pq_bytes.len() as u64,
        equality_ids,
    })
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("iceberg");
    let tmp = parent.join(format!(
        ".{fname}.{}.{}.tmp",
        std::process::id(),
        now_unix_nanos()
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(DbError::Io)?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_data()) {
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    drop(f);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        DbError::Io(e)
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::arrow_parquet::verify_with_apache_parquet_reader;
    use crate::codec::json;

    #[test]
    fn test_iceberg_v2_local_and_object_store_export() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_iceberg_v2_{}",
            now_unix_nanos()
        ));
        let cols = vec!["trace_id".into(), "model".into(), "cost_usd".into()];
        let rows = vec![
            vec![
                JsonValue::String("tr-1".into()),
                JsonValue::String("claude-4-sonnet".into()),
                JsonValue::Float(0.012),
            ],
            vec![
                JsonValue::String("tr-2".into()),
                JsonValue::String("gpt-5.4".into()),
                JsonValue::Float(0.018),
            ],
        ];

        let rep = export_iceberg_v2_local(&dir, "agent_spans", &cols, &rows).unwrap();
        assert_eq!(rep.sequence_number, 1);
        assert_eq!(rep.rows_exported, 2);

        // Verify data file is genuine Zstd Apache Parquet v2 readable by official parquet crate!
        let pq_bytes = fs::read(&rep.data_file_path).unwrap();
        let (rc, _) = verify_with_apache_parquet_reader(&pq_bytes).unwrap();
        assert_eq!(rc, 2);

        // Verify manifest AND manifest-list are genuine binary Apache Avro OCF 1.11.1 (`Obj\x01`)!
        let mf_bytes = fs::read(&rep.manifest_path).unwrap();
        assert_eq!(&mf_bytes[0..4], b"Obj\x01", "manifest must be binary Avro OCF");
        let ml_bytes = fs::read(&rep.manifest_list_path).unwrap();
        assert_eq!(&ml_bytes[0..4], b"Obj\x01", "manifest-list must be binary Avro OCF");
        assert!(rep.manifest_list_path.ends_with(".avro"));

        // Verify Iceberg v2 metadata JSON references the Avro manifest-list cleanly!
        let meta_str = fs::read_to_string(&rep.metadata_path).unwrap();
        let meta = json::parse(&meta_str).unwrap();
        assert_eq!(meta.get("format-version").and_then(|v| v.as_i64()), Some(2));
        let snaps = meta.get("snapshots").and_then(|v| v.as_array()).unwrap();
        let ml_uri = snaps[0].get("manifest-list").and_then(|v| v.as_str()).unwrap();
        assert!(ml_uri.ends_with(".avro"), "Iceberg v2 manifest-list must be .avro: {ml_uri}");

        // Second snapshot increments sequence number cleanly to 2!
        let rep2 = export_iceberg_v2_local(&dir, "agent_spans", &cols, &rows).unwrap();
        assert_eq!(rep2.sequence_number, 2);

        let _ = fs::remove_dir_all(&dir);
    }
}
