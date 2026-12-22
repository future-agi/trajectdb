//! Pure-Rust, Zero-Dependency Apache Parquet v1 Binary Writer & Footer/DataPage Verifier.
//!
//! Writes spec-compliant `.parquet` files (`PAR1` + multi-RowGroup PLAIN Data Pages +
//! native 3-level `LIST<INT64>` / `LIST<DOUBLE>` columns for RLVR token/logprob arrays +
//! Thrift Compact Protocol `FileMetaData` footer + `PAR1`) directly readable by PyTorch/Ray Data,
//! DuckDB, Polars, Apache Spark, PyArrow, BigQuery, and ClickHouse — with ZERO external crates!

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

use crate::codec::json::JsonValue;
use crate::error::{DbError, Result};

const PARQUET_MAGIC: &[u8; 4] = b"PAR1";
/// Split large exports into bounded RowGroups so DataPages never approach 2 GiB (no 32-bit overflow).
const MAX_ROWS_PER_ROW_GROUP: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParquetPhysicalType {
    Boolean = 0,
    Int64 = 2,
    Double = 5,
    ByteArray = 6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParquetColumnKind {
    Scalar(ParquetPhysicalType),
    /// Native Apache Parquet 3-level `LIST` (`OPTIONAL group col (LIST) { REPEATED group list { OPTIONAL T element; } }`).
    List(ParquetPhysicalType),
}

#[derive(Debug, Clone)]
pub struct ParquetColumnSpec {
    pub name: String,
    pub kind: ParquetColumnKind,
    pub is_utf8: bool,
}

#[derive(Debug, Clone)]
pub struct ParquetWriteReport {
    pub path: String,
    pub num_rows: usize,
    pub num_columns: usize,
    pub file_bytes: u64,
}

/// Minimal, spec-compliant Apache Thrift Compact Protocol encoder (used by Parquet PageHeader & FileMetaData).
struct ThriftCompactWriter {
    buf: Vec<u8>,
    last_field_id: Vec<i16>,
}

impl ThriftCompactWriter {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
            last_field_id: vec![0],
        }
    }

    fn begin_struct(&mut self) {
        self.last_field_id.push(0);
    }

    fn end_struct(&mut self) {
        self.buf.push(0x00); // FIELD_STOP
        self.last_field_id.pop();
    }

    fn write_uvarint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.buf.push(((v as u8) & 0x7f) | 0x80);
            v >>= 7;
        }
        self.buf.push(v as u8);
    }

    fn write_zigzag_i32(&mut self, v: i32) {
        let zz = ((v << 1) ^ (v >> 31)) as u32;
        self.write_uvarint(zz as u64);
    }

    fn write_zigzag_i64(&mut self, v: i64) {
        let zz = ((v << 1) ^ (v >> 63)) as u64;
        self.write_uvarint(zz);
    }

    fn write_field_header(&mut self, field_id: i16, compact_type: u8) {
        let last = *self.last_field_id.last().unwrap();
        let delta = field_id - last;
        if delta > 0 && delta <= 15 {
            self.buf.push(((delta as u8) << 4) | (compact_type & 0x0f));
        } else {
            self.buf.push(compact_type & 0x0f);
            self.write_zigzag_i32(field_id as i32);
        }
        *self.last_field_id.last_mut().unwrap() = field_id;
    }

    fn write_i32_field(&mut self, field_id: i16, v: i32) {
        self.write_field_header(field_id, 5); // CT_I32 = 5
        self.write_zigzag_i32(v);
    }

    fn write_i64_field(&mut self, field_id: i16, v: i64) {
        self.write_field_header(field_id, 6); // CT_I64 = 6
        self.write_zigzag_i64(v);
    }

    fn write_string_field(&mut self, field_id: i16, s: &str) {
        self.write_field_header(field_id, 8); // CT_BINARY = 8
        self.write_uvarint(s.len() as u64);
        self.buf.extend_from_slice(s.as_bytes());
    }

    fn write_struct_field(&mut self, field_id: i16) {
        self.write_field_header(field_id, 12); // CT_STRUCT = 12
        self.begin_struct();
    }

    fn write_list_field(&mut self, field_id: i16, elem_type: u8, len: usize) {
        self.write_field_header(field_id, 9); // CT_LIST = 9
        if len < 15 {
            self.buf.push(((len as u8) << 4) | (elem_type & 0x0f));
        } else {
            self.buf.push(0xf0 | (elem_type & 0x0f));
            self.write_uvarint(len as u64);
        }
    }

    fn write_raw_string(&mut self, s: &str) {
        self.write_uvarint(s.len() as u64);
        self.buf.extend_from_slice(s.as_bytes());
    }

    fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// Encode Parquet RLE/Bit-Packed hybrid levels for `bit_width <= 8` (`[byte_len: u32 LE][rle_runs...]`).
fn encode_levels_rle(levels: &[u8]) -> Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(levels.len() / 4 + 8);
    let mut i = 0usize;
    while i < levels.len() {
        let val = levels[i];
        let mut run = 1usize;
        while i + run < levels.len() && levels[i + run] == val {
            run += 1;
        }
        // RLE header: (run << 1) | 0 -> lowest bit 0 means RLE run, followed by 1 byte value (bit_width in 1..=8)
        let mut hdr = (run as u64) << 1;
        while hdr >= 0x80 {
            payload.push(((hdr as u8) & 0x7f) | 0x80);
            hdr >>= 7;
        }
        payload.push(hdr as u8);
        payload.push(val);
        i += run;
    }
    let plen = u32::try_from(payload.len())
        .map_err(|_| DbError::Codec("Parquet RLE level buffer exceeds u32::MAX".into()))?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&plen.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Infer Parquet column physical & logical types cleanly from tabular `QueryResult` columns & rows:
/// - Never silently coerces mixed `Float`/`Int` + `Bool` into `0.0` (falls back to UTF-8 `ByteArray`).
/// - Automatically maps homogeneous numeric arrays (`JsonValue::Array` of Int / Float) to native
///   3-level Parquet `LIST<INT64>` / `LIST<DOUBLE>` for zero-parse RLVR token/logprob consumption!
pub fn infer_parquet_schema(columns: &[String], rows: &[Vec<JsonValue>]) -> Vec<ParquetColumnSpec> {
    columns
        .iter()
        .enumerate()
        .map(|(ci, name)| {
            let mut has_int = false;
            let mut has_float = false;
            let mut has_bool = false;
            let mut has_str_or_obj = false;
            let mut has_array = false;
            let mut arr_elem_int = false;
            let mut arr_elem_float = false;
            let mut arr_elem_other = false;

            for r in rows {
                if let Some(v) = r.get(ci) {
                    match v {
                        JsonValue::Null => {}
                        JsonValue::Int(_) => has_int = true,
                        JsonValue::Float(_) => has_float = true,
                        JsonValue::Bool(_) => has_bool = true,
                        JsonValue::String(_) | JsonValue::Object(_) | JsonValue::UInt(_) => {
                            has_str_or_obj = true
                        }
                        JsonValue::Array(elems) => {
                            has_array = true;
                            for e in elems {
                                match e {
                                    JsonValue::Null => {}
                                    JsonValue::Int(_) => arr_elem_int = true,
                                    JsonValue::Float(_) => arr_elem_float = true,
                                    _ => arr_elem_other = true,
                                }
                            }
                        }
                    }
                }
            }

            let has_scalar = has_int || has_float || has_bool || has_str_or_obj;
            let (kind, is_utf8) = if has_array && !has_scalar && !arr_elem_other {
                if arr_elem_float {
                    (ParquetColumnKind::List(ParquetPhysicalType::Double), false)
                } else if arr_elem_int {
                    (ParquetColumnKind::List(ParquetPhysicalType::Int64), false)
                } else {
                    // All-empty array column -> default LIST<INT64> (clean for empty token/loss_mask lists!)
                    (ParquetColumnKind::List(ParquetPhysicalType::Int64), false)
                }
            } else if has_str_or_obj || has_array || (has_bool && (has_int || has_float)) {
                (ParquetColumnKind::Scalar(ParquetPhysicalType::ByteArray), true)
            } else if has_float {
                (ParquetColumnKind::Scalar(ParquetPhysicalType::Double), false)
            } else if has_int {
                (ParquetColumnKind::Scalar(ParquetPhysicalType::Int64), false)
            } else if has_bool {
                (ParquetColumnKind::Scalar(ParquetPhysicalType::Boolean), false)
            } else {
                (ParquetColumnKind::Scalar(ParquetPhysicalType::ByteArray), true)
            };

            ParquetColumnSpec {
                name: name.clone(),
                kind,
                is_utf8,
            }
        })
        .collect()
}

fn append_plain_scalar(
    ptype: ParquetPhysicalType,
    val: &JsonValue,
    values_buf: &mut Vec<u8>,
    bool_bits: &mut Vec<bool>,
) -> Result<()> {
    match ptype {
        ParquetPhysicalType::Boolean => match val {
            JsonValue::Bool(b) => bool_bits.push(*b),
            other => {
                return Err(DbError::Codec(format!(
                    "Parquet BOOLEAN column received non-bool value: {}",
                    other.to_canonical_string()
                )));
            }
        },
        ParquetPhysicalType::Int64 => match val {
            JsonValue::Int(i) => values_buf.extend_from_slice(&i.to_le_bytes()),
            other => {
                return Err(DbError::Codec(format!(
                    "Parquet INT64 column received non-int value: {}",
                    other.to_canonical_string()
                )));
            }
        },
        ParquetPhysicalType::Double => match val {
            JsonValue::Float(f) => values_buf.extend_from_slice(&f.to_le_bytes()),
            JsonValue::Int(i) => values_buf.extend_from_slice(&(*i as f64).to_le_bytes()),
            other => {
                return Err(DbError::Codec(format!(
                    "Parquet DOUBLE column received non-numeric value: {}",
                    other.to_canonical_string()
                )));
            }
        },
        ParquetPhysicalType::ByteArray => {
            let s = match val {
                JsonValue::String(s) => s.clone(),
                JsonValue::Int(i) => i.to_string(),
                JsonValue::Float(f) => format!("{f}"),
                JsonValue::Bool(b) => b.to_string(),
                other => other.to_canonical_string(),
            };
            let bytes = s.as_bytes();
            let blen = u32::try_from(bytes.len())
                .map_err(|_| DbError::Codec("Parquet BYTE_ARRAY value exceeds u32::MAX".into()))?;
            values_buf.extend_from_slice(&blen.to_le_bytes());
            values_buf.extend_from_slice(bytes);
        }
    }
    Ok(())
}

/// Serialize tabular data into a spec-compliant Apache Parquet v1 binary buffer (`Vec<u8>`).
/// Supports multi-RowGroup chunking (`65_536` rows/RG) and native 3-level `LIST` columns.
pub fn encode_parquet_bytes(columns: &[String], rows: &[Vec<JsonValue>]) -> Result<Vec<u8>> {
    encode_parquet_bytes_with_rg_size(columns, rows, MAX_ROWS_PER_ROW_GROUP)
}

fn encode_parquet_bytes_with_rg_size(
    columns: &[String],
    rows: &[Vec<JsonValue>],
    rows_per_group: usize,
) -> Result<Vec<u8>> {
    if columns.is_empty() {
        return Err(DbError::InvalidArgument(
            "cannot export Parquet with 0 columns".into(),
        ));
    }
    let mut seen_cols = HashSet::with_capacity(columns.len());
    for c in columns {
        if c.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "Parquet column name cannot be empty".into(),
            ));
        }
        if !seen_cols.insert(c.as_str()) {
            return Err(DbError::InvalidArgument(format!(
                "duplicate Parquet column name '{c}'"
            )));
        }
    }

    let schema = infer_parquet_schema(columns, rows);
    let mut out = Vec::with_capacity(4096);
    out.extend_from_slice(PARQUET_MAGIC);

    struct ChunkMeta {
        col: ParquetColumnSpec,
        data_page_offset: i64,
        total_uncompressed_size: i64,
        total_compressed_size: i64,
        num_values: i64,
    }
    struct RowGroupMeta {
        num_rows: i64,
        chunks: Vec<ChunkMeta>,
    }

    let mut row_groups = Vec::new();
    let rg_size = rows_per_group.max(1);

    for rg_rows in rows.chunks(rg_size) {
        let mut chunk_metas = Vec::with_capacity(schema.len());

        for (ci, col) in schema.iter().enumerate() {
            let data_page_offset = out.len() as i64;
            let mut rep_levels: Vec<u8> = Vec::new();
            let mut def_levels: Vec<u8> = Vec::with_capacity(rg_rows.len());
            let mut values_buf: Vec<u8> = Vec::new();
            let mut bool_bits: Vec<bool> = Vec::new();

            match col.kind {
                ParquetColumnKind::Scalar(ptype) => {
                    for r in rg_rows {
                        let val = r.get(ci).unwrap_or(&JsonValue::Null);
                        if matches!(val, JsonValue::Null) {
                            def_levels.push(0u8);
                            continue;
                        }
                        def_levels.push(1u8);
                        append_plain_scalar(ptype, val, &mut values_buf, &mut bool_bits)?;
                    }
                    if ptype == ParquetPhysicalType::Boolean && !bool_bits.is_empty() {
                        let mut cur = 0u8;
                        for (bi, &b) in bool_bits.iter().enumerate() {
                            if b {
                                cur |= 1u8 << (bi % 8);
                            }
                            if bi % 8 == 7 || bi + 1 == bool_bits.len() {
                                values_buf.push(cur);
                                cur = 0;
                            }
                        }
                    }
                }
                ParquetColumnKind::List(elem_type) => {
                    // 3-level LIST: max_rep_level = 1, max_def_level = 3
                    // def=0: list is NULL; def=1: list is empty []; def=2: element is NULL; def=3: element present
                    for r in rg_rows {
                        let val = r.get(ci).unwrap_or(&JsonValue::Null);
                        match val {
                            JsonValue::Null => {
                                rep_levels.push(0u8);
                                def_levels.push(0u8);
                            }
                            JsonValue::Array(elems) if elems.is_empty() => {
                                rep_levels.push(0u8);
                                def_levels.push(1u8);
                            }
                            JsonValue::Array(elems) => {
                                for (ei, elem) in elems.iter().enumerate() {
                                    rep_levels.push(if ei == 0 { 0u8 } else { 1u8 });
                                    if matches!(elem, JsonValue::Null) {
                                        def_levels.push(2u8);
                                    } else {
                                        def_levels.push(3u8);
                                        append_plain_scalar(
                                            elem_type,
                                            elem,
                                            &mut values_buf,
                                            &mut bool_bits,
                                        )?;
                                    }
                                }
                            }
                            other => {
                                return Err(DbError::Codec(format!(
                                    "Parquet LIST column '{}' received non-array value: {}",
                                    col.name,
                                    other.to_canonical_string()
                                )));
                            }
                        }
                    }
                }
            }

            let mut page_payload = Vec::with_capacity(def_levels.len() + values_buf.len() + 16);
            if matches!(col.kind, ParquetColumnKind::List(_)) {
                let rep_encoded = encode_levels_rle(&rep_levels)?;
                page_payload.extend_from_slice(&rep_encoded);
            }
            let def_encoded = encode_levels_rle(&def_levels)?;
            page_payload.extend_from_slice(&def_encoded);
            page_payload.extend_from_slice(&values_buf);

            let page_len_i32 = i32::try_from(page_payload.len()).map_err(|_| {
                DbError::Codec("Parquet DataPage payload exceeds i32::MAX (2 GiB)".into())
            })?;
            let num_values_i32 = i32::try_from(def_levels.len()).map_err(|_| {
                DbError::Codec("Parquet DataPage num_values exceeds i32::MAX".into())
            })?;

            // Thrift Compact PageHeader
            let mut ph = ThriftCompactWriter::new();
            ph.write_i32_field(1, 0); // PageType::DATA_PAGE = 0
            ph.write_i32_field(2, page_len_i32); // uncompressed_page_size
            ph.write_i32_field(3, page_len_i32); // compressed_page_size (UNCOMPRESSED)
            ph.write_struct_field(5); // DataPageHeader
            ph.write_i32_field(1, num_values_i32); // num_values (level entries incl. nulls/empty lists)
            ph.write_i32_field(2, 0); // Encoding::PLAIN = 0
            ph.write_i32_field(3, 3); // definition_level_encoding: RLE = 3
            ph.write_i32_field(4, 3); // repetition_level_encoding: RLE = 3
            ph.end_struct();
            ph.end_struct();
            let ph_bytes = ph.into_bytes();

            let chunk_start = out.len();
            out.extend_from_slice(&ph_bytes);
            out.extend_from_slice(&page_payload);
            let chunk_total = (out.len() - chunk_start) as i64;

            chunk_metas.push(ChunkMeta {
                col: col.clone(),
                data_page_offset,
                total_uncompressed_size: chunk_total,
                total_compressed_size: chunk_total,
                num_values: def_levels.len() as i64,
            });
        }

        row_groups.push(RowGroupMeta {
            num_rows: rg_rows.len() as i64,
            chunks: chunk_metas,
        });
    }

    // Count total SchemaElements: 1 root + 1 per scalar column + 3 per 3-level LIST column!
    let total_schema_elements: usize = 1 + schema
        .iter()
        .map(|c| match c.kind {
            ParquetColumnKind::Scalar(_) => 1,
            ParquetColumnKind::List(_) => 3,
        })
        .sum::<usize>();

    // Build Thrift Compact FileMetaData footer
    let mut fm = ThriftCompactWriter::new();
    fm.write_i32_field(1, 1); // version = 1

    // field 2: schema: list<SchemaElement>
    fm.write_list_field(2, 12, total_schema_elements);
    // Root schema group element
    fm.begin_struct();
    fm.write_string_field(4, "trajectdb_schema"); // name
    fm.write_i32_field(5, schema.len() as i32); // num_children
    fm.end_struct();
    for col in &schema {
        match col.kind {
            ParquetColumnKind::Scalar(ptype) => {
                fm.begin_struct();
                fm.write_i32_field(1, ptype as i32); // type
                fm.write_i32_field(3, 1); // FieldRepetitionType::OPTIONAL = 1
                fm.write_string_field(4, &col.name); // name
                if col.is_utf8 {
                    fm.write_i32_field(6, 0); // ConvertedType::UTF8 = 0
                }
                fm.end_struct();
            }
            ParquetColumnKind::List(elem_type) => {
                // 1) Outer OPTIONAL group (LIST = ConvertedType 3)
                fm.begin_struct();
                fm.write_i32_field(3, 1); // OPTIONAL = 1
                fm.write_string_field(4, &col.name);
                fm.write_i32_field(5, 1); // num_children = 1 ("list")
                fm.write_i32_field(6, 3); // ConvertedType::LIST = 3
                fm.end_struct();
                // 2) Inner REPEATED group "list"
                fm.begin_struct();
                fm.write_i32_field(3, 2); // REPEATED = 2
                fm.write_string_field(4, "list");
                fm.write_i32_field(5, 1); // num_children = 1 ("element")
                fm.end_struct();
                // 3) Leaf OPTIONAL element
                fm.begin_struct();
                fm.write_i32_field(1, elem_type as i32);
                fm.write_i32_field(3, 1); // OPTIONAL = 1
                fm.write_string_field(4, "element");
                fm.end_struct();
            }
        }
    }

    // field 3: num_rows
    fm.write_i64_field(3, rows.len() as i64);

    // field 4: row_groups: list<RowGroup>
    fm.write_list_field(4, 12, row_groups.len());
    for rg in &row_groups {
        fm.begin_struct();
        // RowGroup.columns: list<ColumnChunk> (field 1)
        fm.write_list_field(1, 12, rg.chunks.len());
        let mut rg_total_bytes = 0i64;
        for cm in &rg.chunks {
            rg_total_bytes += cm.total_uncompressed_size;
            let ptype = match cm.col.kind {
                ParquetColumnKind::Scalar(t) | ParquetColumnKind::List(t) => t,
            };
            fm.begin_struct();
            fm.write_i64_field(2, cm.data_page_offset); // file_offset (parquet-mr standard)
            fm.write_struct_field(3); // ColumnMetaData
            fm.write_i32_field(1, ptype as i32); // type
            // encodings: list<Encoding> (PLAIN=0, RLE=3)
            fm.write_list_field(2, 5, 2);
            fm.write_zigzag_i32(0);
            fm.write_zigzag_i32(3);
            // path_in_schema: list<string>
            match cm.col.kind {
                ParquetColumnKind::Scalar(_) => {
                    fm.write_list_field(3, 8, 1);
                    fm.write_raw_string(&cm.col.name);
                }
                ParquetColumnKind::List(_) => {
                    fm.write_list_field(3, 8, 3);
                    fm.write_raw_string(&cm.col.name);
                    fm.write_raw_string("list");
                    fm.write_raw_string("element");
                }
            }
            fm.write_i32_field(4, 0); // CompressionCodec::UNCOMPRESSED = 0
            fm.write_i64_field(5, cm.num_values);
            fm.write_i64_field(6, cm.total_uncompressed_size);
            fm.write_i64_field(7, cm.total_compressed_size);
            fm.write_i64_field(9, cm.data_page_offset);
            fm.end_struct(); // end ColumnMetaData
            fm.end_struct(); // end ColumnChunk
        }
        fm.write_i64_field(2, rg_total_bytes); // RowGroup.total_byte_size
        fm.write_i64_field(3, rg.num_rows); // RowGroup.num_rows
        fm.end_struct(); // end RowGroup
    }

    // field 6: created_by
    fm.write_string_field(6, "TrajectDB pure-Rust Parquet v1 writer");
    fm.end_struct(); // end FileMetaData

    let footer_bytes = fm.into_bytes();
    let footer_len = u32::try_from(footer_bytes.len())
        .map_err(|_| DbError::Codec("Parquet footer exceeds u32::MAX".into()))?;
    out.extend_from_slice(&footer_bytes);
    out.extend_from_slice(&footer_len.to_le_bytes());
    out.extend_from_slice(PARQUET_MAGIC);
    Ok(out)
}

/// Write a spec-compliant `.parquet` file atomically to `path` (tmp + fsync + rename + dir fsync).
pub fn write_parquet_file(
    path: impl AsRef<Path>,
    columns: &[String],
    rows: &[Vec<JsonValue>],
) -> Result<ParquetWriteReport> {
    let dst = path.as_ref();
    if let Some(parent) = dst.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let bytes = encode_parquet_bytes(columns, rows)?;
    let tmp = dst.with_extension(format!(
        "parquet.tmp.{}",
        crate::model::ids::SpanId::new_random().to_hex()
    ));
    {
        let f = File::create(&tmp)?;
        let mut bw = BufWriter::new(f);
        bw.write_all(&bytes)?;
        bw.flush()?;
        bw.get_ref().sync_data()?;
    }
    std::fs::rename(&tmp, dst)?;
    if let Some(parent) = dst.parent()
        && !parent.as_os_str().is_empty()
    {
        crate::storage::kernel_io::sync_dir(parent)?;
    }
    Ok(ParquetWriteReport {
        path: dst.to_string_lossy().into_owned(),
        num_rows: rows.len(),
        num_columns: columns.len(),
        file_bytes: bytes.len() as u64,
    })
}

/// Validate a `.parquet` buffer's leading/trailing `PAR1` magic and Thrift footer bounds.
pub fn verify_parquet_envelope(bytes: &[u8]) -> Result<usize> {
    if bytes.len() < 12 {
        return Err(DbError::Corruption(
            "parquet file shorter than 12 bytes".into(),
        ));
    }
    if &bytes[0..4] != PARQUET_MAGIC || &bytes[bytes.len() - 4..] != PARQUET_MAGIC {
        return Err(DbError::Corruption("invalid PAR1 parquet magic".into()));
    }
    let flen =
        u32::from_le_bytes(bytes[bytes.len() - 8..bytes.len() - 4].try_into().unwrap()) as usize;
    if 4 + flen + 8 > bytes.len() {
        return Err(DbError::Corruption(
            "parquet footer length out of bounds".into(),
        ));
    }
    Ok(flen)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Independent pure-Rust Thrift Compact Protocol reader to prove byte-exact Parquet roundtrip!
    struct ThriftReader<'a> {
        data: &'a [u8],
        pos: usize,
        last_field: Vec<i16>,
    }

    impl<'a> ThriftReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self {
                data,
                pos: 0,
                last_field: vec![0],
            }
        }
        fn read_u8(&mut self) -> u8 {
            let b = self.data[self.pos];
            self.pos += 1;
            b
        }
        fn read_uvarint(&mut self) -> u64 {
            let mut res = 0u64;
            let mut shift = 0;
            loop {
                let b = self.read_u8();
                res |= ((b & 0x7f) as u64) << shift;
                if (b & 0x80) == 0 {
                    return res;
                }
                shift += 7;
            }
        }
        fn read_zigzag_i32(&mut self) -> i32 {
            let n = self.read_uvarint() as u32;
            ((n >> 1) as i32) ^ -((n & 1) as i32)
        }
        fn read_zigzag_i64(&mut self) -> i64 {
            let n = self.read_uvarint();
            ((n >> 1) as i64) ^ -((n & 1) as i64)
        }
        fn read_field_header(&mut self) -> Option<(i16, u8)> {
            let b = self.read_u8();
            if b == 0 {
                return None;
            }
            let ctype = b & 0x0f;
            let delta = (b >> 4) as i16;
            let fid = if delta != 0 {
                *self.last_field.last().unwrap() + delta
            } else {
                self.read_zigzag_i32() as i16
            };
            *self.last_field.last_mut().unwrap() = fid;
            Some((fid, ctype))
        }
        fn read_string(&mut self) -> String {
            let len = self.read_uvarint() as usize;
            let s = std::str::from_utf8(&self.data[self.pos..self.pos + len])
                .unwrap()
                .to_string();
            self.pos += len;
            s
        }
        fn read_list_header(&mut self) -> (u8, usize) {
            let b = self.read_u8();
            let etype = b & 0x0f;
            let hi = (b >> 4) as usize;
            let len = if hi == 15 {
                self.read_uvarint() as usize
            } else {
                hi
            };
            (etype, len)
        }
        fn begin_struct(&mut self) {
            self.last_field.push(0);
        }
        fn end_struct(&mut self) {
            self.last_field.pop();
        }
    }

    fn decode_rle_levels(buf: &[u8]) -> (Vec<u8>, usize) {
        let blen = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
        let mut out = Vec::new();
        let mut p = 4;
        let end = 4 + blen;
        while p < end {
            let mut hdr = 0u64;
            let mut shift = 0;
            loop {
                let b = buf[p];
                p += 1;
                hdr |= ((b & 0x7f) as u64) << shift;
                if (b & 0x80) == 0 {
                    break;
                }
                shift += 7;
            }
            assert_eq!(hdr & 1, 0, "expected RLE run");
            let count = (hdr >> 1) as usize;
            let val = buf[p];
            p += 1;
            for _ in 0..count {
                out.push(val);
            }
        }
        (out, end)
    }

    #[test]
    fn test_pure_rust_parquet_v1_writer_and_envelope() {
        let cols = vec![
            "trace_id".into(),
            "step_index".into(),
            "reward".into(),
            "passed".into(),
            "token_ids".into(),
            "sampler_logprobs".into(),
        ];
        let rows = vec![
            vec![
                JsonValue::String("t1".into()),
                JsonValue::Int(1),
                JsonValue::Float(0.95),
                JsonValue::Bool(true),
                JsonValue::Array(vec![JsonValue::Int(101), JsonValue::Int(202)]),
                JsonValue::Array(vec![JsonValue::Float(-0.25), JsonValue::Float(-0.5)]),
            ],
            vec![
                JsonValue::String("t2".into()),
                JsonValue::Int(2),
                JsonValue::Null,
                JsonValue::Bool(false),
                JsonValue::Array(vec![]), // empty list -> def_level = 1
                JsonValue::Null,          // null list -> def_level = 0
            ],
            vec![
                JsonValue::String("t3".into()),
                JsonValue::Int(3),
                JsonValue::Float(0.2),
                JsonValue::Bool(true),
                JsonValue::Array(vec![JsonValue::Int(999)]),
                JsonValue::Array(vec![JsonValue::Float(-1.25)]),
            ],
        ];
        // Force 2 RowGroups (2 rows + 1 row) to test multi-RowGroup layout too!
        let bytes = encode_parquet_bytes_with_rg_size(&cols, &rows, 2).unwrap();
        let footer_len = verify_parquet_envelope(&bytes).unwrap();
        let footer = &bytes[bytes.len() - 8 - footer_len..bytes.len() - 8];

        // Parse FileMetaData with independent Thrift Compact decoder!
        let mut tr = ThriftReader::new(footer);
        let mut version = 0;
        let mut num_rows = 0;
        let mut schema_names = Vec::new();
        let mut rg_count = 0usize;
        let mut first_rg_offsets = Vec::new();

        while let Some((fid, ctype)) = tr.read_field_header() {
            match (fid, ctype) {
                (1, 5) => version = tr.read_zigzag_i32(),
                (2, 9) => {
                    let (_, n) = tr.read_list_header();
                    for _ in 0..n {
                        tr.begin_struct();
                        while let Some((sfid, sct)) = tr.read_field_header() {
                            match (sfid, sct) {
                                (4, 8) => schema_names.push(tr.read_string()),
                                (_, 5) => {
                                    let _ = tr.read_zigzag_i32();
                                }
                                _ => panic!("unexpected schema field {sfid}/{sct}"),
                            }
                        }
                        tr.end_struct();
                    }
                }
                (3, 6) => num_rows = tr.read_zigzag_i64(),
                (4, 9) => {
                    let (_, n) = tr.read_list_header();
                    rg_count = n;
                    for rgi in 0..n {
                        tr.begin_struct();
                        while let Some((rfid, rct)) = tr.read_field_header() {
                            match (rfid, rct) {
                                (1, 9) => {
                                    let (_, cn) = tr.read_list_header();
                                    for _ in 0..cn {
                                        tr.begin_struct();
                                        while let Some((cfid, cct)) = tr.read_field_header() {
                                            match (cfid, cct) {
                                                (2, 6) => {
                                                    let _ = tr.read_zigzag_i64();
                                                }
                                                (3, 12) => {
                                                    tr.begin_struct();
                                                    while let Some((mfid, mct)) =
                                                        tr.read_field_header()
                                                    {
                                                        match (mfid, mct) {
                                                            (1, 5) | (4, 5) => {
                                                                let _ = tr.read_zigzag_i32();
                                                            }
                                                            (2, 9) => {
                                                                let (_, en) = tr.read_list_header();
                                                                for _ in 0..en {
                                                                    let _ = tr.read_zigzag_i32();
                                                                }
                                                            }
                                                            (3, 9) => {
                                                                let (_, pn) = tr.read_list_header();
                                                                for _ in 0..pn {
                                                                    let _ = tr.read_string();
                                                                }
                                                            }
                                                            (5, 6) | (6, 6) | (7, 6) => {
                                                                let _ = tr.read_zigzag_i64();
                                                            }
                                                            (9, 6) => {
                                                                let off = tr.read_zigzag_i64();
                                                                if rgi == 0 {
                                                                    first_rg_offsets
                                                                        .push(off as usize);
                                                                }
                                                            }
                                                            _ => panic!(
                                                                "unexpected cmd field {mfid}/{mct}"
                                                            ),
                                                        }
                                                    }
                                                    tr.end_struct();
                                                }
                                                _ => panic!("unexpected cc field {cfid}/{cct}"),
                                            }
                                        }
                                        tr.end_struct();
                                    }
                                }
                                (2, 6) | (3, 6) => {
                                    let _ = tr.read_zigzag_i64();
                                }
                                _ => panic!("unexpected rg field {rfid}/{rct}"),
                            }
                        }
                        tr.end_struct();
                    }
                }
                (6, 8) => {
                    let _ = tr.read_string();
                }
                _ => panic!("unexpected FileMetaData field {fid}/{ctype}"),
            }
        }
        assert_eq!(tr.pos, footer.len(), "footer must parse cleanly to exact end");
        assert_eq!(version, 1);
        assert_eq!(num_rows, 3);
        assert_eq!(rg_count, 2, "must split into 2 RowGroups");
        assert_eq!(first_rg_offsets.len(), 6);
        assert!(schema_names.contains(&"trajectdb_schema".to_string()));
        assert!(schema_names.contains(&"token_ids".to_string()));
        assert!(schema_names.contains(&"list".to_string()));
        assert!(schema_names.contains(&"element".to_string()));

        // Decode native 3-level LIST<INT64> page for column 4 (`token_ids`, RG 0: [101, 202] & [])!
        let mut pr = ThriftReader::new(&bytes[first_rg_offsets[4]..]);
        let mut page_size = 0usize;
        let mut page_num_vals = 0i32;
        while let Some((fid, ctype)) = pr.read_field_header() {
            match (fid, ctype) {
                (1, 5) => assert_eq!(pr.read_zigzag_i32(), 0),
                (2, 5) => page_size = pr.read_zigzag_i32() as usize,
                (3, 5) => assert_eq!(pr.read_zigzag_i32() as usize, page_size),
                (5, 12) => {
                    pr.begin_struct();
                    while let Some((dfid, _)) = pr.read_field_header() {
                        let v = pr.read_zigzag_i32();
                        if dfid == 1 {
                            page_num_vals = v;
                        }
                    }
                    pr.end_struct();
                }
                _ => panic!("unexpected page header field {fid}/{ctype}"),
            }
        }
        assert_eq!(page_num_vals, 3, "[101, 202] (2 elems) + [] (1 empty marker) = 3 level entries");
        let payload = &bytes[first_rg_offsets[4] + pr.pos..first_rg_offsets[4] + pr.pos + page_size];
        let (reps, p1) = decode_rle_levels(payload);
        let (defs, p2) = decode_rle_levels(&payload[p1..]);
        assert_eq!(reps, vec![0, 1, 0]);
        assert_eq!(defs, vec![3, 3, 1]);
        let vals = &payload[p1 + p2..];
        assert_eq!(vals.len(), 16);
        assert_eq!(i64::from_le_bytes(vals[0..8].try_into().unwrap()), 101);
        assert_eq!(i64::from_le_bytes(vals[8..16].try_into().unwrap()), 202);

        // Verify duplicate & empty column rejection + mixed Float+Bool safe ByteArray fallback!
        assert!(encode_parquet_bytes(&["a".into(), "a".into()], &[]).is_err());
        assert!(encode_parquet_bytes(&["".into()], &[]).is_err());
        let mixed_schema = infer_parquet_schema(
            &["mixed".into()],
            &[vec![JsonValue::Float(1.5)], vec![JsonValue::Bool(true)]],
        );
        assert_eq!(
            mixed_schema[0].kind,
            ParquetColumnKind::Scalar(ParquetPhysicalType::ByteArray)
        );
    }
}
