//! Generic ClickHouse-compatible User-Defined Tables (`MergeTree`,
//! `ReplacingMergeTree(version, is_deleted)`, `AggregatingMergeTree`) backed by
//! bounded memtables + immutable LZ4-compressed columnar `.ctseg` disk segments
//! with min/max zone maps, full zero-rewrite online schema evolution (`ADD`,
//! `DROP`, `MODIFY`, `RENAME`, `CLEAR COLUMN`, `UPDATE WHERE`, `RENAME TABLE`,
//! `TRUNCATE TABLE`), semi-structured `JSON`/`Dynamic` types + extra-column
//! preservation/promotion, durable CRC32C-verified WAL, crash-safe atomic
//! manifests, v0.9 `.snap` backward compatibility, multi-tenant ownership
//! enforcement, corrupt-file quarantine, and FutureAGI companion table presets.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, RwLock};

use crate::codec::json::{self, JsonValue};
use crate::codec::lz4;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, TraceId};

/// Canonical row representation for generic ClickHouse custom tables.
pub type CustomRow = BTreeMap<String, JsonValue>;

/// Default bounded memtable row threshold before automatic flush to `.ctseg`.
pub const DEFAULT_MEMTABLE_MAX_ROWS: usize = 65_536;

/// Reserved `col_id` in `.ctseg` segments storing undeclared extra JSON columns.
pub const EXTRA_COL_ID: u32 = u32::MAX;

/// Reserved `col_id` in `.ctseg` segments storing per-row monotonic `write_seq`
/// for `ReplacingMergeTree` LWW tie-breaking and `CLEAR COLUMN` cutoffs.
pub const WRITE_SEQ_COL_ID: u32 = u32::MAX - 1;

const CTSEG_MAGIC: &[u8; 4] = b"CTSG";
const CTSEG_VERSION_V1: u32 = 1;
const CTSEG_HEADER_LEN: usize = 64;
const CTSEG_FOOTER_LEN: usize = 8;

const COL_ENC_INT64: u8 = 0;
const COL_ENC_FLOAT64: u8 = 1;
const COL_ENC_BOOL: u8 = 2;
const COL_ENC_STRING: u8 = 3;
const COL_ENC_JSON_LINES: u8 = 4;
const COL_ENC_U64_SEQ: u8 = 5;

const SNAP_MAGIC: &[u8; 4] = b"CTSN";
const SNAP_VERSION_V1: u32 = 1;
const SNAP_VERSION_V2: u32 = 2;
const WAL_MAGIC: &[u8; 4] = b"CTWL";
const WAL_VERSION: u32 = 1;
const WAL_HEADER_LEN: usize = 8;
const WAL_OP_INSERT_BATCH: u8 = 1;

/// Auto-flush a table's WAL into a `.ctseg` segment once this many WAL frames
/// accumulate without hitting `memtable_max_rows`.
const DEFAULT_AUTO_FLUSH_WAL_FRAMES: usize = 1024;
/// Auto-flush threshold in raw WAL bytes (8 MiB).
const DEFAULT_AUTO_FLUSH_WAL_BYTES: u64 = 8 * 1024 * 1024;

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Returns `true` if `name` is a reserved built-in TrajectDB table name that
/// user-defined custom tables / MVs must NEVER shadow (P0 #6).
pub fn is_reserved_table_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "spans"
            | "traces"
            | "scores"
            | "annotations"
            | "users"
            | "conversations"
            | "experiments"
            | "attribute_catalog"
            | "observations"
            | "tracer_observation_span"
    )
}

/// Shared multi-tenant ownership & admin access check for custom tables,
/// materialized views, and dictionaries (P0 #6).
///
/// Rules:
/// - `is_admin == true` always passes.
/// - When an object has neither `owner_role` nor `owner_tenant` (unowned /
///   admin-created):
///   - Passes when auth is disabled (`caller_role.is_none() && caller_tenant.is_none()`).
///   - Denied for authenticated non-admin callers.
/// - When `owner_role` is set: `caller_role` must match case-insensitively.
/// - When `owner_tenant` is set: `caller_tenant` must match case-insensitively.
pub fn check_owner_access(
    owner_role: Option<&str>,
    owner_tenant: Option<&str>,
    caller_role: Option<&str>,
    is_admin: bool,
    caller_tenant: Option<&str>,
) -> Result<()> {
    if is_admin {
        return Ok(());
    }
    let owner_role = owner_role.map(str::trim).filter(|s| !s.is_empty());
    let owner_tenant = owner_tenant.map(str::trim).filter(|s| !s.is_empty());
    let caller_role = caller_role.map(str::trim).filter(|s| !s.is_empty());
    let caller_tenant = caller_tenant.map(str::trim).filter(|s| !s.is_empty());

    if owner_role.is_none() && owner_tenant.is_none() {
        if caller_role.is_none() && caller_tenant.is_none() {
            return Ok(());
        }
        return Err(DbError::PermissionDenied(
            "only an admin may modify or drop an unowned object".into(),
        ));
    }

    if let Some(orole) = owner_role
        && !caller_role.is_some_and(|cr| cr.eq_ignore_ascii_case(orole))
    {
        return Err(DbError::PermissionDenied(format!(
            "object is owned by role '{orole}'; caller role lacks permission"
        )));
    }
    if let Some(otenant) = owner_tenant
        && !caller_tenant.is_some_and(|ct| ct.eq_ignore_ascii_case(otenant))
    {
        return Err(DbError::PermissionDenied(format!(
            "object belongs to tenant '{otenant}'; cross-tenant access denied"
        )));
    }
    Ok(())
}

/// Maximum recursion nesting depth for compound ClickHouse column types.
const MAX_CUSTOM_TYPE_DEPTH: usize = 16;
/// Maximum allowed `FixedString(N)` width in bytes.
const MAX_FIXED_STRING_BYTES: usize = 65_536;
/// Maximum allowed `Vector(D)` dimensionality.
const MAX_VECTOR_DIM: usize = 65_536;

/// ClickHouse-compatible column data types for generic custom tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustomColType {
    // Signed integers
    Int8,
    Int16,
    Int32,
    Int64,
    Int128,
    // Unsigned integers
    UInt8,
    UInt16,
    UInt32,
    UInt64,
    UInt128,
    // Floats & Decimals
    Float32,
    Float64,
    Decimal { precision: u8, scale: u8 },
    // Boolean & Strings
    Bool,
    String,
    FixedString(usize),
    // Temporal, IDs & Network
    Uuid,
    Date,
    Date32,
    DateTime(Option<String>),
    /// `DateTime64(precision)` without explicit timezone (precision 0..=9; kept as
    /// tuple variant for 100% backward compatibility with existing callers).
    DateTime64(u8),
    /// `DateTime64(precision, 'tz')` with explicit timezone (e.g. `DateTime64(6, 'UTC')`).
    DateTime64Tz(u8, String),
    IPv4,
    IPv6,
    // Enums
    Enum8(Vec<(String, i8)>),
    Enum16(Vec<(String, i16)>),
    // Wrappers & Composites
    LowCardinality(Box<CustomColType>),
    Nullable(Box<CustomColType>),
    Array(Box<CustomColType>),
    Map(Box<CustomColType>, Box<CustomColType>),
    Tuple(Vec<CustomColType>),
    // Semi-Structured & Analytics
    /// Semi-structured ClickHouse `JSON` / `Object('json')` column type.
    Json,
    /// Dynamically typed ClickHouse `Dynamic` column type.
    Dynamic,
    /// Typed ClickHouse `Variant(T1, T2, ...)` discriminated union.
    Variant(Vec<CustomColType>),
    /// ClickHouse `AggregateFunction(...)` column type for `AggregatingMergeTree`
    /// MV target tables (e.g. FutureAGI `008`, `009`, `010`, `011`, `016`, `021`).
    AggregateFunction(String),
    /// ClickHouse `SimpleAggregateFunction(...)` column type.
    SimpleAggregateFunction(String),
    /// Fixed-dimension dense float embedding vector `Vector(dim)`.
    Vector(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ZoneMapKind {
    Int,
    UInt,
    Float,
    Str,
}

impl CustomColType {
    /// Construct a `DateTime64` type with optional timezone.
    pub fn datetime64(precision: u8, tz: Option<String>) -> Self {
        let p = precision.min(9);
        match tz.filter(|s| !s.is_empty()) {
            Some(zone) => CustomColType::DateTime64Tz(p, zone),
            None => CustomColType::DateTime64(p),
        }
    }

    /// Canonical ClickHouse DDL spelling for this type.
    pub fn to_ch_type_str(&self) -> String {
        match self {
            CustomColType::Int8 => "Int8".to_string(),
            CustomColType::Int16 => "Int16".to_string(),
            CustomColType::Int32 => "Int32".to_string(),
            CustomColType::Int64 => "Int64".to_string(),
            CustomColType::Int128 => "Int128".to_string(),
            CustomColType::UInt8 => "UInt8".to_string(),
            CustomColType::UInt16 => "UInt16".to_string(),
            CustomColType::UInt32 => "UInt32".to_string(),
            CustomColType::UInt64 => "UInt64".to_string(),
            CustomColType::UInt128 => "UInt128".to_string(),
            CustomColType::Float32 => "Float32".to_string(),
            CustomColType::Float64 => "Float64".to_string(),
            CustomColType::Decimal { precision, scale } => {
                format!("Decimal({precision}, {scale})")
            }
            CustomColType::Bool => "Bool".to_string(),
            CustomColType::String => "String".to_string(),
            CustomColType::FixedString(n) => format!("FixedString({n})"),
            CustomColType::Uuid => "UUID".to_string(),
            CustomColType::Date => "Date".to_string(),
            CustomColType::Date32 => "Date32".to_string(),
            CustomColType::DateTime(None) => "DateTime".to_string(),
            CustomColType::DateTime(Some(tz)) => {
                format!("DateTime('{}')", escape_sql_single_quote(tz))
            }
            CustomColType::DateTime64(p) => format!("DateTime64({p})"),
            CustomColType::DateTime64Tz(p, tz) => {
                format!("DateTime64({p}, '{}')", escape_sql_single_quote(tz))
            }
            CustomColType::IPv4 => "IPv4".to_string(),
            CustomColType::IPv6 => "IPv6".to_string(),
            CustomColType::Enum8(entries) => {
                let parts: Vec<String> = entries
                    .iter()
                    .map(|(k, v)| format!("'{}' = {v}", escape_sql_single_quote(k)))
                    .collect();
                format!("Enum8({})", parts.join(", "))
            }
            CustomColType::Enum16(entries) => {
                let parts: Vec<String> = entries
                    .iter()
                    .map(|(k, v)| format!("'{}' = {v}", escape_sql_single_quote(k)))
                    .collect();
                format!("Enum16({})", parts.join(", "))
            }
            CustomColType::LowCardinality(inner) => {
                format!("LowCardinality({})", inner.to_ch_type_str())
            }
            CustomColType::Nullable(inner) => format!("Nullable({})", inner.to_ch_type_str()),
            CustomColType::Array(inner) => format!("Array({})", inner.to_ch_type_str()),
            CustomColType::Map(k, v) => {
                format!("Map({}, {})", k.to_ch_type_str(), v.to_ch_type_str())
            }
            CustomColType::Tuple(elems) => {
                let parts: Vec<String> = elems.iter().map(|t| t.to_ch_type_str()).collect();
                format!("Tuple({})", parts.join(", "))
            }
            CustomColType::Json => "JSON".to_string(),
            CustomColType::Dynamic => "Dynamic".to_string(),
            CustomColType::Variant(types) => {
                let parts: Vec<String> = types.iter().map(|t| t.to_ch_type_str()).collect();
                format!("Variant({})", parts.join(", "))
            }
            CustomColType::AggregateFunction(spec) => format!("AggregateFunction({spec})"),
            CustomColType::SimpleAggregateFunction(spec) => {
                format!("SimpleAggregateFunction({spec})")
            }
            CustomColType::Vector(dim) => format!("Vector({dim})"),
        }
    }

    /// Alias for [`Self::parse_ch_type`].
    pub fn parse_type(raw: &str) -> Result<Self> {
        Self::parse_ch_type(raw)
    }

    /// Parse any ClickHouse/SQL type string (e.g. `Int8..128`, `UInt8..128`,
    /// `Float32`, `Float64`, `Decimal(18, 6)`, `Decimal32(4)`, `Decimal64(2)`,
    /// `Decimal128(12)`, `Bool`, `String`, `FixedString(16)`, `UUID`, `Date`,
    /// `Date32`, `DateTime('UTC')`, `DateTime64(6, 'UTC')`, `IPv4`, `IPv6`,
    /// `Enum8('a' = 1, 'b' = 2)`, `Enum16(...)`, `LowCardinality(T)`,
    /// `Nullable(T)`, `Array(T)`, `Map(K, V)`, `Tuple(T1, T2)`, `JSON`,
    /// `Object('json')`, `Dynamic`, `Variant(String, Int64)`,
    /// `AggregateFunction(...)`, `SimpleAggregateFunction(...)`, `Vector(1536)`).
    pub fn parse_ch_type(raw: &str) -> Result<Self> {
        Self::parse_ch_type_depth(raw, 0)
    }

    fn parse_ch_type_depth(raw: &str, depth: usize) -> Result<Self> {
        if depth > MAX_CUSTOM_TYPE_DEPTH {
            return Err(DbError::InvalidArgument(format!(
                "ClickHouse type nesting exceeds max depth ({MAX_CUSTOM_TYPE_DEPTH}): '{raw}'"
            )));
        }
        let s = raw.trim();
        if s.is_empty() {
            return Err(DbError::InvalidArgument("empty column type".into()));
        }
        let lower = s.to_ascii_lowercase();

        if let Some(inner) = strip_wrapper(s, "AggregateFunction") {
            let trimmed = inner.trim();
            if trimmed.is_empty() {
                return Err(DbError::InvalidArgument(format!(
                    "empty AggregateFunction spec: '{s}'"
                )));
            }
            return Ok(CustomColType::AggregateFunction(trimmed.to_string()));
        }
        if let Some(inner) = strip_wrapper(s, "SimpleAggregateFunction") {
            let trimmed = inner.trim();
            if trimmed.is_empty() {
                return Err(DbError::InvalidArgument(format!(
                    "empty SimpleAggregateFunction spec: '{s}'"
                )));
            }
            return Ok(CustomColType::SimpleAggregateFunction(trimmed.to_string()));
        }
        if let Some(inner) = strip_wrapper(s, "Nullable") {
            return Ok(CustomColType::Nullable(Box::new(
                Self::parse_ch_type_depth(inner, depth + 1)?,
            )));
        }
        if let Some(inner) = strip_wrapper(s, "LowCardinality") {
            return Ok(CustomColType::LowCardinality(Box::new(
                Self::parse_ch_type_depth(inner, depth + 1)?,
            )));
        }
        if let Some(inner) = strip_wrapper(s, "Array") {
            return Ok(CustomColType::Array(Box::new(Self::parse_ch_type_depth(
                inner,
                depth + 1,
            )?)));
        }
        if let Some(inner) = strip_wrapper(s, "Map") {
            let parts = split_top_level_comma(inner);
            if parts.len() != 2 {
                return Err(DbError::InvalidArgument(format!(
                    "Map type requires 2 arguments: '{s}'"
                )));
            }
            return Ok(CustomColType::Map(
                Box::new(Self::parse_ch_type_depth(parts[0], depth + 1)?),
                Box::new(Self::parse_ch_type_depth(parts[1], depth + 1)?),
            ));
        }
        if let Some(inner) = strip_wrapper(s, "Tuple") {
            let parts = split_top_level_comma(inner);
            if parts.is_empty() || (parts.len() == 1 && parts[0].is_empty()) {
                return Err(DbError::InvalidArgument(format!(
                    "Tuple requires at least 1 element type: '{s}'"
                )));
            }
            let mut elems = Vec::with_capacity(parts.len());
            for part in parts {
                if part.is_empty() {
                    return Err(DbError::InvalidArgument(format!(
                        "empty Tuple element in '{s}'"
                    )));
                }
                // Support both unnamed `Tuple(Int64, String)` and named `Tuple(a Int64, b String)`
                match Self::parse_ch_type_depth(part, depth + 1) {
                    Ok(ty) => elems.push(ty),
                    Err(_) => {
                        if let Some((_name, rest)) = part.split_once(char::is_whitespace) {
                            elems.push(Self::parse_ch_type_depth(rest.trim(), depth + 1)?);
                        } else {
                            return Err(DbError::InvalidArgument(format!(
                                "invalid Tuple element '{part}' in '{s}'"
                            )));
                        }
                    }
                }
            }
            return Ok(CustomColType::Tuple(elems));
        }
        if let Some(inner) = strip_wrapper(s, "Variant") {
            let parts = split_top_level_comma(inner);
            if parts.is_empty() || (parts.len() == 1 && parts[0].is_empty()) {
                return Err(DbError::InvalidArgument(format!(
                    "Variant requires at least 1 member type: '{s}'"
                )));
            }
            let mut types = Vec::with_capacity(parts.len());
            for part in parts {
                types.push(Self::parse_ch_type_depth(part, depth + 1)?);
            }
            return Ok(CustomColType::Variant(types));
        }
        if let Some(inner) = strip_wrapper(s, "Vector") {
            let dim = inner.trim().parse::<usize>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid Vector dimension: '{s}'"))
            })?;
            if dim == 0 || dim > MAX_VECTOR_DIM {
                return Err(DbError::InvalidArgument(format!(
                    "Vector dimension {dim} out of range (1..={MAX_VECTOR_DIM}): '{s}'"
                )));
            }
            return Ok(CustomColType::Vector(dim));
        }
        if let Some(inner) = strip_wrapper(s, "FixedString") {
            let n = inner.trim().parse::<usize>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid FixedString width: '{s}'"))
            })?;
            if n == 0 || n > MAX_FIXED_STRING_BYTES {
                return Err(DbError::InvalidArgument(format!(
                    "FixedString width {n} out of range (1..={MAX_FIXED_STRING_BYTES}): '{s}'"
                )));
            }
            return Ok(CustomColType::FixedString(n));
        }
        if let Some(inner) = strip_wrapper(s, "Decimal32") {
            let scale = parse_decimal_scale(inner, 9, s)?;
            return Ok(CustomColType::Decimal {
                precision: 9,
                scale,
            });
        }
        if let Some(inner) = strip_wrapper(s, "Decimal64") {
            let scale = parse_decimal_scale(inner, 18, s)?;
            return Ok(CustomColType::Decimal {
                precision: 18,
                scale,
            });
        }
        if let Some(inner) = strip_wrapper(s, "Decimal128") {
            let scale = parse_decimal_scale(inner, 38, s)?;
            return Ok(CustomColType::Decimal {
                precision: 38,
                scale,
            });
        }
        if let Some(inner) = strip_wrapper(s, "Decimal") {
            let parts = split_top_level_comma(inner);
            if parts.len() != 2 {
                return Err(DbError::InvalidArgument(format!(
                    "Decimal requires (precision, scale): '{s}'"
                )));
            }
            let precision = parts[0].trim().parse::<u8>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid Decimal precision: '{s}'"))
            })?;
            if precision == 0 || precision > 38 {
                return Err(DbError::InvalidArgument(format!(
                    "Decimal precision {precision} out of range (1..=38): '{s}'"
                )));
            }
            let scale = parse_decimal_scale(parts[1], precision, s)?;
            return Ok(CustomColType::Decimal { precision, scale });
        }
        if let Some(inner) = strip_wrapper(s, "Enum8") {
            let entries = parse_enum8_entries(inner, s)?;
            return Ok(CustomColType::Enum8(entries));
        }
        if let Some(inner) = strip_wrapper(s, "Enum16") {
            let entries = parse_enum16_entries(inner, s)?;
            return Ok(CustomColType::Enum16(entries));
        }
        if let Some(inner) = strip_wrapper(s, "Object") {
            let cleaned = unquote_ch_literal(inner.trim());
            if cleaned.eq_ignore_ascii_case("json") {
                return Ok(CustomColType::Json);
            }
            return Err(DbError::InvalidArgument(format!(
                "unsupported Object(...) type: '{s}'"
            )));
        }
        if strip_wrapper(s, "JSON").is_some() || lower == "json" || lower == "jsonb" {
            return Ok(CustomColType::Json);
        }
        if strip_wrapper(s, "Dynamic").is_some() || lower == "dynamic" || lower == "variant" {
            return Ok(CustomColType::Dynamic);
        }
        if let Some(inner) = strip_wrapper(s, "DateTime64") {
            let parts = split_top_level_comma(inner);
            if parts.is_empty() || parts.len() > 2 || parts[0].is_empty() {
                return Err(DbError::InvalidArgument(format!(
                    "invalid DateTime64 parameters: '{s}'"
                )));
            }
            let precision = parts[0].trim().parse::<u8>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid DateTime64 precision: '{s}'"))
            })?;
            if precision > 9 {
                return Err(DbError::InvalidArgument(format!(
                    "DateTime64 precision {precision} exceeds max 9: '{s}'"
                )));
            }
            if let Some(raw_tz) = parts.get(1) {
                let tz = unquote_ch_literal(raw_tz.trim());
                if !tz.is_empty() {
                    return Ok(CustomColType::DateTime64Tz(precision, tz));
                }
            }
            return Ok(CustomColType::DateTime64(precision));
        }
        if let Some(inner) = strip_wrapper(s, "DateTime") {
            let tz = unquote_ch_literal(inner.trim());
            return Ok(CustomColType::DateTime(if tz.is_empty() {
                None
            } else {
                Some(tz)
            }));
        }
        if strip_wrapper(s, "VARCHAR").is_some() || strip_wrapper(s, "CHAR").is_some() {
            return Ok(CustomColType::String);
        }

        match lower.as_str() {
            "int8" | "tinyint" => Ok(CustomColType::Int8),
            "int16" | "smallint" => Ok(CustomColType::Int16),
            "int32" => Ok(CustomColType::Int32),
            "int64" | "int" | "integer" | "bigint" => Ok(CustomColType::Int64),
            "int128" => Ok(CustomColType::Int128),
            "uint8" => Ok(CustomColType::UInt8),
            "uint16" => Ok(CustomColType::UInt16),
            "uint32" => Ok(CustomColType::UInt32),
            "uint64" => Ok(CustomColType::UInt64),
            "uint128" => Ok(CustomColType::UInt128),
            "float32" => Ok(CustomColType::Float32),
            "float64" | "float" | "double" => Ok(CustomColType::Float64),
            "bool" | "boolean" => Ok(CustomColType::Bool),
            "string" | "text" | "varchar" => Ok(CustomColType::String),
            "uuid" => Ok(CustomColType::Uuid),
            "date" => Ok(CustomColType::Date),
            "date32" => Ok(CustomColType::Date32),
            "datetime" => Ok(CustomColType::DateTime(None)),
            "ipv4" => Ok(CustomColType::IPv4),
            "ipv6" => Ok(CustomColType::IPv6),
            _ => Err(DbError::InvalidArgument(format!(
                "unsupported ClickHouse column type: '{s}'"
            ))),
        }
    }

    pub fn is_nullable(&self) -> bool {
        match self {
            CustomColType::Nullable(_) | CustomColType::Dynamic | CustomColType::Variant(_) => true,
            CustomColType::LowCardinality(inner) => inner.is_nullable(),
            _ => false,
        }
    }

    fn zone_map_kind(&self) -> Option<ZoneMapKind> {
        match self {
            CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) => {
                inner.zone_map_kind()
            }
            CustomColType::Int8
            | CustomColType::Int16
            | CustomColType::Int32
            | CustomColType::Int64
            | CustomColType::Date
            | CustomColType::Date32
            | CustomColType::DateTime(_)
            | CustomColType::DateTime64(_)
            | CustomColType::DateTime64Tz(_, _) => Some(ZoneMapKind::Int),
            CustomColType::UInt8
            | CustomColType::UInt16
            | CustomColType::UInt32
            | CustomColType::UInt64 => Some(ZoneMapKind::UInt),
            CustomColType::Float32
            | CustomColType::Float64
            | CustomColType::Decimal { .. } => Some(ZoneMapKind::Float),
            CustomColType::String
            | CustomColType::FixedString(_)
            | CustomColType::Uuid
            | CustomColType::IPv4
            | CustomColType::IPv6
            | CustomColType::Enum8(_)
            | CustomColType::Enum16(_) => Some(ZoneMapKind::Str),
            CustomColType::Int128
            | CustomColType::UInt128
            | CustomColType::Bool
            | CustomColType::Map(_, _)
            | CustomColType::Array(_)
            | CustomColType::Tuple(_)
            | CustomColType::AggregateFunction(_)
            | CustomColType::SimpleAggregateFunction(_)
            | CustomColType::Json
            | CustomColType::Dynamic
            | CustomColType::Variant(_)
            | CustomColType::Vector(_) => None,
        }
    }

    /// Coerce a JSON value into the canonical representation for this column type
    /// so LWW dedup keys, comparisons, and `MODIFY COLUMN` schema-on-read behave
    /// deterministically (e.g. `1` vs `"1"` on `Int64`/`UInt64`/`String` columns).
    pub fn coerce_value(&self, val: &JsonValue) -> JsonValue {
        if matches!(val, JsonValue::Null) {
            return JsonValue::Null;
        }
        match self {
            CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) => {
                inner.coerce_value(val)
            }
            CustomColType::Dynamic => val.clone(),
            CustomColType::Variant(types) => {
                // Keep values matching a native variant type cleanly; coerce if needed.
                for ty in types {
                    match (ty, val) {
                        (CustomColType::String | CustomColType::FixedString(_), JsonValue::String(_))
                        | (CustomColType::Bool, JsonValue::Bool(_))
                        | (
                            CustomColType::Int8
                            | CustomColType::Int16
                            | CustomColType::Int32
                            | CustomColType::Int64
                            | CustomColType::UInt8
                            | CustomColType::UInt16
                            | CustomColType::UInt32
                            | CustomColType::UInt64,
                            JsonValue::Int(_),
                        )
                        | (
                            CustomColType::Float32
                            | CustomColType::Float64
                            | CustomColType::Decimal { .. },
                            JsonValue::Float(_),
                        )
                        | (CustomColType::Array(_) | CustomColType::Tuple(_), JsonValue::Array(_))
                        | (CustomColType::Map(_, _) | CustomColType::Json, JsonValue::Object(_)) => {
                            return ty.coerce_value(val);
                        }
                        _ => {}
                    }
                }
                val.clone()
            }
            CustomColType::Json => match val {
                JsonValue::String(s) => {
                    let trimmed = s.trim();
                    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
                        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
                    {
                        json::parse(trimmed).unwrap_or_else(|_| val.clone())
                    } else {
                        val.clone()
                    }
                }
                other => other.clone(),
            },
            CustomColType::String
            | CustomColType::Uuid
            | CustomColType::AggregateFunction(_)
            | CustomColType::SimpleAggregateFunction(_) => coerce_to_string(val),
            CustomColType::FixedString(max_bytes) => {
                let JsonValue::String(mut s) = coerce_to_string(val) else {
                    return val.clone();
                };
                if s.len() > *max_bytes {
                    let mut cut = *max_bytes;
                    while cut > 0 && !s.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    s.truncate(cut);
                }
                JsonValue::String(s)
            }
            CustomColType::IPv4 => {
                let JsonValue::String(s) = coerce_to_string(val) else {
                    return val.clone();
                };
                let trimmed = s.trim();
                if let Ok(ip) = trimmed.parse::<std::net::Ipv4Addr>() {
                    JsonValue::String(ip.to_string())
                } else {
                    JsonValue::String(trimmed.to_string())
                }
            }
            CustomColType::IPv6 => {
                let JsonValue::String(s) = coerce_to_string(val) else {
                    return val.clone();
                };
                let trimmed = s.trim();
                if let Ok(ip) = trimmed.parse::<std::net::Ipv6Addr>() {
                    JsonValue::String(ip.to_string())
                } else {
                    JsonValue::String(trimmed.to_string())
                }
            }
            CustomColType::Enum8(entries) => coerce_enum_i8(val, entries),
            CustomColType::Enum16(entries) => coerce_enum_i16(val, entries),
            CustomColType::Int8 => coerce_signed_clamped(val, i8::MIN as i64, i8::MAX as i64),
            CustomColType::Int16 => coerce_signed_clamped(val, i16::MIN as i64, i16::MAX as i64),
            CustomColType::Int32 => coerce_signed_clamped(val, i32::MIN as i64, i32::MAX as i64),
            CustomColType::Int64
            | CustomColType::Date
            | CustomColType::Date32
            | CustomColType::DateTime(_)
            | CustomColType::DateTime64(_)
            | CustomColType::DateTime64Tz(_, _) => coerce_i64_or_preserve(val),
            CustomColType::Int128 => match val {
                JsonValue::Int(i) => JsonValue::Int(*i),
                JsonValue::Bool(b) => JsonValue::Int(if *b { 1 } else { 0 }),
                JsonValue::Float(f) if f.is_finite() => {
                    let v = *f as i128;
                    if let Ok(i) = i64::try_from(v) {
                        JsonValue::Int(i)
                    } else {
                        JsonValue::String(v.to_string())
                    }
                }
                JsonValue::String(s) => {
                    if let Ok(v) = s.trim().parse::<i128>() {
                        if let Ok(i) = i64::try_from(v) {
                            JsonValue::Int(i)
                        } else {
                            JsonValue::String(v.to_string())
                        }
                    } else {
                        val.clone()
                    }
                }
                other => other.clone(),
            },
            CustomColType::UInt8 => coerce_unsigned_clamped(val, u8::MAX as i64),
            CustomColType::UInt16 => coerce_unsigned_clamped(val, u16::MAX as i64),
            CustomColType::UInt32 => coerce_unsigned_clamped(val, u32::MAX as i64),
            CustomColType::UInt64 => match val {
                JsonValue::Int(i) => JsonValue::Int((*i).max(0)),
                JsonValue::Bool(b) => JsonValue::Int(if *b { 1 } else { 0 }),
                JsonValue::Float(f) if f.is_finite() => JsonValue::Int((*f).max(0.0) as i64),
                JsonValue::String(s) => {
                    if let Ok(u) = s.trim().parse::<u64>() {
                        if u <= i64::MAX as u64 {
                            JsonValue::Int(u as i64)
                        } else {
                            JsonValue::String(u.to_string())
                        }
                    } else {
                        val.clone()
                    }
                }
                other => other.clone(),
            },
            CustomColType::UInt128 => match val {
                JsonValue::Int(i) => JsonValue::Int((*i).max(0)),
                JsonValue::Bool(b) => JsonValue::Int(if *b { 1 } else { 0 }),
                JsonValue::Float(f) if f.is_finite() => {
                    let v = (*f).max(0.0) as u128;
                    if v <= i64::MAX as u128 {
                        JsonValue::Int(v as i64)
                    } else {
                        JsonValue::String(v.to_string())
                    }
                }
                JsonValue::String(s) => {
                    if let Ok(v) = s.trim().parse::<u128>() {
                        if v <= i64::MAX as u128 {
                            JsonValue::Int(v as i64)
                        } else {
                            JsonValue::String(v.to_string())
                        }
                    } else {
                        val.clone()
                    }
                }
                other => other.clone(),
            },
            CustomColType::Float32 => match coerce_f64(val) {
                JsonValue::Float(f) => JsonValue::Float((f as f32) as f64),
                other => other,
            },
            CustomColType::Float64 => coerce_f64(val),
            CustomColType::Decimal { scale, .. } => match coerce_f64(val) {
                JsonValue::Float(f) if f.is_finite() => {
                    if *scale <= 12 {
                        let factor = 10f64.powi(*scale as i32);
                        let rounded = (f * factor).round() / factor;
                        JsonValue::Float(if rounded.is_finite() { rounded } else { f })
                    } else {
                        JsonValue::Float(f)
                    }
                }
                other => other,
            },
            CustomColType::Bool => match val {
                JsonValue::Bool(b) => JsonValue::Bool(*b),
                JsonValue::Int(i) => JsonValue::Bool(*i != 0),
                JsonValue::Float(f) => JsonValue::Bool(*f != 0.0 && f.is_finite()),
                JsonValue::String(s) => {
                    let t = s.trim();
                    JsonValue::Bool(t == "1" || t.eq_ignore_ascii_case("true"))
                }
                other => other.clone(),
            },
            CustomColType::Array(inner) => match val {
                JsonValue::Array(items) => {
                    JsonValue::Array(items.iter().map(|i| inner.coerce_value(i)).collect())
                }
                other => other.clone(),
            },
            CustomColType::Tuple(elem_types) => match val {
                JsonValue::Array(items) => JsonValue::Array(
                    items
                        .iter()
                        .enumerate()
                        .map(|(idx, item)| match elem_types.get(idx) {
                            Some(ty) => ty.coerce_value(item),
                            None => item.clone(),
                        })
                        .collect(),
                ),
                other => other.clone(),
            },
            CustomColType::Map(_, vty) => match val {
                JsonValue::Object(map) => JsonValue::Object(
                    map.iter()
                        .map(|(k, v)| (k.clone(), vty.coerce_value(v)))
                        .collect(),
                ),
                other => other.clone(),
            },
            CustomColType::Vector(_) => match val {
                JsonValue::Array(items) => JsonValue::Array(
                    items.iter().map(coerce_f64).collect(),
                ),
                JsonValue::String(s) => {
                    let trimmed = s.trim();
                    if trimmed.starts_with('[')
                        && trimmed.ends_with(']')
                        && let Ok(JsonValue::Array(items)) = json::parse(trimmed)
                    {
                        return JsonValue::Array(items.iter().map(coerce_f64).collect());
                    }
                    val.clone()
                }
                other => other.clone(),
            },
        }
    }
}

fn escape_sql_single_quote(s: &str) -> String {
    s.replace('\'', "''")
}

fn unquote_ch_literal(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('\'') && trimmed.ends_with('\''))
            || (trimmed.starts_with('"') && trimmed.ends_with('"')))
    {
        let inner = &trimmed[1..trimmed.len() - 1];
        inner.replace("''", "'").replace("\\'", "'")
    } else {
        trimmed.to_string()
    }
}

fn parse_decimal_scale(raw: &str, precision: u8, full: &str) -> Result<u8> {
    let scale = raw
        .trim()
        .parse::<u8>()
        .map_err(|_| DbError::InvalidArgument(format!("invalid Decimal scale: '{full}'")))?;
    if scale > precision {
        return Err(DbError::InvalidArgument(format!(
            "Decimal scale {scale} exceeds precision {precision}: '{full}'"
        )));
    }
    Ok(scale)
}

fn parse_enum_pairs(inner: &str, full: &str) -> Result<Vec<(String, i64)>> {
    let parts = split_top_level_comma(inner);
    if parts.is_empty() || (parts.len() == 1 && parts[0].is_empty()) {
        return Err(DbError::InvalidArgument(format!(
            "Enum type requires at least one entry: '{full}'"
        )));
    }
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        let eq_pos = find_unquoted_eq(part).ok_or_else(|| {
            DbError::InvalidArgument(format!("invalid Enum entry '{part}' in '{full}'"))
        })?;
        let raw_name = part[..eq_pos].trim();
        let raw_val = part[eq_pos + 1..].trim();
        let name = unquote_ch_literal(raw_name);
        let code = raw_val.parse::<i64>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid Enum numeric value '{raw_val}' in '{full}'"))
        })?;
        out.push((name, code));
    }
    Ok(out)
}

fn find_unquoted_eq(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && in_single && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if b == b'\'' {
            if in_single && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                i += 2;
                continue;
            }
            in_single = !in_single;
        } else if b == b'=' && !in_single {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn parse_enum8_entries(inner: &str, full: &str) -> Result<Vec<(String, i8)>> {
    let pairs = parse_enum_pairs(inner, full)?;
    if pairs.len() > 256 {
        return Err(DbError::InvalidArgument(format!(
            "Enum8 exceeds 256 variants: '{full}'"
        )));
    }
    let mut out = Vec::with_capacity(pairs.len());
    for (name, code) in pairs {
        let v = i8::try_from(code).map_err(|_| {
            DbError::InvalidArgument(format!("Enum8 value {code} out of i8 range: '{full}'"))
        })?;
        out.push((name, v));
    }
    Ok(out)
}

fn parse_enum16_entries(inner: &str, full: &str) -> Result<Vec<(String, i16)>> {
    let pairs = parse_enum_pairs(inner, full)?;
    if pairs.len() > 65_536 {
        return Err(DbError::InvalidArgument(format!(
            "Enum16 exceeds 65536 variants: '{full}'"
        )));
    }
    let mut out = Vec::with_capacity(pairs.len());
    for (name, code) in pairs {
        let v = i16::try_from(code).map_err(|_| {
            DbError::InvalidArgument(format!("Enum16 value {code} out of i16 range: '{full}'"))
        })?;
        out.push((name, v));
    }
    Ok(out)
}

fn coerce_to_string(val: &JsonValue) -> JsonValue {
    match val {
        JsonValue::String(s) => JsonValue::String(s.clone()),
        JsonValue::Int(i) => JsonValue::String(i.to_string()),
        JsonValue::Bool(b) => JsonValue::String(b.to_string()),
        JsonValue::Float(f) => JsonValue::String(format!("{f}")),
        other => JsonValue::String(other.to_canonical_string()),
    }
}

fn coerce_i64_or_preserve(val: &JsonValue) -> JsonValue {
    match val {
        JsonValue::Int(i) => JsonValue::Int(*i),
        JsonValue::Bool(b) => JsonValue::Int(if *b { 1 } else { 0 }),
        JsonValue::Float(f) if f.is_finite() => JsonValue::Int(*f as i64),
        JsonValue::String(s) => {
            if let Ok(i) = s.trim().parse::<i64>() {
                JsonValue::Int(i)
            } else if let Ok(f) = s.trim().parse::<f64>()
                && f.is_finite()
                && f.fract() == 0.0
            {
                JsonValue::Int(f as i64)
            } else {
                val.clone()
            }
        }
        other => other.clone(),
    }
}

fn coerce_signed_clamped(val: &JsonValue, min: i64, max: i64) -> JsonValue {
    match coerce_i64_or_preserve(val) {
        JsonValue::Int(i) => JsonValue::Int(i.clamp(min, max)),
        other => other,
    }
}

fn coerce_unsigned_clamped(val: &JsonValue, max: i64) -> JsonValue {
    match coerce_i64_or_preserve(val) {
        JsonValue::Int(i) => JsonValue::Int(i.clamp(0, max)),
        other => other,
    }
}

fn coerce_f64(val: &JsonValue) -> JsonValue {
    match val {
        JsonValue::Float(f) => JsonValue::Float(*f),
        JsonValue::Int(i) => JsonValue::Float(*i as f64),
        JsonValue::Bool(b) => JsonValue::Float(if *b { 1.0 } else { 0.0 }),
        JsonValue::String(s) => s
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())
            .map(JsonValue::Float)
            .unwrap_or_else(|| val.clone()),
        other => other.clone(),
    }
}

fn coerce_enum_i8(val: &JsonValue, entries: &[(String, i8)]) -> JsonValue {
    match val {
        JsonValue::Int(i) => {
            if let Some((name, _)) = entries.iter().find(|(_, code)| *code as i64 == *i) {
                JsonValue::String(name.clone())
            } else {
                JsonValue::String(i.to_string())
            }
        }
        JsonValue::String(s) => {
            if let Some((name, _)) = entries.iter().find(|(k, _)| k == s) {
                return JsonValue::String(name.clone());
            }
            if let Ok(code) = s.trim().parse::<i8>()
                && let Some((name, _)) = entries.iter().find(|(_, c)| *c == code)
            {
                return JsonValue::String(name.clone());
            }
            JsonValue::String(s.clone())
        }
        other => coerce_to_string(other),
    }
}

fn coerce_enum_i16(val: &JsonValue, entries: &[(String, i16)]) -> JsonValue {
    match val {
        JsonValue::Int(i) => {
            if let Some((name, _)) = entries.iter().find(|(_, code)| *code as i64 == *i) {
                JsonValue::String(name.clone())
            } else {
                JsonValue::String(i.to_string())
            }
        }
        JsonValue::String(s) => {
            if let Some((name, _)) = entries.iter().find(|(k, _)| k == s) {
                return JsonValue::String(name.clone());
            }
            if let Ok(code) = s.trim().parse::<i16>()
                && let Some((name, _)) = entries.iter().find(|(_, c)| *c == code)
            {
                return JsonValue::String(name.clone());
            }
            JsonValue::String(s.clone())
        }
        other => coerce_to_string(other),
    }
}

fn strip_wrapper<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() + 2 {
        return None;
    }
    let head = s.get(..prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix) {
        return None;
    }
    let rest = s.get(prefix.len()..)?.trim();
    if rest.starts_with('(') && rest.ends_with(')') {
        // Ensure the opening '(' matches the very last ')' and not an earlier ')'
        let mut depth = 0usize;
        let mut in_quote = false;
        let bytes = rest.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\\' && in_quote && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                if in_quote && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_quote = !in_quote;
            } else if !in_quote {
                if b == b'(' {
                    depth += 1;
                } else if b == b')' {
                    depth -= 1;
                    if depth == 0 && i != bytes.len() - 1 {
                        return None;
                    }
                }
            }
            i += 1;
        }
        if depth == 0 {
            Some(&rest[1..rest.len() - 1])
        } else {
            None
        }
    } else {
        None
    }
}

fn split_top_level_comma(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut in_quote = false;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && in_quote && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        match b {
            b'\'' => {
                if in_quote && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_quote = !in_quote;
            }
            b'(' if !in_quote => depth += 1,
            b')' if !in_quote => depth = depth.saturating_sub(1),
            b',' if !in_quote && depth == 0 => {
                parts.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(s[start..].trim());
    parts
}

/// Evaluate a dynamic per-row `DEFAULT` expression (such as `now()`, `now64(6)`,
/// `toUnixTimestamp64Nano(now64(9, 'UTC'))`, `generateUUIDv4()`, or literal).
pub fn eval_default_expr(expr: &str) -> JsonValue {
    let trimmed = expr.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return JsonValue::Null;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "now()" || lower.starts_with("now(") {
        return JsonValue::Int((now_unix_nanos() / 1_000_000_000) as i64);
    }
    if lower.contains("tounixtimestamp64nano") {
        return JsonValue::Int(now_unix_nanos() as i64);
    }
    if lower.contains("tounixtimestamp64micro") {
        return JsonValue::Int((now_unix_nanos() / 1_000) as i64);
    }
    if lower.contains("tounixtimestamp64milli") {
        return JsonValue::Int((now_unix_nanos() / 1_000_000) as i64);
    }
    if let Some(inner) = strip_wrapper(trimmed, "now64") {
        let precision = split_top_level_comma(inner)
            .first()
            .and_then(|p| p.trim().parse::<u8>().ok())
            .unwrap_or(9)
            .min(9);
        let ns = now_unix_nanos();
        let divisor = 10u64.pow((9 - precision) as u32);
        return JsonValue::Int((ns / divisor) as i64);
    }
    if lower == "now64()" {
        return JsonValue::Int(now_unix_nanos() as i64);
    }
    if lower == "generateuuidv4()" {
        let hex = TraceId::new_random().to_hex();
        return JsonValue::String(format!(
            "{}-{}-{}-{}-{}",
            &hex[0..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..32]
        ));
    }
    if trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2 {
        return JsonValue::String(trimmed[1..trimmed.len() - 1].replace("''", "'"));
    }
    if trimmed.eq_ignore_ascii_case("true") {
        return JsonValue::Bool(true);
    }
    if trimmed.eq_ignore_ascii_case("false") {
        return JsonValue::Bool(false);
    }
    if trimmed == "[]" {
        return JsonValue::Array(Vec::new());
    }
    if trimmed == "{}" {
        return JsonValue::Object(BTreeMap::new());
    }
    if let Ok(i) = trimmed.parse::<i64>() {
        return JsonValue::Int(i);
    }
    if let Ok(f) = trimmed.parse::<f64>()
        && f.is_finite()
    {
        return JsonValue::Float(f);
    }
    JsonValue::String(trimmed.to_string())
}

/// Column insertion position for [`CustomTableStore::add_column`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddColumnPosition {
    Last,
    First,
    After(String),
}

/// Min/max zone map range persisted per column in each `.ctseg` segment directory.
#[derive(Debug, Clone, PartialEq)]
pub enum ZoneMapRange {
    Int { min: i64, max: i64 },
    UInt { min: u64, max: u64 },
    Float { min: f64, max: f64 },
    Str { min: String, max: String },
}

impl ZoneMapRange {
    fn kind(&self) -> ZoneMapKind {
        match self {
            ZoneMapRange::Int { .. } => ZoneMapKind::Int,
            ZoneMapRange::UInt { .. } => ZoneMapKind::UInt,
            ZoneMapRange::Float { .. } => ZoneMapKind::Float,
            ZoneMapRange::Str { .. } => ZoneMapKind::Str,
        }
    }

    fn may_match(&self, pred: &CustomScanPredicate, col_type: &CustomColType) -> bool {
        if let Some(ref raw_eq) = pred.eq {
            let eq = col_type.coerce_value(raw_eq);
            if !matches!(eq, JsonValue::Null) {
                let ok = match self {
                    ZoneMapRange::Int { min, max } => eq.as_i64().is_none_or(|v| v >= *min && v <= *max),
                    ZoneMapRange::UInt { min, max } => eq.as_u64().is_none_or(|v| v >= *min && v <= *max),
                    ZoneMapRange::Float { min, max } => eq
                        .as_f64()
                        .filter(|f| f.is_finite())
                        .is_none_or(|v| v >= *min && v <= *max),
                    ZoneMapRange::Str { min, max } => {
                        eq.as_str().is_none_or(|v| v >= min.as_str() && v <= max.as_str())
                    }
                };
                if !ok {
                    return false;
                }
            }
        }
        if let Some(ref raw_min) = pred.min_incl {
            let lo = col_type.coerce_value(raw_min);
            if !matches!(lo, JsonValue::Null) {
                let ok = match self {
                    ZoneMapRange::Int { max, .. } => lo.as_i64().is_none_or(|v| *max >= v),
                    ZoneMapRange::UInt { max, .. } => lo.as_u64().is_none_or(|v| *max >= v),
                    ZoneMapRange::Float { max, .. } => lo
                        .as_f64()
                        .filter(|f| f.is_finite())
                        .is_none_or(|v| *max >= v),
                    ZoneMapRange::Str { max, .. } => lo.as_str().is_none_or(|v| max.as_str() >= v),
                };
                if !ok {
                    return false;
                }
            }
        }
        if let Some(ref raw_max) = pred.max_incl {
            let hi = col_type.coerce_value(raw_max);
            if !matches!(hi, JsonValue::Null) {
                let ok = match self {
                    ZoneMapRange::Int { min, .. } => hi.as_i64().is_none_or(|v| *min <= v),
                    ZoneMapRange::UInt { min, .. } => hi.as_u64().is_none_or(|v| *min <= v),
                    ZoneMapRange::Float { min, .. } => hi
                        .as_f64()
                        .filter(|f| f.is_finite())
                        .is_none_or(|v| *min <= v),
                    ZoneMapRange::Str { min, .. } => hi.as_str().is_none_or(|v| min.as_str() <= v),
                };
                if !ok {
                    return false;
                }
            }
        }
        true
    }
}

/// Pushdown scan predicate for zone-map pruned `.ctseg` scans.
#[derive(Debug, Clone, PartialEq)]
pub struct CustomScanPredicate {
    pub col: String,
    pub min_incl: Option<JsonValue>,
    pub max_incl: Option<JsonValue>,
    pub eq: Option<JsonValue>,
}

impl CustomScanPredicate {
    pub fn eq(col: impl Into<String>, value: JsonValue) -> Self {
        Self {
            col: col.into(),
            min_incl: None,
            max_incl: None,
            eq: Some(value),
        }
    }

    pub fn range(
        col: impl Into<String>,
        min_incl: Option<JsonValue>,
        max_incl: Option<JsonValue>,
    ) -> Self {
        Self {
            col: col.into(),
            min_incl,
            max_incl,
            eq: None,
        }
    }

    fn requires_non_null(&self) -> bool {
        self.eq.as_ref().is_some_and(|v| !matches!(v, JsonValue::Null))
            || self
                .min_incl
                .as_ref()
                .is_some_and(|v| !matches!(v, JsonValue::Null))
            || self
                .max_incl
                .as_ref()
                .is_some_and(|v| !matches!(v, JsonValue::Null))
    }
}

/// Disk-storage & zone-map pruning telemetry returned by
/// [`CustomTableStore::table_disk_stats`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomTableDiskStats {
    pub table: String,
    pub segment_count: usize,
    pub disk_bytes: u64,
    pub disk_rows: u64,
    pub memtable_rows: usize,
    pub schema_version: u64,
    pub flushed_through_seq: u64,
    pub last_scan_segments_total: u64,
    pub last_scan_segments_pruned: u64,
    pub total_segments_pruned: u64,
}

/// Secondary skipping index definition persisted on a [`CustomTableSchema`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomIndexDef {
    pub name: String,
    pub expr: String,
    pub index_type: String,
    pub granularity: u32,
}

impl CustomIndexDef {
    pub fn new(
        name: impl Into<String>,
        expr: impl Into<String>,
        index_type: impl Into<String>,
        granularity: u32,
    ) -> Self {
        Self {
            name: name.into(),
            expr: expr.into(),
            index_type: index_type.into(),
            granularity: granularity.max(1),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("expr".into(), JsonValue::String(self.expr.clone()));
        m.insert(
            "index_type".into(),
            JsonValue::String(self.index_type.clone()),
        );
        m.insert(
            "granularity".into(),
            JsonValue::Int(self.granularity as i64),
        );
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("custom index missing name".into()))?
            .to_string();
        let expr = v
            .get("expr")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let index_type = v
            .get("index_type")
            .and_then(|x| x.as_str())
            .unwrap_or("minmax")
            .to_string();
        let granularity = v
            .get("granularity")
            .and_then(|x| x.as_u64())
            .unwrap_or(1)
            .max(1) as u32;
        Ok(Self {
            name,
            expr,
            index_type,
            granularity,
        })
    }
}

/// ClickHouse `PROJECTION` metadata definition persisted on a [`CustomTableSchema`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomProjectionDef {
    pub name: String,
    pub query: String,
}

impl CustomProjectionDef {
    pub fn new(name: impl Into<String>, query: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            query: query.into(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("query".into(), JsonValue::String(self.query.clone()));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("custom projection missing name".into()))?
            .to_string();
        let query = v
            .get("query")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        Ok(Self { name, query })
    }
}

/// Integrity verification report for a single storage part (`.ctseg`, `.wal`,
/// `manifest.json`, `.tseg`, `.tidx`, `.tdv`) returned by `CHECK TABLE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableCheckPartReport {
    pub part_name: String,
    pub passed: bool,
    pub rows: u64,
    pub bytes: u64,
    pub message: String,
}

/// Physical part metadata powering `system.parts` and [`CustomTableStore::list_parts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomPartInfo {
    pub database: String,
    pub table: String,
    pub name: String,
    pub active: bool,
    pub rows: u64,
    pub bytes_on_disk: u64,
    pub compression_codec: String,
    pub schema_version: u64,
}

/// Column definition inside a [`CustomTableSchema`].
#[derive(Debug, Clone, PartialEq)]
pub struct CustomColDef {
    pub name: String,
    pub col_type: CustomColType,
    pub default_value: Option<JsonValue>,
    /// Optional dynamic ClickHouse `DEFAULT` expression evaluated per-row on `INSERT`
    /// or schema-on-read backfill (e.g. `now()`, `now64(6, 'UTC')`,
    /// `toUnixTimestamp64Nano(now64(9, 'UTC'))`).
    pub default_expr: Option<String>,
    /// Stable monotonic column identifier (auto-assigned by [`CustomTableSchema`]
    /// starting at `1`; `0` means unassigned). Preserved across `RENAME COLUMN`
    /// and `MODIFY COLUMN` so historical `.ctseg` files need zero rewrites.
    pub col_id: u32,
    /// Optional ClickHouse `CODEC(...)` specification (e.g. `"ZSTD(1)"`, `"Delta, ZSTD(3)"`).
    pub codec: Option<String>,
    /// Optional ClickHouse column `COMMENT '...'`.
    pub comment: Option<String>,
    /// Optional ClickHouse `MATERIALIZED <expr>` expression.
    pub materialized_expr: Option<String>,
    /// Optional ClickHouse `ALIAS <expr>` expression.
    pub alias_expr: Option<String>,
}

impl CustomColDef {
    pub fn new(name: impl Into<String>, col_type: CustomColType) -> Self {
        Self {
            name: name.into(),
            col_type,
            default_value: None,
            default_expr: None,
            col_id: 0,
            codec: None,
            comment: None,
            materialized_expr: None,
            alias_expr: None,
        }
    }

    pub fn with_default(mut self, default_value: JsonValue) -> Self {
        self.default_value = Some(default_value);
        self
    }

    pub fn with_default_expr(mut self, expr: impl Into<String>) -> Self {
        self.default_expr = Some(expr.into());
        self
    }

    pub fn with_col_id(mut self, col_id: u32) -> Self {
        self.col_id = col_id;
        self
    }

    pub fn with_codec(mut self, codec: impl Into<String>) -> Self {
        let s = codec.into();
        self.codec = if s.trim().is_empty() { None } else { Some(s) };
        self
    }

    pub fn with_comment(mut self, comment: impl Into<String>) -> Self {
        let s = comment.into();
        self.comment = if s.is_empty() { None } else { Some(s) };
        self
    }

    pub fn with_materialized_expr(mut self, expr: impl Into<String>) -> Self {
        let s = expr.into();
        self.materialized_expr = if s.trim().is_empty() { None } else { Some(s) };
        self
    }

    pub fn with_alias_expr(mut self, expr: impl Into<String>) -> Self {
        let s = expr.into();
        self.alias_expr = if s.trim().is_empty() { None } else { Some(s) };
        self
    }

    fn materialize_default(&self) -> JsonValue {
        if let Some(ref expr) = self.default_expr {
            self.col_type.coerce_value(&eval_default_expr(expr))
        } else if let Some(ref def) = self.default_value {
            self.col_type.coerce_value(def)
        } else {
            JsonValue::Null
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert(
            "type".into(),
            JsonValue::String(self.col_type.to_ch_type_str()),
        );
        m.insert("col_id".into(), JsonValue::Int(self.col_id as i64));
        if let Some(ref d) = self.default_value {
            m.insert("default".into(), d.clone());
        }
        if let Some(ref expr) = self.default_expr {
            m.insert("default_expr".into(), JsonValue::String(expr.clone()));
        }
        if let Some(ref codec) = self.codec {
            m.insert("codec".into(), JsonValue::String(codec.clone()));
        }
        if let Some(ref comment) = self.comment {
            m.insert("comment".into(), JsonValue::String(comment.clone()));
        }
        if let Some(ref mat) = self.materialized_expr {
            m.insert("materialized_expr".into(), JsonValue::String(mat.clone()));
        }
        if let Some(ref alias) = self.alias_expr {
            m.insert("alias_expr".into(), JsonValue::String(alias.clone()));
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("custom column missing name".into()))?
            .to_string();
        let type_str = v
            .get("type")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("custom column missing type".into()))?;
        let col_type = CustomColType::parse_ch_type(type_str)?;
        let default_value = v.get("default").cloned();
        let default_expr = v
            .get("default_expr")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let col_id = v.get("col_id").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
        let codec = v
            .get("codec")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let comment = v
            .get("comment")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let materialized_expr = v
            .get("materialized_expr")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let alias_expr = v
            .get("alias_expr")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        Ok(Self {
            name,
            col_type,
            default_value,
            default_expr,
            col_id,
            codec,
            comment,
            materialized_expr,
            alias_expr,
        })
    }
}

/// ClickHouse table engine configuration for user-defined custom tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustomTableEngine {
    MergeTree,
    ReplacingMergeTree {
        version_col: Option<String>,
        is_deleted_col: Option<String>,
    },
    AggregatingMergeTree,
    SummingMergeTree {
        cols: Vec<String>,
    },
    CollapsingMergeTree {
        sign_col: String,
    },
    VersionedCollapsingMergeTree {
        sign_col: String,
        version_col: String,
    },
}

impl CustomTableEngine {
    pub fn engine_name(&self) -> &'static str {
        match self {
            CustomTableEngine::MergeTree => "MergeTree",
            CustomTableEngine::ReplacingMergeTree { .. } => "ReplacingMergeTree",
            CustomTableEngine::AggregatingMergeTree => "AggregatingMergeTree",
            CustomTableEngine::SummingMergeTree { .. } => "SummingMergeTree",
            CustomTableEngine::CollapsingMergeTree { .. } => "CollapsingMergeTree",
            CustomTableEngine::VersionedCollapsingMergeTree { .. } => {
                "VersionedCollapsingMergeTree"
            }
        }
    }

    /// Canonical ClickHouse DDL engine clause (e.g. `ReplacingMergeTree(_version, is_deleted)`).
    pub fn to_ddl_str(&self) -> String {
        match self {
            CustomTableEngine::MergeTree => "MergeTree()".to_string(),
            CustomTableEngine::ReplacingMergeTree {
                version_col,
                is_deleted_col,
            } => match (version_col, is_deleted_col) {
                (Some(v), Some(d)) => format!("ReplacingMergeTree({v}, {d})"),
                (Some(v), None) => format!("ReplacingMergeTree({v})"),
                (None, _) => "ReplacingMergeTree()".to_string(),
            },
            CustomTableEngine::AggregatingMergeTree => "AggregatingMergeTree()".to_string(),
            CustomTableEngine::SummingMergeTree { cols } => {
                if cols.is_empty() {
                    "SummingMergeTree()".to_string()
                } else {
                    format!("SummingMergeTree(({}))", cols.join(", "))
                }
            }
            CustomTableEngine::CollapsingMergeTree { sign_col } => {
                format!("CollapsingMergeTree({sign_col})")
            }
            CustomTableEngine::VersionedCollapsingMergeTree {
                sign_col,
                version_col,
            } => format!("VersionedCollapsingMergeTree({sign_col}, {version_col})"),
        }
    }

    /// Returns `true` if this engine performs merge/deduplication on `FINAL` / `OPTIMIZE`.
    pub fn has_final_merge_semantics(&self) -> bool {
        matches!(
            self,
            CustomTableEngine::ReplacingMergeTree { .. }
                | CustomTableEngine::SummingMergeTree { .. }
                | CustomTableEngine::CollapsingMergeTree { .. }
                | CustomTableEngine::VersionedCollapsingMergeTree { .. }
        )
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "kind".into(),
            JsonValue::String(self.engine_name().to_string()),
        );
        match self {
            CustomTableEngine::ReplacingMergeTree {
                version_col,
                is_deleted_col,
            } => {
                if let Some(vc) = version_col {
                    m.insert("version_col".into(), JsonValue::String(vc.clone()));
                }
                if let Some(dc) = is_deleted_col {
                    m.insert("is_deleted_col".into(), JsonValue::String(dc.clone()));
                }
            }
            CustomTableEngine::SummingMergeTree { cols } => {
                if !cols.is_empty() {
                    m.insert(
                        "cols".into(),
                        JsonValue::Array(
                            cols.iter().map(|c| JsonValue::String(c.clone())).collect(),
                        ),
                    );
                }
            }
            CustomTableEngine::CollapsingMergeTree { sign_col } => {
                m.insert("sign_col".into(), JsonValue::String(sign_col.clone()));
            }
            CustomTableEngine::VersionedCollapsingMergeTree {
                sign_col,
                version_col,
            } => {
                m.insert("sign_col".into(), JsonValue::String(sign_col.clone()));
                m.insert("version_col".into(), JsonValue::String(version_col.clone()));
            }
            CustomTableEngine::MergeTree | CustomTableEngine::AggregatingMergeTree => {}
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let kind = v
            .get("kind")
            .and_then(|x| x.as_str())
            .unwrap_or("MergeTree");
        match kind {
            "MergeTree" => Ok(CustomTableEngine::MergeTree),
            "ReplacingMergeTree" => Ok(CustomTableEngine::ReplacingMergeTree {
                version_col: v
                    .get("version_col")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string()),
                is_deleted_col: v
                    .get("is_deleted_col")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string()),
            }),
            "AggregatingMergeTree" => Ok(CustomTableEngine::AggregatingMergeTree),
            "SummingMergeTree" => {
                let cols = v
                    .get("cols")
                    .and_then(|x| x.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|item| item.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(CustomTableEngine::SummingMergeTree { cols })
            }
            "CollapsingMergeTree" => {
                let sign_col = v
                    .get("sign_col")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("sign")
                    .to_string();
                Ok(CustomTableEngine::CollapsingMergeTree { sign_col })
            }
            "VersionedCollapsingMergeTree" => {
                let sign_col = v
                    .get("sign_col")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("sign")
                    .to_string();
                let version_col = v
                    .get("version_col")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("version")
                    .to_string();
                Ok(CustomTableEngine::VersionedCollapsingMergeTree {
                    sign_col,
                    version_col,
                })
            }
            other => Err(DbError::InvalidArgument(format!(
                "unknown custom table engine '{other}'"
            ))),
        }
    }
}

/// Complete persisted schema for a user-defined ClickHouse table.
#[derive(Debug, Clone, PartialEq)]
pub struct CustomTableSchema {
    pub name: String,
    pub columns: Vec<CustomColDef>,
    pub engine: CustomTableEngine,
    pub order_by: Vec<String>,
    pub created_ns: u64,
    /// Owning RBAC role (`None` for admin/unscoped tables).
    pub owner_role: Option<String>,
    /// Optional tenant/project scope bound at creation time.
    pub tenant_scope: Option<String>,
    /// Monotonic schema evolution version (starts at 1, increments on every ALTER).
    pub schema_version: u64,
    /// Next monotonic `col_id` to assign to newly added columns.
    pub next_col_id: u32,
    /// Historical `col_id`s removed via `DROP COLUMN` (hidden on read, physically
    /// reclaimed on `compact_table`).
    pub dropped_col_ids: Vec<u32>,
    /// Per-`col_id` `write_seq` cutoffs recorded by `CLEAR COLUMN`: rows with
    /// `write_seq < cleared_seq` read as default/null.
    pub col_cleared_before_seq: BTreeMap<u32, u64>,
    /// When `true` (default), undeclared top-level keys on `insert_rows` are
    /// preserved in the row & stored in `EXTRA_COL_ID` in `.ctseg`, and can be
    /// promoted into typed columns via `ADD COLUMN`.
    pub allow_extra_columns: bool,
    /// Logical ClickHouse database name (default `"default"`).
    pub database: String,
    /// Optional ClickHouse `PARTITION BY <expr>` expression.
    pub partition_by: Option<String>,
    /// Optional explicit ClickHouse `PRIMARY KEY (...)` columns.
    pub primary_key: Vec<String>,
    /// Optional ClickHouse `TTL <expr>` policy.
    pub ttl: Option<String>,
    /// Persisted ClickHouse `SETTINGS k = v, ...` table settings.
    pub settings: BTreeMap<String, String>,
    /// Optional ClickHouse table `COMMENT '...'`.
    pub comment: Option<String>,
    /// Persisted ClickHouse skipping `INDEX` definitions.
    pub indexes: Vec<CustomIndexDef>,
    /// Persisted ClickHouse `PROJECTION` definitions.
    pub projections: Vec<CustomProjectionDef>,
}

impl CustomTableSchema {
    pub fn new(
        name: impl Into<String>,
        columns: Vec<CustomColDef>,
        engine: CustomTableEngine,
        order_by: Vec<String>,
    ) -> Self {
        let mut schema = Self {
            name: name.into(),
            columns,
            engine,
            order_by,
            created_ns: now_unix_nanos(),
            owner_role: None,
            tenant_scope: None,
            schema_version: 1,
            next_col_id: 1,
            dropped_col_ids: Vec::new(),
            col_cleared_before_seq: BTreeMap::new(),
            allow_extra_columns: true,
            database: "default".to_string(),
            partition_by: None,
            primary_key: Vec::new(),
            ttl: None,
            settings: BTreeMap::new(),
            comment: None,
            indexes: Vec::new(),
            projections: Vec::new(),
        };
        schema.ensure_col_ids();
        schema
    }

    pub fn with_owner_role(mut self, owner_role: Option<String>) -> Self {
        self.owner_role = owner_role.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn with_tenant_scope(mut self, tenant_scope: Option<String>) -> Self {
        self.tenant_scope = tenant_scope.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn with_allow_extra_columns(mut self, allow: bool) -> Self {
        self.allow_extra_columns = allow;
        self
    }

    pub fn with_database(mut self, database: impl Into<String>) -> Self {
        let db = database.into();
        if !db.trim().is_empty() {
            self.database = db;
        }
        self
    }

    pub fn with_partition_by(mut self, partition_by: Option<String>) -> Self {
        self.partition_by = partition_by.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn with_primary_key(mut self, primary_key: Vec<String>) -> Self {
        self.primary_key = primary_key;
        self
    }

    pub fn with_ttl(mut self, ttl: Option<String>) -> Self {
        self.ttl = ttl.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn with_settings(mut self, settings: BTreeMap<String, String>) -> Self {
        self.settings = settings;
        self
    }

    pub fn with_comment(mut self, comment: Option<String>) -> Self {
        self.comment = comment.filter(|s| !s.is_empty());
        self
    }

    pub fn with_indexes(mut self, indexes: Vec<CustomIndexDef>) -> Self {
        self.indexes = indexes;
        self
    }

    pub fn with_projections(mut self, projections: Vec<CustomProjectionDef>) -> Self {
        self.projections = projections;
        self
    }

    /// Assign stable monotonic `col_id`s to any column with `col_id == 0` and
    /// ensure `next_col_id` is strictly greater than all active/dropped IDs.
    pub fn ensure_col_ids(&mut self) {
        let mut max_id = self.next_col_id.saturating_sub(1);
        for c in &self.columns {
            if c.col_id > max_id && c.col_id < WRITE_SEQ_COL_ID {
                max_id = c.col_id;
            }
        }
        for &id in &self.dropped_col_ids {
            if id > max_id && id < WRITE_SEQ_COL_ID {
                max_id = id;
            }
        }
        for &id in self.col_cleared_before_seq.keys() {
            if id > max_id && id < WRITE_SEQ_COL_ID {
                max_id = id;
            }
        }
        let mut next = max_id.saturating_add(1).max(1);
        let mut used: HashSet<u32> = HashSet::new();
        for c in &mut self.columns {
            if c.col_id == 0 || c.col_id >= WRITE_SEQ_COL_ID || !used.insert(c.col_id) {
                while used.contains(&next) {
                    next = next.saturating_add(1);
                }
                c.col_id = next;
                used.insert(next);
                next = next.saturating_add(1);
            }
        }
        self.next_col_id = self.next_col_id.max(next);
    }

    /// Enforce multi-tenant owner/admin access check (P0 #6).
    pub fn check_owner_access(
        &self,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        check_owner_access(
            self.owner_role.as_deref(),
            self.tenant_scope.as_deref(),
            caller_role,
            is_admin,
            caller_tenant,
        )
    }

    /// FutureAGI PeerDB CDC `tracer_trace` table preset (`schema.py::CDC_TRACE`).
    pub fn futureagi_tracer_trace() -> Self {
        Self::new(
            "tracer_trace",
            vec![
                CustomColDef::new("id", CustomColType::Uuid),
                CustomColDef::new("project_id", CustomColType::Uuid),
                CustomColDef::new(
                    "project_version_id",
                    CustomColType::Nullable(Box::new(CustomColType::Uuid)),
                ),
                CustomColDef::new(
                    "name",
                    CustomColType::Nullable(Box::new(CustomColType::String)),
                ),
                CustomColDef::new("metadata", CustomColType::String)
                    .with_default(JsonValue::String("{}".into())),
                CustomColDef::new("input", CustomColType::String)
                    .with_default(JsonValue::String("{}".into())),
                CustomColDef::new("output", CustomColType::String)
                    .with_default(JsonValue::String("{}".into())),
                CustomColDef::new("error", CustomColType::String)
                    .with_default(JsonValue::String("{}".into())),
                CustomColDef::new(
                    "session_id",
                    CustomColType::Nullable(Box::new(CustomColType::Uuid)),
                ),
                CustomColDef::new(
                    "external_id",
                    CustomColType::Nullable(Box::new(CustomColType::String)),
                ),
                CustomColDef::new("tags", CustomColType::String)
                    .with_default(JsonValue::String("[]".into())),
                CustomColDef::new(
                    "error_analysis_status",
                    CustomColType::Nullable(Box::new(CustomColType::String)),
                ),
                CustomColDef::new("deleted", CustomColType::UInt64)
                    .with_default(JsonValue::Int(0)),
                CustomColDef::new(
                    "deleted_at",
                    CustomColType::Nullable(Box::new(CustomColType::DateTime64(3))),
                ),
                CustomColDef::new("created_at", CustomColType::DateTime64(3)),
                CustomColDef::new("updated_at", CustomColType::DateTime64(3)),
                CustomColDef::new("_peerdb_synced_at", CustomColType::DateTime64(6)),
                CustomColDef::new("_peerdb_is_deleted", CustomColType::UInt64)
                    .with_default(JsonValue::Int(0)),
                CustomColDef::new("_peerdb_version", CustomColType::Int64)
                    .with_default(JsonValue::Int(0)),
            ],
            CustomTableEngine::ReplacingMergeTree {
                version_col: Some("_peerdb_version".into()),
                is_deleted_col: Some("_peerdb_is_deleted".into()),
            },
            vec!["project_id".into(), "created_at".into(), "id".into()],
        )
    }

    /// FutureAGI CH 25.3 v2 native `traces_v2` table preset (`015_traces_and_trace_dict.sql`).
    /// Named `traces_v2` so it never shadows TrajectDB's built-in `traces` view.
    pub fn futureagi_traces_v2() -> Self {
        Self::new(
            "traces_v2",
            vec![
                CustomColDef::new("id", CustomColType::Uuid),
                CustomColDef::new("project_id", CustomColType::Uuid),
                CustomColDef::new(
                    "project_version_id",
                    CustomColType::Nullable(Box::new(CustomColType::Uuid)),
                ),
                CustomColDef::new(
                    "name",
                    CustomColType::Nullable(Box::new(CustomColType::String)),
                ),
                CustomColDef::new(
                    "session_id",
                    CustomColType::Nullable(Box::new(CustomColType::Uuid)),
                ),
                CustomColDef::new(
                    "external_id",
                    CustomColType::Nullable(Box::new(CustomColType::String)),
                ),
                CustomColDef::new("tags", CustomColType::String)
                    .with_default(JsonValue::String("[]".into())),
                CustomColDef::new("metadata", CustomColType::String)
                    .with_default(JsonValue::String("{}".into())),
                CustomColDef::new("input", CustomColType::String)
                    .with_default(JsonValue::String(String::new())),
                CustomColDef::new("output", CustomColType::String)
                    .with_default(JsonValue::String(String::new())),
                CustomColDef::new("error", CustomColType::String)
                    .with_default(JsonValue::String(String::new())),
                CustomColDef::new(
                    "error_analysis_status",
                    CustomColType::LowCardinality(Box::new(CustomColType::String)),
                )
                .with_default(JsonValue::String("PENDING".into())),
                CustomColDef::new("created_at", CustomColType::DateTime64(6)),
                CustomColDef::new("updated_at", CustomColType::DateTime64(6))
                    .with_default_expr("now64(6, 'UTC')"),
                CustomColDef::new("is_deleted", CustomColType::UInt64)
                    .with_default(JsonValue::Int(0)),
                CustomColDef::new("_version", CustomColType::UInt64)
                    .with_default_expr("toUnixTimestamp64Nano(now64(9, 'UTC'))"),
            ],
            CustomTableEngine::ReplacingMergeTree {
                version_col: Some("_version".into()),
                is_deleted_col: Some("is_deleted".into()),
            },
            vec!["project_id".into(), "id".into()],
        )
    }

    /// FutureAGI PeerDB CDC `trace_session` table preset (`schema.py::CDC_TRACE_SESSION`).
    pub fn futureagi_trace_session() -> Self {
        Self::new(
            "trace_session",
            vec![
                CustomColDef::new("id", CustomColType::Uuid),
                CustomColDef::new("project_id", CustomColType::Uuid),
                CustomColDef::new(
                    "name",
                    CustomColType::Nullable(Box::new(CustomColType::String)),
                ),
                CustomColDef::new("bookmarked", CustomColType::UInt64)
                    .with_default(JsonValue::Int(0)),
                CustomColDef::new("deleted", CustomColType::UInt64)
                    .with_default(JsonValue::Int(0)),
                CustomColDef::new(
                    "deleted_at",
                    CustomColType::Nullable(Box::new(CustomColType::DateTime64(3))),
                ),
                CustomColDef::new("created_at", CustomColType::DateTime64(3)),
                CustomColDef::new("updated_at", CustomColType::DateTime64(3)),
                CustomColDef::new("_peerdb_synced_at", CustomColType::DateTime64(6)),
                CustomColDef::new("_peerdb_is_deleted", CustomColType::UInt64)
                    .with_default(JsonValue::Int(0)),
                CustomColDef::new("_peerdb_version", CustomColType::Int64)
                    .with_default(JsonValue::Int(0)),
            ],
            CustomTableEngine::ReplacingMergeTree {
                version_col: Some("_peerdb_version".into()),
                is_deleted_col: Some("_peerdb_is_deleted".into()),
            },
            vec!["project_id".into(), "created_at".into(), "id".into()],
        )
    }

    /// FutureAGI CH 25.3 v2 native `trace_sessions` table preset (`018_trace_sessions.sql`).
    pub fn futureagi_trace_sessions_v2() -> Self {
        Self::new(
            "trace_sessions",
            vec![
                CustomColDef::new("project_id", CustomColType::Uuid),
                CustomColDef::new("trace_session_id", CustomColType::Uuid),
                CustomColDef::new("external_session_id", CustomColType::String)
                    .with_default(JsonValue::String(String::new())),
                CustomColDef::new("first_seen", CustomColType::DateTime64(6)),
                CustomColDef::new("version", CustomColType::DateTime64(6))
                    .with_default_expr("now64(6, 'UTC')"),
                CustomColDef::new("is_deleted", CustomColType::UInt64)
                    .with_default(JsonValue::Int(0)),
            ],
            CustomTableEngine::ReplacingMergeTree {
                version_col: Some("version".into()),
                is_deleted_col: Some("is_deleted".into()),
            },
            vec!["project_id".into(), "trace_session_id".into()],
        )
    }

    /// FutureAGI PeerDB CDC `tracer_eval_logger` table preset (`schema.py::CDC_EVAL_LOGGER`).
    pub fn futureagi_tracer_eval_logger() -> Self {
        Self::new(
            "tracer_eval_logger",
            vec![
                CustomColDef::new("id", CustomColType::Uuid),
                CustomColDef::new(
                    "trace_id",
                    CustomColType::Nullable(Box::new(CustomColType::Uuid)),
                ),
                CustomColDef::new(
                    "observation_span_id",
                    CustomColType::Nullable(Box::new(CustomColType::String)),
                ),
                CustomColDef::new(
                    "trace_session_id",
                    CustomColType::Nullable(Box::new(CustomColType::Uuid)),
                ),
                CustomColDef::new(
                    "target_type",
                    CustomColType::LowCardinality(Box::new(CustomColType::String)),
                )
                .with_default(JsonValue::String("span".into())),
                CustomColDef::new("custom_eval_config_id", CustomColType::Uuid)
                    .with_default(JsonValue::String(
                        "00000000-0000-0000-0000-000000000000".into(),
                    )),
                CustomColDef::new(
                    "eval_type_id",
                    CustomColType::Nullable(Box::new(CustomColType::String)),
                ),
                CustomColDef::new(
                    "output_bool",
                    CustomColType::Nullable(Box::new(CustomColType::UInt64)),
                ),
                CustomColDef::new(
                    "output_float",
                    CustomColType::Nullable(Box::new(CustomColType::Float64)),
                ),
                CustomColDef::new(
                    "output_str",
                    CustomColType::Nullable(Box::new(CustomColType::String)),
                ),
                CustomColDef::new("output_str_list", CustomColType::String)
                    .with_default(JsonValue::String("[]".into())),
                CustomColDef::new("error", CustomColType::UInt64)
                    .with_default(JsonValue::Int(0)),
                CustomColDef::new(
                    "error_message",
                    CustomColType::Nullable(Box::new(CustomColType::String)),
                ),
                CustomColDef::new(
                    "status",
                    CustomColType::LowCardinality(Box::new(CustomColType::String)),
                )
                .with_default(JsonValue::String("completed".into())),
                CustomColDef::new(
                    "config_hash",
                    CustomColType::Nullable(Box::new(CustomColType::String)),
                ),
                CustomColDef::new(
                    "skipped_reason",
                    CustomColType::Nullable(Box::new(CustomColType::String)),
                ),
                CustomColDef::new("attempts", CustomColType::Int64)
                    .with_default(JsonValue::Int(0)),
                CustomColDef::new(
                    "eval_explanation",
                    CustomColType::Nullable(Box::new(CustomColType::String)),
                ),
                CustomColDef::new("output_metadata", CustomColType::String)
                    .with_default(JsonValue::String("{}".into())),
                CustomColDef::new("results_tags", CustomColType::String)
                    .with_default(JsonValue::String("[]".into())),
                CustomColDef::new("results_explanation", CustomColType::String)
                    .with_default(JsonValue::String("{}".into())),
                CustomColDef::new("eval_tags", CustomColType::String)
                    .with_default(JsonValue::String("[]".into())),
                CustomColDef::new(
                    "eval_id",
                    CustomColType::Nullable(Box::new(CustomColType::String)),
                ),
                CustomColDef::new(
                    "eval_task_id",
                    CustomColType::Nullable(Box::new(CustomColType::String)),
                ),
                CustomColDef::new("deleted", CustomColType::UInt64)
                    .with_default(JsonValue::Int(0)),
                CustomColDef::new(
                    "deleted_at",
                    CustomColType::Nullable(Box::new(CustomColType::DateTime64(6))),
                ),
                CustomColDef::new("created_at", CustomColType::DateTime64(6)),
                CustomColDef::new("updated_at", CustomColType::DateTime64(6)),
                CustomColDef::new("_peerdb_synced_at", CustomColType::DateTime64(6)),
                CustomColDef::new("_peerdb_is_deleted", CustomColType::UInt64)
                    .with_default(JsonValue::Int(0)),
                CustomColDef::new("_peerdb_version", CustomColType::Int64)
                    .with_default(JsonValue::Int(0)),
                CustomColDef::new("is_deleted", CustomColType::UInt64)
                    .with_default(JsonValue::Int(0)),
                CustomColDef::new("_version", CustomColType::UInt64)
                    .with_default(JsonValue::Int(0)),
            ],
            CustomTableEngine::ReplacingMergeTree {
                version_col: Some("_peerdb_version".into()),
                is_deleted_col: Some("_peerdb_is_deleted".into()),
            },
            vec![
                "trace_id".into(),
                "custom_eval_config_id".into(),
                "id".into(),
            ],
        )
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert(
            "columns".into(),
            JsonValue::Array(self.columns.iter().map(|c| c.to_json()).collect()),
        );
        m.insert("engine".into(), self.engine.to_json());
        m.insert(
            "order_by".into(),
            JsonValue::Array(
                self.order_by
                    .iter()
                    .map(|k| JsonValue::String(k.clone()))
                    .collect(),
            ),
        );
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        if let Some(ref owner) = self.owner_role {
            m.insert("owner_role".into(), JsonValue::String(owner.clone()));
        }
        if let Some(ref tenant) = self.tenant_scope {
            m.insert("tenant_scope".into(), JsonValue::String(tenant.clone()));
        }
        m.insert(
            "schema_version".into(),
            JsonValue::Int(self.schema_version as i64),
        );
        m.insert("next_col_id".into(), JsonValue::Int(self.next_col_id as i64));
        if !self.dropped_col_ids.is_empty() {
            m.insert(
                "dropped_col_ids".into(),
                JsonValue::Array(
                    self.dropped_col_ids
                        .iter()
                        .map(|&id| JsonValue::Int(id as i64))
                        .collect(),
                ),
            );
        }
        if !self.col_cleared_before_seq.is_empty() {
            let mut cleared = BTreeMap::new();
            for (&cid, &seq) in &self.col_cleared_before_seq {
                cleared.insert(cid.to_string(), JsonValue::Int(seq as i64));
            }
            m.insert("col_cleared_before_seq".into(), JsonValue::Object(cleared));
        }
        m.insert(
            "allow_extra_columns".into(),
            JsonValue::Bool(self.allow_extra_columns),
        );
        if self.database != "default" && !self.database.is_empty() {
            m.insert("database".into(), JsonValue::String(self.database.clone()));
        }
        if let Some(ref pb) = self.partition_by {
            m.insert("partition_by".into(), JsonValue::String(pb.clone()));
        }
        if !self.primary_key.is_empty() {
            m.insert(
                "primary_key".into(),
                JsonValue::Array(
                    self.primary_key
                        .iter()
                        .map(|k| JsonValue::String(k.clone()))
                        .collect(),
                ),
            );
        }
        if let Some(ref ttl) = self.ttl {
            m.insert("ttl".into(), JsonValue::String(ttl.clone()));
        }
        if !self.settings.is_empty() {
            let mut sm = BTreeMap::new();
            for (k, v) in &self.settings {
                sm.insert(k.clone(), JsonValue::String(v.clone()));
            }
            m.insert("settings".into(), JsonValue::Object(sm));
        }
        if let Some(ref comment) = self.comment {
            m.insert("comment".into(), JsonValue::String(comment.clone()));
        }
        if !self.indexes.is_empty() {
            m.insert(
                "indexes".into(),
                JsonValue::Array(self.indexes.iter().map(|idx| idx.to_json()).collect()),
            );
        }
        if !self.projections.is_empty() {
            m.insert(
                "projections".into(),
                JsonValue::Array(self.projections.iter().map(|p| p.to_json()).collect()),
            );
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("custom table schema missing name".into()))?
            .to_string();
        let mut columns = Vec::new();
        if let Some(arr) = v.get("columns").and_then(|x| x.as_array()) {
            for item in arr {
                columns.push(CustomColDef::from_json(item)?);
            }
        }
        let engine = match v.get("engine") {
            Some(e) => CustomTableEngine::from_json(e)?,
            None => CustomTableEngine::MergeTree,
        };
        let order_by = v
            .get("order_by")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|k| k.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let created_ns = v
            .get("created_ns")
            .and_then(|x| x.as_u64())
            .unwrap_or_else(now_unix_nanos);
        let owner_role = v
            .get("owner_role")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let tenant_scope = v
            .get("tenant_scope")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let schema_version = v
            .get("schema_version")
            .and_then(|x| x.as_u64())
            .unwrap_or(1)
            .max(1);
        let next_col_id = v.get("next_col_id").and_then(|x| x.as_u64()).unwrap_or(1) as u32;
        let dropped_col_ids = v
            .get("dropped_col_ids")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_u64().map(|n| n as u32))
                    .collect()
            })
            .unwrap_or_default();
        let mut col_cleared_before_seq = BTreeMap::new();
        if let Some(obj) = v.get("col_cleared_before_seq").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let (Ok(cid), Some(seq)) = (k.parse::<u32>(), val.as_u64()) {
                    col_cleared_before_seq.insert(cid, seq);
                }
            }
        }
        let allow_extra_columns = v
            .get("allow_extra_columns")
            .and_then(|x| x.as_bool())
            .unwrap_or(true);
        let database = v
            .get("database")
            .and_then(|x| x.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("default")
            .to_string();
        let partition_by = v
            .get("partition_by")
            .and_then(|x| x.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.to_string());
        let primary_key = v
            .get("primary_key")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|k| k.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let ttl = v
            .get("ttl")
            .and_then(|x| x.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.to_string());
        let mut settings = BTreeMap::new();
        if let Some(obj) = v.get("settings").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                let s = match val {
                    JsonValue::String(st) => st.clone(),
                    other => other.to_canonical_string(),
                };
                settings.insert(k.clone(), s);
            }
        }
        let comment = v
            .get("comment")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let mut indexes = Vec::new();
        if let Some(arr) = v.get("indexes").and_then(|x| x.as_array()) {
            for item in arr {
                indexes.push(CustomIndexDef::from_json(item)?);
            }
        }
        let mut projections = Vec::new();
        if let Some(arr) = v.get("projections").and_then(|x| x.as_array()) {
            for item in arr {
                projections.push(CustomProjectionDef::from_json(item)?);
            }
        }
        let mut schema = Self {
            name,
            columns,
            engine,
            order_by,
            created_ns,
            owner_role,
            tenant_scope,
            schema_version,
            next_col_id,
            dropped_col_ids,
            col_cleared_before_seq,
            allow_extra_columns,
            database,
            partition_by,
            primary_key,
            ttl,
            settings,
            comment,
            indexes,
            projections,
        };
        schema.ensure_col_ids();
        Ok(schema)
    }
}

/// Summary returned by [`CustomTableStore::compact_table`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomTableCompactionReport {
    pub table: String,
    pub rows_before: usize,
    pub rows_after: usize,
    pub tombstones_purged: usize,
}

#[derive(Debug, Clone)]
struct StoredRow {
    write_seq: u64,
    data: Arc<CustomRow>,
}

impl StoredRow {
    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("seq".into(), JsonValue::Int(self.write_seq as i64));
        m.insert("data".into(), JsonValue::Object((*self.data).clone()));
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        let write_seq = v.get("seq").and_then(|x| x.as_u64()).unwrap_or(0);
        let data = match v.get("data") {
            Some(JsonValue::Object(m)) => Arc::new(m.clone()),
            _ => {
                return Err(DbError::Corruption(
                    "stored custom table row missing object data".into(),
                ));
            }
        };
        Ok(Self { write_seq, data })
    }
}

#[derive(Debug, Clone)]
struct CtsegColEntry {
    col_id: u32,
    col_name: String,
    col_type: CustomColType,
    zone_map: Option<ZoneMapRange>,
    non_null_count: u32,
    offset: u64,
    compressed_len: u32,
    uncompressed_len: u32,
    block_crc32c: u32,
}

#[derive(Debug, Clone)]
struct CtsegMeta {
    seg_id: u64,
    path: PathBuf,
    file_len: u64,
    row_count: u64,
    #[allow(dead_code)]
    schema_version: u64,
    min_write_seq: u64,
    #[allow(dead_code)]
    max_write_seq: u64,
    next_write_seq: u64,
    cols_by_id: HashMap<u32, CtsegColEntry>,
}

#[derive(Debug, Clone)]
struct TableManifest {
    active_seg_ids: Vec<u64>,
    next_seg_id: u64,
    flushed_through_seq: u64,
}

impl TableManifest {
    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("version".into(), JsonValue::Int(1));
        m.insert(
            "active_seg_ids".into(),
            JsonValue::Array(
                self.active_seg_ids
                    .iter()
                    .map(|&id| JsonValue::Int(id as i64))
                    .collect(),
            ),
        );
        m.insert(
            "next_seg_id".into(),
            JsonValue::Int(self.next_seg_id as i64),
        );
        m.insert(
            "flushed_through_seq".into(),
            JsonValue::Int(self.flushed_through_seq as i64),
        );
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        let active_seg_ids = v
            .get("active_seg_ids")
            .and_then(|x| x.as_array())
            .map(|arr| arr.iter().filter_map(|x| x.as_u64()).collect())
            .unwrap_or_default();
        let next_seg_id = v.get("next_seg_id").and_then(|x| x.as_u64()).unwrap_or(1);
        let flushed_through_seq = v
            .get("flushed_through_seq")
            .and_then(|x| x.as_u64())
            .unwrap_or(1);
        Ok(Self {
            active_seg_ids,
            next_seg_id: next_seg_id.max(1),
            flushed_through_seq: flushed_through_seq.max(1),
        })
    }
}

struct TableState {
    schema: CustomTableSchema,
    col_types: HashMap<String, CustomColType>,
    memtable: Vec<StoredRow>,
    segments: Vec<CtsegMeta>,
    next_seg_id: u64,
    next_seq: u64,
    flushed_through_seq: u64,
    wal_frames: usize,
    wal_bytes: u64,
    last_scan_segments_total: AtomicU64,
    last_scan_segments_pruned: AtomicU64,
    total_segments_pruned: AtomicU64,
}

impl TableState {
    #[allow(clippy::too_many_arguments)]
    fn new(
        mut schema: CustomTableSchema,
        memtable: Vec<StoredRow>,
        segments: Vec<CtsegMeta>,
        next_seg_id: u64,
        next_seq: u64,
        flushed_through_seq: u64,
        wal_frames: usize,
        wal_bytes: u64,
    ) -> Self {
        schema.ensure_col_ids();
        let col_types = schema
            .columns
            .iter()
            .map(|c| (c.name.clone(), c.col_type.clone()))
            .collect();
        Self {
            schema,
            col_types,
            memtable,
            segments,
            next_seg_id: next_seg_id.max(1),
            next_seq: next_seq.max(1),
            flushed_through_seq: flushed_through_seq.max(1),
            wal_frames,
            wal_bytes,
            last_scan_segments_total: AtomicU64::new(0),
            last_scan_segments_pruned: AtomicU64::new(0),
            total_segments_pruned: AtomicU64::new(0),
        }
    }

    fn rebuild_col_types(&mut self) {
        self.col_types = self
            .schema
            .columns
            .iter()
            .map(|c| (c.name.clone(), c.col_type.clone()))
            .collect();
    }

    fn total_row_count(&self) -> usize {
        let disk_rows: usize = self.segments.iter().map(|s| s.row_count as usize).sum();
        disk_rows + self.memtable.len()
    }

    fn manifest(&self) -> TableManifest {
        TableManifest {
            active_seg_ids: self.segments.iter().map(|s| s.seg_id).collect(),
            next_seg_id: self.next_seg_id,
            flushed_through_seq: self.flushed_through_seq,
        }
    }
}

/// Durable disk-backed columnar storage engine for ClickHouse-compatible
/// user-defined tables (`MergeTree`, `ReplacingMergeTree`, `AggregatingMergeTree`).
pub struct CustomTableStore {
    root_dir: PathBuf,
    memtable_max_rows: AtomicUsize,
    tables: RwLock<HashMap<String, TableState>>,
}

impl CustomTableStore {
    /// Open or initialize `<data_dir>/custom_tables/`, loading schemas, `.ctseg`
    /// segment metadata (WITHOUT loading columnar payloads into RAM), migrating
    /// any legacy v0.9 `.snap` files seamlessly, and replaying per-table
    /// CRC32C-verified WALs (skipping entries with `write_seq < flushed_through_seq`).
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        let root_dir = data_dir.as_ref().join("custom_tables");
        fs::create_dir_all(&root_dir)?;

        let catalog_path = root_dir.join("catalog.json");
        let entries = if catalog_path.exists() {
            match load_catalog_entries(&catalog_path) {
                Ok(list) => list,
                Err(err) => {
                    quarantine_corrupt_file(&catalog_path, &format!("custom_tables catalog: {err}"));
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };

        let mut tables = HashMap::new();
        for (mut schema, catalog_flushed_seq) in entries {
            if validate_identifier(&schema.name).is_err() {
                continue;
            }
            schema.ensure_col_ids();
            let table_dir = root_dir.join(&schema.name);
            let snap_path = root_dir.join(format!("{}.snap", schema.name));
            let wal_path = root_dir.join(format!("{}.wal", schema.name));

            let (mut segments, mut next_seg_id, manifest_flushed_seq) =
                load_table_segments(&table_dir, &schema.name)?;

            let mut flushed_through_seq = catalog_flushed_seq.max(manifest_flushed_seq).max(1);
            for seg in &segments {
                flushed_through_seq = flushed_through_seq.max(seg.next_write_seq);
            }

            // Backward compatibility with legacy v0.9 `.snap` files.
            let (legacy_snap_rows, snap_next_seq, had_snap) = if snap_path.exists() {
                match read_snapshot_file(&snap_path) {
                    Ok((rows, nseq)) => (rows, nseq, true),
                    Err(err) => {
                        quarantine_corrupt_file(
                            &snap_path,
                            &format!("custom table '{}' snapshot: {err}", schema.name),
                        );
                        (Vec::new(), 1, false)
                    }
                }
            } else {
                (Vec::new(), 1, false)
            };
            flushed_through_seq = flushed_through_seq.max(snap_next_seq);

            if had_snap {
                fs::create_dir_all(&table_dir)?;
                if !legacy_snap_rows.is_empty() {
                    let seg_id = next_seg_id;
                    next_seg_id = next_seg_id.saturating_add(1);
                    let seg_path = ctseg_path_in(&table_dir, seg_id);
                    let meta = write_ctseg_file(
                        &seg_path,
                        seg_id,
                        &schema,
                        &legacy_snap_rows,
                        flushed_through_seq,
                    )?;
                    segments.push(meta);
                }
                let manifest = TableManifest {
                    active_seg_ids: segments.iter().map(|s| s.seg_id).collect(),
                    next_seg_id,
                    flushed_through_seq,
                };
                write_table_manifest(&table_dir, &manifest)?;
                remove_file_if_exists(&snap_path)?;
            }

            let (wal_rows, wal_frames, wal_bytes) = if wal_path.exists() {
                match replay_wal_file(&wal_path) {
                    Ok(res) => res,
                    Err(err) => {
                        quarantine_corrupt_file(
                            &wal_path,
                            &format!("custom table '{}' WAL: {err}", schema.name),
                        );
                        (Vec::new(), 0, 0)
                    }
                }
            } else {
                (Vec::new(), 0, 0)
            };

            let mut next_seq = flushed_through_seq;
            let mut memtable = Vec::new();
            for r in wal_rows {
                // Crash integrity: skip WAL entries already reflected in `.ctseg`/`.snap`!
                if r.write_seq < flushed_through_seq {
                    continue;
                }
                if r.write_seq >= next_seq {
                    next_seq = r.write_seq.saturating_add(1);
                }
                memtable.push(r);
            }

            let name = schema.name.clone();
            tables.insert(
                name,
                TableState::new(
                    schema,
                    memtable,
                    segments,
                    next_seg_id,
                    next_seq,
                    flushed_through_seq,
                    wal_frames,
                    wal_bytes,
                ),
            );
        }

        Ok(Self {
            root_dir,
            memtable_max_rows: AtomicUsize::new(DEFAULT_MEMTABLE_MAX_ROWS),
            tables: RwLock::new(tables),
        })
    }

    /// Configure the bounded memtable row limit before automatic `.ctseg` flush.
    pub fn with_memtable_max_rows(self, max_rows: usize) -> Self {
        self.memtable_max_rows
            .store(max_rows.max(1), AtomicOrdering::Relaxed);
        self
    }

    /// Dynamically adjust the bounded memtable row limit on a shared store.
    pub fn set_memtable_max_rows(&self, max_rows: usize) {
        self.memtable_max_rows
            .store(max_rows.max(1), AtomicOrdering::Relaxed);
    }

    /// Create a new user-defined table. Rejects reserved built-in table names
    /// (`is_reserved_table_name`). If `if_not_exists` is true and the table
    /// already exists, returns `Ok(())` without modifying it.
    pub fn create_table(&self, mut schema: CustomTableSchema, if_not_exists: bool) -> Result<()> {
        validate_identifier(&schema.name)?;
        if is_reserved_table_name(&schema.name) {
            return Err(DbError::InvalidArgument(format!(
                "cannot create custom table with reserved built-in name '{}'",
                schema.name
            )));
        }
        if schema.columns.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "table '{}' must define at least one column",
                schema.name
            )));
        }
        let col_names: HashSet<&str> = schema.columns.iter().map(|c| c.name.as_str()).collect();
        match &schema.engine {
            CustomTableEngine::SummingMergeTree { cols } => {
                for c in cols {
                    if !col_names.contains(c.as_str()) {
                        return Err(DbError::InvalidArgument(format!(
                            "SummingMergeTree column '{c}' does not exist in table '{}'",
                            schema.name
                        )));
                    }
                }
            }
            CustomTableEngine::CollapsingMergeTree { sign_col } => {
                if !col_names.contains(sign_col.as_str()) {
                    return Err(DbError::InvalidArgument(format!(
                        "CollapsingMergeTree sign column '{sign_col}' does not exist in table '{}'",
                        schema.name
                    )));
                }
            }
            CustomTableEngine::VersionedCollapsingMergeTree {
                sign_col,
                version_col,
            } => {
                if !col_names.contains(sign_col.as_str()) {
                    return Err(DbError::InvalidArgument(format!(
                        "VersionedCollapsingMergeTree sign column '{sign_col}' does not exist in table '{}'",
                        schema.name
                    )));
                }
                if !col_names.contains(version_col.as_str()) {
                    return Err(DbError::InvalidArgument(format!(
                        "VersionedCollapsingMergeTree version column '{version_col}' does not exist in table '{}'",
                        schema.name
                    )));
                }
            }
            CustomTableEngine::MergeTree
            | CustomTableEngine::ReplacingMergeTree { .. }
            | CustomTableEngine::AggregatingMergeTree => {}
        }
        schema.ensure_col_ids();
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if guard.contains_key(&schema.name) {
            if if_not_exists {
                return Ok(());
            }
            return Err(DbError::InvalidArgument(format!(
                "table '{}' already exists",
                schema.name
            )));
        }
        let table_dir = self.table_dir(&schema.name);
        // Clear any leftover files from a previously crashed drop/create so stale
        // segments or manifests can never leak into a newly created table.
        remove_dir_if_exists(&table_dir)?;
        remove_file_if_exists(&self.snap_path(&schema.name))?;
        fs::create_dir_all(&table_dir)?;
        let wal_path = self.wal_path(&schema.name);
        init_wal_file(&wal_path)?;
        let name = schema.name.clone();
        guard.insert(
            name,
            TableState::new(
                schema,
                Vec::new(),
                Vec::new(),
                1,
                1,
                1,
                0,
                WAL_HEADER_LEN as u64,
            ),
        );
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Drop a user-defined table and remove its `.ctseg` directory, `.snap`, and `.wal` files.
    pub fn drop_table(&self, table: &str) -> Result<bool> {
        validate_identifier(table)?;
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let existed = guard.remove(table).is_some();
        if existed {
            self.persist_catalog_locked(&guard)?;
            remove_file_if_exists(&self.snap_path(table))?;
            remove_file_if_exists(&self.wal_path(table))?;
            remove_dir_if_exists(&self.table_dir(table))?;
        }
        Ok(existed)
    }

    /// Drop a user-defined table after verifying `check_owner_access` (P0 #6).
    pub fn drop_table_checked(
        &self,
        table: &str,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<bool> {
        validate_identifier(table)?;
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(state) = guard.get(table) {
            state
                .schema
                .check_owner_access(caller_role, is_admin, caller_tenant)?;
        } else {
            return Ok(false);
        }
        guard.remove(table);
        self.persist_catalog_locked(&guard)?;
        remove_file_if_exists(&self.snap_path(table))?;
        remove_file_if_exists(&self.wal_path(table))?;
        remove_dir_if_exists(&self.table_dir(table))?;
        Ok(true)
    }

    /// List all custom table schemas sorted by name.
    pub fn list_tables(&self) -> Result<Vec<CustomTableSchema>> {
        let guard = self
            .tables
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut out: Vec<CustomTableSchema> =
            guard.values().map(|s| s.schema.clone()).collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Describe a single custom table schema.
    pub fn describe_table(&self, table: &str) -> Result<CustomTableSchema> {
        let guard = self
            .tables
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard
            .get(table)
            .map(|t| t.schema.clone())
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))
    }

    /// Disk & memtable statistics for `table` (segment count, compressed bytes,
    /// memtable rows, schema version, and zone-map pruning telemetry).
    pub fn table_disk_stats(&self, table: &str) -> Result<CustomTableDiskStats> {
        let guard = self
            .tables
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        let disk_bytes: u64 = state.segments.iter().map(|s| s.file_len).sum();
        let disk_rows: u64 = state.segments.iter().map(|s| s.row_count).sum();
        Ok(CustomTableDiskStats {
            table: state.schema.name.clone(),
            segment_count: state.segments.len(),
            disk_bytes,
            disk_rows,
            memtable_rows: state.memtable.len(),
            schema_version: state.schema.schema_version,
            flushed_through_seq: state.flushed_through_seq,
            last_scan_segments_total: state
                .last_scan_segments_total
                .load(AtomicOrdering::Relaxed),
            last_scan_segments_pruned: state
                .last_scan_segments_pruned
                .load(AtomicOrdering::Relaxed),
            total_segments_pruned: state
                .total_segments_pruned
                .load(AtomicOrdering::Relaxed),
        })
    }

    /// WAL-durable batch insert into `table`. Evaluates per-row `default_expr` /
    /// `default_value` for omitted columns, coerces values to each column's
    /// `CustomColType`, preserves undeclared extra columns when
    /// `schema.allow_extra_columns == true`, appends a CRC32C-verified WAL frame
    /// with `sync_data()`, and flushes the bounded memtable to immutable `.ctseg`
    /// segment(s) once `memtable_max_rows` (or WAL thresholds) are met.
    pub fn insert_rows(&self, table: &str, rows: Vec<CustomRow>) -> Result<usize> {
        if rows.is_empty() {
            return Ok(0);
        }
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;

        let declared_names: HashSet<&str> = state
            .schema
            .columns
            .iter()
            .map(|c| c.name.as_str())
            .collect();

        let mut prepared = Vec::with_capacity(rows.len());
        for mut row in rows {
            if !state.schema.allow_extra_columns {
                row.retain(|k, _| declared_names.contains(k.as_str()));
            }
            for col in &state.schema.columns {
                if let Some(existing) = row.get(&col.name) {
                    let coerced = col.col_type.coerce_value(existing);
                    row.insert(col.name.clone(), coerced);
                } else if let Some(ref expr) = col.default_expr {
                    let raw = eval_default_expr(expr);
                    let coerced = col.col_type.coerce_value(&raw);
                    row.insert(col.name.clone(), coerced);
                } else if let Some(ref def) = col.default_value {
                    let coerced = col.col_type.coerce_value(def);
                    row.insert(col.name.clone(), coerced);
                } else if col.col_type.is_nullable() {
                    row.insert(col.name.clone(), JsonValue::Null);
                }
            }
            let seq = state.next_seq;
            state.next_seq = state.next_seq.saturating_add(1);
            prepared.push(StoredRow {
                write_seq: seq,
                data: Arc::new(row),
            });
        }

        let wal_path = self.wal_path(table);
        let written_bytes = append_wal_batch(&wal_path, &prepared)?;
        let count = prepared.len();
        state.memtable.extend(prepared);
        state.wal_frames += 1;
        state.wal_bytes = state.wal_bytes.saturating_add(written_bytes);

        let memtable_max = self.memtable_max_rows.load(AtomicOrdering::Relaxed).max(1);
        if state.memtable.len() >= memtable_max
            || state.wal_frames >= DEFAULT_AUTO_FLUSH_WAL_FRAMES
            || state.wal_bytes >= DEFAULT_AUTO_FLUSH_WAL_BYTES
        {
            self.flush_state_locked(table, state, true)?;
        }

        Ok(count)
    }

    /// Flush `table`'s bounded memtable into immutable `.ctseg` segment(s) on
    /// disk, clear the memtable, update the atomic manifest, and reset `.wal`.
    pub fn flush_table(&self, table: &str) -> Result<()> {
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        self.flush_state_locked(table, state, true)
    }

    /// Flush every custom table's memtable to disk `.ctseg` segments (used by
    /// unified atomic `BACKUP` and clean shutdown).
    pub fn flush_all(&self) -> Result<()> {
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let names: Vec<String> = guard.keys().cloned().collect();
        for name in names {
            if let Some(state) = guard.get_mut(&name) {
                self.flush_state_locked(&name, state, true)?;
            }
        }
        Ok(())
    }

    /// Flush all custom table memtables and hold the store's write lock across
    /// `f`, guaranteeing a point-in-time consistent snapshot for hot backups
    /// with zero concurrent flushes, compactions, or DDL races.
    pub fn with_consistent_snapshot_lock<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce() -> Result<R>,
    {
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let names: Vec<String> = guard.keys().cloned().collect();
        for name in names {
            if let Some(state) = guard.get_mut(&name) {
                self.flush_state_locked(&name, state, true)?;
            }
        }
        self.persist_catalog_locked(&guard)?;
        f()
    }

    /// Zone-map pruned, column-projected scan across `.ctseg` segments + memtable.
    ///
    /// - Skips `.ctseg` segments whose min/max zone maps prove 0 matches
    /// - Seeks & decompresses ONLY the `col_id` blocks needed for `projected_cols`,
    ///   `predicates`, and `ReplacingMergeTree` LWW keys
    /// - Applies zero-rewrite schema-on-read evolution (`ADD`/`DROP`/`MODIFY`/
    ///   `RENAME`/`CLEAR COLUMN` + extra-column promotion)
    /// - Resolves `ReplacingMergeTree` LWW `FINAL` deduplication when `apply_final`
    ///   is `true`, then filters rows by `predicates` and projects `projected_cols`.
    pub fn scan_rows_filtered(
        &self,
        table: &str,
        apply_final: bool,
        predicates: &[CustomScanPredicate],
        projected_cols: Option<&[String]>,
    ) -> Result<Vec<CustomRow>> {
        let guard = self
            .tables
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;

        let is_final_merge = apply_final && state.schema.engine.has_final_merge_semantics();
        let order_by_set: HashSet<&str> =
            state.schema.order_by.iter().map(|s| s.as_str()).collect();

        // Determine required column names for segment I/O pruning.
        let required_names: Option<HashSet<String>> = projected_cols.map(|proj| {
            let mut set: HashSet<String> = proj.iter().cloned().collect();
            for p in predicates {
                set.insert(p.col.clone());
            }
            if apply_final {
                match &state.schema.engine {
                    CustomTableEngine::ReplacingMergeTree {
                        version_col,
                        is_deleted_col,
                    } => {
                        for k in &state.schema.order_by {
                            set.insert(k.clone());
                        }
                        if let Some(vc) = version_col {
                            set.insert(vc.clone());
                        } else {
                            set.insert("_version".into());
                            set.insert("_peerdb_version".into());
                            set.insert("version".into());
                        }
                        if let Some(dc) = is_deleted_col {
                            set.insert(dc.clone());
                        } else {
                            set.insert("is_deleted".into());
                            set.insert("_peerdb_is_deleted".into());
                        }
                    }
                    CustomTableEngine::SummingMergeTree { cols } => {
                        for k in &state.schema.order_by {
                            set.insert(k.clone());
                        }
                        if cols.is_empty() {
                            for c in &state.schema.columns {
                                set.insert(c.name.clone());
                            }
                        } else {
                            for c in cols {
                                set.insert(c.clone());
                            }
                        }
                    }
                    CustomTableEngine::CollapsingMergeTree { sign_col } => {
                        for k in &state.schema.order_by {
                            set.insert(k.clone());
                        }
                        set.insert(sign_col.clone());
                    }
                    CustomTableEngine::VersionedCollapsingMergeTree {
                        sign_col,
                        version_col,
                    } => {
                        for k in &state.schema.order_by {
                            set.insert(k.clone());
                        }
                        set.insert(sign_col.clone());
                        set.insert(version_col.clone());
                    }
                    CustomTableEngine::MergeTree | CustomTableEngine::AggregatingMergeTree => {}
                }
            }
            set
        });

        let total_segs = state.segments.len() as u64;
        let mut pruned_segs = 0u64;
        let mut combined: Vec<StoredRow> = Vec::new();

        for seg in &state.segments {
            if !segment_may_match_predicates(
                seg,
                &state.schema,
                predicates,
                is_final_merge,
                &order_by_set,
            ) {
                pruned_segs += 1;
                continue;
            }
            let seg_rows = read_segment_rows_evolved(
                seg,
                &state.schema,
                required_names.as_ref(),
                is_final_merge,
            )?;
            combined.extend(seg_rows);
        }

        state
            .last_scan_segments_total
            .store(total_segs, AtomicOrdering::Relaxed);
        state
            .last_scan_segments_pruned
            .store(pruned_segs, AtomicOrdering::Relaxed);
        if pruned_segs > 0 {
            state
                .total_segments_pruned
                .fetch_add(pruned_segs, AtomicOrdering::Relaxed);
        }

        // Merge memtable rows (also applying schema-on-read normalization if needed).
        for mr in &state.memtable {
            combined.push(materialize_memtable_row(
                mr,
                &state.schema,
                required_names.as_ref(),
            ));
        }

        let resolved: Vec<StoredRow> = if is_final_merge {
            resolve_engine_final(&combined, &state.schema, &state.col_types).0
        } else {
            combined
        };

        let mut out = Vec::with_capacity(resolved.len());
        for row in resolved {
            if !predicates.is_empty()
                && !predicates.iter().all(|p| {
                    row_matches_predicate(&row.data, p, state.col_types.get(&p.col))
                })
            {
                continue;
            }
            let owned = Arc::try_unwrap(row.data).unwrap_or_else(|a| (*a).clone());
            if let Some(proj) = projected_cols {
                let mut projected = CustomRow::new();
                for col in proj {
                    if let Some(v) = owned.get(col) {
                        projected.insert(col.clone(), v.clone());
                    }
                }
                out.push(projected);
            } else {
                out.push(owned);
            }
        }
        Ok(out)
    }

    /// Zero-deep-clone scan returning `Vec<Arc<CustomRow>>` seamlessly across
    /// disk `.ctseg` segments + memtable.
    ///
    /// When `apply_final` is `true` and the table uses `ReplacingMergeTree`:
    /// - Coerces `order_by` values according to column schema (`1` == `"1"`)
    /// - Keeps the strictly highest version (`version_col`), breaking ties with
    ///   delete > live (`is_deleted_col`), then latest write (`write_seq`)
    /// - Filters out rows whose winning version has `is_deleted` set (`1` / `true`).
    pub fn scan_rows_arc(&self, table: &str, apply_final: bool) -> Result<Vec<Arc<CustomRow>>> {
        let guard = self
            .tables
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;

        // Fast zero-clone path when all rows are in memtable with no clear cutoffs.
        if state.segments.is_empty() && state.schema.col_cleared_before_seq.is_empty() {
            if !apply_final || !state.schema.engine.has_final_merge_semantics() {
                return Ok(state.memtable.iter().map(|r| Arc::clone(&r.data)).collect());
            }
            let (live, _) = resolve_engine_final(&state.memtable, &state.schema, &state.col_types);
            return Ok(live.into_iter().map(|r| r.data).collect());
        }

        let is_final_merge = apply_final && state.schema.engine.has_final_merge_semantics();
        let mut combined = read_all_rows_evolved_locked(state, is_final_merge)?;
        if is_final_merge {
            combined = resolve_engine_final(&combined, &state.schema, &state.col_types).0;
        }
        Ok(combined.into_iter().map(|r| r.data).collect())
    }

    /// Scan rows from `table` (owned clone helper; prefer [`Self::scan_rows_arc`]
    /// or [`Self::scan_rows_filtered`] for projected/pruned read paths).
    pub fn scan_rows(&self, table: &str, apply_final: bool) -> Result<Vec<CustomRow>> {
        let arcs = self.scan_rows_arc(table, apply_final)?;
        Ok(arcs
            .into_iter()
            .map(|r| Arc::try_unwrap(r).unwrap_or_else(|a| (*a).clone()))
            .collect())
    }

    // =========================================================================
    // Online Schema Evolution (Zero Historical `.ctseg` Rewrite!)
    // =========================================================================

    /// Add a new column to `table` without rewriting historical `.ctseg`
    /// segments. Historical rows materialize `default_expr` / `default_value`
    /// (or promote any matching key stored in `__extra`!).
    #[allow(clippy::too_many_arguments)]
    pub fn add_column(
        &self,
        table: &str,
        mut col: CustomColDef,
        pos: AddColumnPosition,
        if_not_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        validate_identifier(&col.name)?;
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;

        if state.schema.columns.iter().any(|c| c.name == col.name) {
            if if_not_exists {
                return Ok(());
            }
            return Err(DbError::InvalidArgument(format!(
                "column '{}' already exists in table '{table}'",
                col.name
            )));
        }

        let insert_idx = match &pos {
            AddColumnPosition::Last => state.schema.columns.len(),
            AddColumnPosition::First => 0,
            AddColumnPosition::After(after_name) => {
                let idx = state
                    .schema
                    .columns
                    .iter()
                    .position(|c| c.name == *after_name)
                    .ok_or_else(|| {
                        DbError::InvalidArgument(format!(
                            "column '{after_name}' not found in table '{table}'"
                        ))
                    })?;
                idx + 1
            }
        };

        // Flush pre-ALTER memtable so WAL & segments match exact schema versions.
        self.flush_state_locked(table, state, false)?;

        col.col_id = state.schema.next_col_id;
        state.schema.next_col_id = state.schema.next_col_id.saturating_add(1);
        state.schema.columns.insert(insert_idx, col);
        state.schema.schema_version = state.schema.schema_version.saturating_add(1);
        state.rebuild_col_types();
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Drop a column from `table` immediately on read without rewriting
    /// historical `.ctseg` segments; physical bytes are reclaimed on
    /// [`Self::compact_table`].
    pub fn drop_column(
        &self,
        table: &str,
        col_name: &str,
        if_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;

        let Some(idx) = state.schema.columns.iter().position(|c| c.name == col_name) else {
            if if_exists {
                return Ok(());
            }
            return Err(DbError::NotFound(format!(
                "column '{col_name}' not found in table '{table}'"
            )));
        };

        if state.schema.columns.len() <= 1 {
            return Err(DbError::InvalidArgument(format!(
                "cannot drop the last remaining column '{col_name}' of table '{table}'"
            )));
        }
        if state.schema.order_by.iter().any(|k| k == col_name) {
            return Err(DbError::InvalidArgument(format!(
                "cannot drop ORDER BY key column '{col_name}' of table '{table}'"
            )));
        }
        match &state.schema.engine {
            CustomTableEngine::ReplacingMergeTree {
                version_col,
                is_deleted_col,
            } if version_col.as_deref() == Some(col_name)
                || is_deleted_col.as_deref() == Some(col_name) =>
            {
                return Err(DbError::InvalidArgument(format!(
                    "cannot drop ReplacingMergeTree control column '{col_name}' of table '{table}'"
                )));
            }
            CustomTableEngine::SummingMergeTree { cols }
                if cols.iter().any(|c| c == col_name) =>
            {
                return Err(DbError::InvalidArgument(format!(
                    "cannot drop SummingMergeTree sum column '{col_name}' of table '{table}'"
                )));
            }
            CustomTableEngine::CollapsingMergeTree { sign_col } if sign_col == col_name => {
                return Err(DbError::InvalidArgument(format!(
                    "cannot drop CollapsingMergeTree sign column '{col_name}' of table '{table}'"
                )));
            }
            CustomTableEngine::VersionedCollapsingMergeTree {
                sign_col,
                version_col,
            } if sign_col == col_name || version_col == col_name => {
                return Err(DbError::InvalidArgument(format!(
                    "cannot drop VersionedCollapsingMergeTree control column '{col_name}' of table '{table}'"
                )));
            }
            _ => {}
        }

        self.flush_state_locked(table, state, false)?;

        let removed = state.schema.columns.remove(idx);
        if !state.schema.dropped_col_ids.contains(&removed.col_id) {
            state.schema.dropped_col_ids.push(removed.col_id);
        }
        state.schema.schema_version = state.schema.schema_version.saturating_add(1);
        state.rebuild_col_types();
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Modify a column's type and/or default without rewriting historical
    /// `.ctseg` segments; historical values are coerced dynamically on read.
    #[allow(clippy::too_many_arguments)]
    pub fn modify_column(
        &self,
        table: &str,
        col_name: &str,
        new_type: CustomColType,
        new_default: Option<JsonValue>,
        new_default_expr: Option<String>,
        if_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;

        let Some(idx) = state.schema.columns.iter().position(|c| c.name == col_name) else {
            if if_exists {
                return Ok(());
            }
            return Err(DbError::NotFound(format!(
                "column '{col_name}' not found in table '{table}'"
            )));
        };

        self.flush_state_locked(table, state, false)?;

        let col = &mut state.schema.columns[idx];
        col.col_type = new_type;
        if new_default.is_some() || new_default_expr.is_some() {
            col.default_value = new_default;
            col.default_expr = new_default_expr;
        }
        state.schema.schema_version = state.schema.schema_version.saturating_add(1);
        state.rebuild_col_types();
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Rename a column while preserving its stable `col_id`, so all historical
    /// `.ctseg` segments map seamlessly to `new_name` with ZERO data rewrite.
    #[allow(clippy::too_many_arguments)]
    pub fn rename_column(
        &self,
        table: &str,
        old_name: &str,
        new_name: &str,
        if_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        validate_identifier(new_name)?;
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;

        let Some(idx) = state.schema.columns.iter().position(|c| c.name == old_name) else {
            if if_exists {
                return Ok(());
            }
            return Err(DbError::NotFound(format!(
                "column '{old_name}' not found in table '{table}'"
            )));
        };
        if old_name == new_name {
            return Ok(());
        }
        if state.schema.columns.iter().any(|c| c.name == new_name) {
            return Err(DbError::InvalidArgument(format!(
                "column '{new_name}' already exists in table '{table}'"
            )));
        }

        self.flush_state_locked(table, state, false)?;

        state.schema.columns[idx].name = new_name.to_string();
        for key in &mut state.schema.order_by {
            if key == old_name {
                *key = new_name.to_string();
            }
        }
        for key in &mut state.schema.primary_key {
            if key == old_name {
                *key = new_name.to_string();
            }
        }
        match &mut state.schema.engine {
            CustomTableEngine::ReplacingMergeTree {
                version_col,
                is_deleted_col,
            } => {
                if version_col.as_deref() == Some(old_name) {
                    *version_col = Some(new_name.to_string());
                }
                if is_deleted_col.as_deref() == Some(old_name) {
                    *is_deleted_col = Some(new_name.to_string());
                }
            }
            CustomTableEngine::SummingMergeTree { cols } => {
                for c in cols {
                    if c == old_name {
                        *c = new_name.to_string();
                    }
                }
            }
            CustomTableEngine::CollapsingMergeTree { sign_col } => {
                if sign_col == old_name {
                    *sign_col = new_name.to_string();
                }
            }
            CustomTableEngine::VersionedCollapsingMergeTree {
                sign_col,
                version_col,
            } => {
                if sign_col == old_name {
                    *sign_col = new_name.to_string();
                }
                if version_col == old_name {
                    *version_col = new_name.to_string();
                }
            }
            CustomTableEngine::MergeTree | CustomTableEngine::AggregatingMergeTree => {}
        }
        state.schema.schema_version = state.schema.schema_version.saturating_add(1);
        state.rebuild_col_types();
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Clear a column's historical values by recording `col_cleared_before_seq[col_id] = next_seq`.
    /// Rows with `write_seq < cleared_seq` read as default/null while newer rows retain their values.
    pub fn clear_column(
        &self,
        table: &str,
        col_name: &str,
        if_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;

        let Some(col_id) = state
            .schema
            .columns
            .iter()
            .find(|c| c.name == col_name)
            .map(|c| c.col_id)
        else {
            if if_exists {
                return Ok(());
            }
            return Err(DbError::NotFound(format!(
                "column '{col_name}' not found in table '{table}'"
            )));
        };

        self.flush_state_locked(table, state, false)?;

        let cutoff = state.next_seq;
        state
            .schema
            .col_cleared_before_seq
            .insert(col_id, cutoff);
        state.schema.schema_version = state.schema.schema_version.saturating_add(1);
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Crash-safe durable row updates across memtable + `.ctseg` segments
    /// (`ALTER TABLE <table> UPDATE ... WHERE` / `UPDATE <table> SET ... WHERE`).
    /// Rewrites mutated segments atomically via `.ctseg` + `manifest.json` + WAL reset.
    #[allow(clippy::too_many_arguments)]
    pub fn update_where<F, P>(
        &self,
        table: &str,
        predicate: P,
        mutator: F,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<usize>
    where
        P: Fn(&CustomRow) -> bool,
        F: Fn(&mut CustomRow) -> Result<()>,
    {
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;

        // P0 #2: Flush any buffered memtable rows to durable `.ctseg` BEFORE
        // rewriting segments so advancing `next_seq` / `flushed_through_seq`
        // can NEVER skip unflushed WAL rows on restart!
        self.flush_state_locked(table, state, false)?;

        let declared_names: HashSet<String> = state
            .schema
            .columns
            .iter()
            .map(|c| c.name.clone())
            .collect();

        match &state.schema.engine {
            CustomTableEngine::ReplacingMergeTree {
                version_col,
                is_deleted_col,
            } => {
                let all_rows = read_all_rows_evolved_locked(state, true)?;
                let (live, _) = resolve_replacing_lww(
                    &all_rows,
                    &state.schema.order_by,
                    &state.col_types,
                    version_col.as_deref(),
                    is_deleted_col.as_deref(),
                );
                let mut updated_rows = Vec::with_capacity(live.len());
                let mut updated_count = 0usize;
                let mut next_seq = state.next_seq;
                for row in live {
                    if predicate(&row.data) {
                        let mut mutated = (*row.data).clone();
                        mutator(&mut mutated)?;
                        normalize_mutated_row(&mut mutated, &state.schema, &declared_names);
                        let seq = next_seq;
                        next_seq = next_seq.saturating_add(1);
                        updated_rows.push(StoredRow {
                            write_seq: seq,
                            data: Arc::new(mutated),
                        });
                        updated_count += 1;
                    } else {
                        updated_rows.push(row);
                    }
                }
                if updated_count == 0 {
                    return Ok(0);
                }
                state.next_seq = next_seq;
                self.replace_all_data_locked(table, state, &updated_rows)?;
                self.persist_catalog_locked(&guard)?;
                Ok(updated_count)
            }
            CustomTableEngine::MergeTree
            | CustomTableEngine::AggregatingMergeTree
            | CustomTableEngine::SummingMergeTree { .. }
            | CustomTableEngine::CollapsingMergeTree { .. }
            | CustomTableEngine::VersionedCollapsingMergeTree { .. } => {
                let table_dir = self.table_dir(table);
                fs::create_dir_all(&table_dir)?;

                let mut next_seq = state.next_seq;
                let mut next_seg_id = state.next_seg_id;
                let mut updated_count = 0usize;
                let mut new_segments: Vec<CtsegMeta> = Vec::with_capacity(state.segments.len());
                let mut old_paths_to_remove: Vec<PathBuf> = Vec::new();
                let mut written_new_paths: Vec<PathBuf> = Vec::new();

                // Check each segment independently; rewrite ONLY segments with matches!
                for seg in &state.segments {
                    let seg_rows = read_segment_rows_evolved(seg, &state.schema, None, true)?;
                    let mut seg_mutated = false;
                    let mut out_rows = Vec::with_capacity(seg_rows.len());
                    for row in seg_rows {
                        if predicate(&row.data) {
                            let mut mutated = (*row.data).clone();
                            if let Err(err) = mutator(&mut mutated) {
                                for p in &written_new_paths {
                                    let _ = remove_file_if_exists(p);
                                }
                                return Err(err);
                            }
                            normalize_mutated_row(&mut mutated, &state.schema, &declared_names);
                            let seq = next_seq;
                            next_seq = next_seq.saturating_add(1);
                            out_rows.push(StoredRow {
                                write_seq: seq,
                                data: Arc::new(mutated),
                            });
                            updated_count += 1;
                            seg_mutated = true;
                        } else {
                            out_rows.push(row);
                        }
                    }
                    if seg_mutated {
                        let new_id = next_seg_id;
                        next_seg_id = next_seg_id.saturating_add(1);
                        let new_path = ctseg_path_in(&table_dir, new_id);
                        let meta = match write_ctseg_file(
                            &new_path,
                            new_id,
                            &state.schema,
                            &out_rows,
                            next_seq,
                        ) {
                            Ok(m) => m,
                            Err(err) => {
                                for p in &written_new_paths {
                                    let _ = remove_file_if_exists(p);
                                }
                                return Err(err);
                            }
                        };
                        written_new_paths.push(new_path);
                        old_paths_to_remove.push(seg.path.clone());
                        new_segments.push(meta);
                    } else {
                        new_segments.push(seg.clone());
                    }
                }

                if updated_count == 0 {
                    return Ok(0);
                }

                let new_manifest = TableManifest {
                    active_seg_ids: new_segments.iter().map(|s| s.seg_id).collect(),
                    next_seg_id,
                    flushed_through_seq: next_seq,
                };
                if let Err(err) = write_table_manifest(&table_dir, &new_manifest) {
                    for p in &written_new_paths {
                        let _ = remove_file_if_exists(p);
                    }
                    return Err(err);
                }

                state.segments = new_segments;
                state.next_seg_id = next_seg_id;
                state.next_seq = next_seq;
                state.flushed_through_seq = next_seq;
                for old_p in old_paths_to_remove {
                    let _ = remove_file_if_exists(&old_p);
                }
                Ok(updated_count)
            }
        }
    }

    /// Execute `ALTER TABLE <table> DELETE WHERE <predicate>` synchronously and
    /// durably across `.ctseg` segments + memtable. For `ReplacingMergeTree`
    /// tables, evaluates `predicate` against resolved `FINAL` rows and removes
    /// all stored versions belonging to matching `order_by` keys so older
    /// versions can never resurrect.
    pub fn delete_where(
        &self,
        table: &str,
        predicate: impl Fn(&CustomRow) -> bool,
    ) -> Result<usize> {
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;

        let all_rows = read_all_rows_evolved_locked(state, true)?;
        let (surviving, deleted_count) = match &state.schema.engine {
            CustomTableEngine::ReplacingMergeTree {
                version_col,
                is_deleted_col,
            } => {
                let (live, _) = resolve_replacing_lww(
                    &all_rows,
                    &state.schema.order_by,
                    &state.col_types,
                    version_col.as_deref(),
                    is_deleted_col.as_deref(),
                );
                let mut doomed_keys: HashSet<String> = HashSet::new();
                let mut doomed_seqs: HashSet<u64> = HashSet::new();
                let mut count = 0usize;
                for row in &live {
                    if predicate(&row.data) {
                        count += 1;
                        if state.schema.order_by.is_empty() {
                            doomed_seqs.insert(row.write_seq);
                        } else {
                            doomed_keys.insert(order_by_key_canonical(
                                &row.data,
                                &state.schema.order_by,
                                &state.col_types,
                            ));
                        }
                    }
                }
                if count == 0 {
                    return Ok(0);
                }
                let remaining: Vec<StoredRow> = if state.schema.order_by.is_empty() {
                    all_rows
                        .into_iter()
                        .filter(|r| !doomed_seqs.contains(&r.write_seq))
                        .collect()
                } else {
                    let order_by = &state.schema.order_by;
                    let col_types = &state.col_types;
                    all_rows
                        .into_iter()
                        .filter(|r| {
                            let k = order_by_key_canonical(&r.data, order_by, col_types);
                            !doomed_keys.contains(&k)
                        })
                        .collect()
                };
                (remaining, count)
            }
            CustomTableEngine::MergeTree
            | CustomTableEngine::AggregatingMergeTree
            | CustomTableEngine::SummingMergeTree { .. }
            | CustomTableEngine::CollapsingMergeTree { .. }
            | CustomTableEngine::VersionedCollapsingMergeTree { .. } => {
                let before = all_rows.len();
                let remaining: Vec<StoredRow> = all_rows
                    .into_iter()
                    .filter(|r| !predicate(&r.data))
                    .collect();
                let removed = before.saturating_sub(remaining.len());
                if removed == 0 {
                    return Ok(0);
                }
                (remaining, removed)
            }
        };

        self.replace_all_data_locked(table, state, &surviving)?;
        if surviving.is_empty() {
            self.persist_catalog_locked(&guard)?;
        }
        Ok(deleted_count)
    }

    /// Rename `old_name` to `new_name`, rejecting reserved names and existing
    /// targets, renaming directory/WAL atomically, and updating `catalog.json`.
    pub fn rename_table(
        &self,
        old_name: &str,
        new_name: &str,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        validate_identifier(old_name)?;
        validate_identifier(new_name)?;
        if is_reserved_table_name(new_name) {
            return Err(DbError::InvalidArgument(format!(
                "cannot rename table to reserved built-in name '{new_name}'"
            )));
        }
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        {
            let state = guard
                .get(old_name)
                .ok_or_else(|| DbError::NotFound(format!("custom table '{old_name}' not found")))?;
            state
                .schema
                .check_owner_access(caller_role, is_admin, caller_tenant)?;
        }
        if old_name == new_name {
            return Ok(());
        }
        if guard.contains_key(new_name) {
            return Err(DbError::InvalidArgument(format!(
                "target table '{new_name}' already exists"
            )));
        }

        // Flush memtable before rename so data is cleanly on disk.
        if let Some(state) = guard.get_mut(old_name) {
            self.flush_state_locked(old_name, state, false)?;
        }

        let old_dir = self.table_dir(old_name);
        let new_dir = self.table_dir(new_name);
        if old_dir.exists() {
            fs::rename(&old_dir, &new_dir)?;
        } else {
            fs::create_dir_all(&new_dir)?;
        }
        let old_wal = self.wal_path(old_name);
        let new_wal = self.wal_path(new_name);
        if old_wal.exists() {
            fs::rename(&old_wal, &new_wal)?;
        }
        let old_snap = self.snap_path(old_name);
        let new_snap = self.snap_path(new_name);
        if old_snap.exists() {
            fs::rename(&old_snap, &new_snap)?;
        }

        let mut state = guard.remove(old_name).unwrap();
        state.schema.name = new_name.to_string();
        for seg in &mut state.segments {
            seg.path = ctseg_path_in(&new_dir, seg.seg_id);
        }
        guard.insert(new_name.to_string(), state);
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Truncate all rows and segments of `table` while preserving its schema.
    pub fn truncate_table(
        &self,
        table: &str,
        if_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        validate_identifier(table)?;
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(state) = guard.get_mut(table) else {
            if if_exists {
                return Ok(());
            }
            return Err(DbError::NotFound(format!(
                "custom table '{table}' not found"
            )));
        };
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;

        let old_paths: Vec<PathBuf> = state.segments.iter().map(|s| s.path.clone()).collect();
        state.memtable.clear();
        state.segments.clear();
        state.flushed_through_seq = state.next_seq;
        state.wal_frames = 0;
        state.wal_bytes = WAL_HEADER_LEN as u64;

        let table_dir = self.table_dir(table);
        fs::create_dir_all(&table_dir)?;
        write_table_manifest(&table_dir, &state.manifest())?;
        self.persist_catalog_locked(&guard)?;

        for p in old_paths {
            let _ = remove_file_if_exists(&p);
        }
        remove_file_if_exists(&self.snap_path(table))?;
        init_wal_file(&self.wal_path(table))?;
        Ok(())
    }

    /// Merge all `.ctseg` segments + memtable into a single deduplicated,
    /// schema-materialized `.ctseg` (`OPTIMIZE TABLE <table> FINAL`), physically
    /// reclaiming dropped columns and purging `ReplacingMergeTree` tombstones.
    pub fn compact_table(&self, table: &str) -> Result<CustomTableCompactionReport> {
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;

        let rows_before = state.total_row_count();
        let all_rows = read_all_rows_evolved_locked(state, true)?;
        let (compacted, tombstones_purged) = if state.schema.engine.has_final_merge_semantics() {
            resolve_engine_final(&all_rows, &state.schema, &state.col_types)
        } else {
            (all_rows, 0)
        };
        let rows_after = compacted.len();

        let table_name = state.schema.name.clone();
        self.replace_all_data_locked(table, state, &compacted)?;
        if compacted.is_empty() {
            self.persist_catalog_locked(&guard)?;
        }

        Ok(CustomTableCompactionReport {
            table: table_name,
            rows_before,
            rows_after,
            tombstones_purged,
        })
    }

    // =========================================================================
    // ClickHouse Table Metadata Maintenance (Indexes, Projections, TTL, Settings)
    // =========================================================================

    /// Add a skipping `INDEX` definition to `table`, persisting `catalog.json`.
    #[allow(clippy::too_many_arguments)]
    pub fn add_index(
        &self,
        table: &str,
        index: CustomIndexDef,
        if_not_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        validate_identifier(&index.name)?;
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;

        if state.schema.indexes.iter().any(|idx| idx.name == index.name) {
            if if_not_exists {
                return Ok(());
            }
            return Err(DbError::InvalidArgument(format!(
                "index '{}' already exists on table '{table}'",
                index.name
            )));
        }
        state.schema.indexes.push(index);
        state.schema.schema_version = state.schema.schema_version.saturating_add(1);
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Drop a skipping `INDEX` definition from `table`, persisting `catalog.json`.
    pub fn drop_index(
        &self,
        table: &str,
        index_name: &str,
        if_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;

        let Some(pos) = state
            .schema
            .indexes
            .iter()
            .position(|idx| idx.name == index_name)
        else {
            if if_exists {
                return Ok(());
            }
            return Err(DbError::NotFound(format!(
                "index '{index_name}' not found on table '{table}'"
            )));
        };
        state.schema.indexes.remove(pos);
        state.schema.schema_version = state.schema.schema_version.saturating_add(1);
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Materialize a declared skipping `INDEX` on `table` (flushing buffered
    /// memtable rows into indexed `.ctseg` segments with zone maps).
    pub fn materialize_index(
        &self,
        table: &str,
        index_name: &str,
        if_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;

        if !state.schema.indexes.iter().any(|idx| idx.name == index_name) {
            if if_exists {
                return Ok(());
            }
            return Err(DbError::NotFound(format!(
                "index '{index_name}' not found on table '{table}'"
            )));
        }
        self.flush_state_locked(table, state, false)?;
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Clear a declared skipping `INDEX` on `table` (validates ownership & existence).
    pub fn clear_index(
        &self,
        table: &str,
        index_name: &str,
        if_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        let guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;
        if !state.schema.indexes.iter().any(|idx| idx.name == index_name) {
            if if_exists {
                return Ok(());
            }
            return Err(DbError::NotFound(format!(
                "index '{index_name}' not found on table '{table}'"
            )));
        }
        Ok(())
    }

    /// Add a `PROJECTION` definition to `table`, persisting `catalog.json`.
    #[allow(clippy::too_many_arguments)]
    pub fn add_projection(
        &self,
        table: &str,
        projection: CustomProjectionDef,
        if_not_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        validate_identifier(&projection.name)?;
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;

        if state
            .schema
            .projections
            .iter()
            .any(|p| p.name == projection.name)
        {
            if if_not_exists {
                return Ok(());
            }
            return Err(DbError::InvalidArgument(format!(
                "projection '{}' already exists on table '{table}'",
                projection.name
            )));
        }
        state.schema.projections.push(projection);
        state.schema.schema_version = state.schema.schema_version.saturating_add(1);
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Drop a `PROJECTION` definition from `table`, persisting `catalog.json`.
    pub fn drop_projection(
        &self,
        table: &str,
        projection_name: &str,
        if_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;

        let Some(pos) = state
            .schema
            .projections
            .iter()
            .position(|p| p.name == projection_name)
        else {
            if if_exists {
                return Ok(());
            }
            return Err(DbError::NotFound(format!(
                "projection '{projection_name}' not found on table '{table}'"
            )));
        };
        state.schema.projections.remove(pos);
        state.schema.schema_version = state.schema.schema_version.saturating_add(1);
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Materialize a declared `PROJECTION` on `table` (flushing memtable to disk).
    pub fn materialize_projection(
        &self,
        table: &str,
        projection_name: &str,
        if_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;

        if !state
            .schema
            .projections
            .iter()
            .any(|p| p.name == projection_name)
        {
            if if_exists {
                return Ok(());
            }
            return Err(DbError::NotFound(format!(
                "projection '{projection_name}' not found on table '{table}'"
            )));
        }
        self.flush_state_locked(table, state, false)?;
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Clear a declared `PROJECTION` on `table` (validates ownership & existence).
    pub fn clear_projection(
        &self,
        table: &str,
        projection_name: &str,
        if_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        let guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;
        if !state
            .schema
            .projections
            .iter()
            .any(|p| p.name == projection_name)
        {
            if if_exists {
                return Ok(());
            }
            return Err(DbError::NotFound(format!(
                "projection '{projection_name}' not found on table '{table}'"
            )));
        }
        Ok(())
    }

    /// Set or replace `table`'s ClickHouse `TTL` expression and persist `catalog.json`.
    pub fn modify_ttl(
        &self,
        table: &str,
        ttl_expr: &str,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        let trimmed = ttl_expr.trim();
        if trimmed.is_empty() {
            return Err(DbError::InvalidArgument(
                "TTL expression must not be empty".into(),
            ));
        }
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;
        state.schema.ttl = Some(trimmed.to_string());
        state.schema.schema_version = state.schema.schema_version.saturating_add(1);
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Remove `table`'s ClickHouse `TTL` policy (`ALTER TABLE <table> REMOVE TTL`)
    /// and persist `catalog.json`.
    pub fn remove_ttl(
        &self,
        table: &str,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;
        state.schema.ttl = None;
        state.schema.schema_version = state.schema.schema_version.saturating_add(1);
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Update a ClickHouse table `SETTING` (`ALTER TABLE <table> MODIFY SETTING k = v`)
    /// and persist `catalog.json`.
    pub fn modify_setting(
        &self,
        table: &str,
        key: &str,
        value: &str,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        let key_trimmed = key.trim();
        if key_trimmed.is_empty() {
            return Err(DbError::InvalidArgument(
                "setting key must not be empty".into(),
            ));
        }
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;
        let val_trimmed = value.trim().to_string();
        if key_trimmed.eq_ignore_ascii_case("allow_extra_columns") {
            state.schema.allow_extra_columns =
                val_trimmed == "1" || val_trimmed.eq_ignore_ascii_case("true");
        }
        state
            .schema
            .settings
            .insert(key_trimmed.to_string(), val_trimmed);
        state.schema.schema_version = state.schema.schema_version.saturating_add(1);
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Update `table`'s ClickHouse `COMMENT '...'` and persist `catalog.json`.
    pub fn modify_comment(
        &self,
        table: &str,
        comment: &str,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get_mut(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
        state
            .schema
            .check_owner_access(caller_role, is_admin, caller_tenant)?;
        state.schema.comment = if comment.is_empty() {
            None
        } else {
            Some(comment.to_string())
        };
        state.schema.schema_version = state.schema.schema_version.saturating_add(1);
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    // =========================================================================
    // Integrity Checking (`CHECK TABLE`), `system.parts`, & `SHOW CREATE TABLE`
    // =========================================================================

    /// Verify on-disk integrity of EVERY `.ctseg` segment (header/directory CRC32C,
    /// full-file CRC32C footer, per-column block CRC32C + LZ4 decompression),
    /// `manifest.json`, and `.wal` frames for `table`.
    pub fn check_table(&self, table: &str) -> Result<Vec<TableCheckPartReport>> {
        let guard = self
            .tables
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let state = guard
            .get(table)
            .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;

        let mut reports = Vec::new();
        let table_dir = self.table_dir(table);

        // 1. Verify `manifest.json` if present (or if table has flushed segments).
        let manifest_path = manifest_path_in(&table_dir);
        if manifest_path.exists() {
            let bytes = fs::metadata(&manifest_path).map(|m| m.len()).unwrap_or(0);
            match fs::read_to_string(&manifest_path)
                .map_err(DbError::Io)
                .and_then(|s| json::parse(&s))
                .and_then(|v| TableManifest::from_json(&v))
            {
                Ok(manifest) => {
                    let missing: Vec<u64> = manifest
                        .active_seg_ids
                        .iter()
                        .copied()
                        .filter(|id| !ctseg_path_in(&table_dir, *id).exists())
                        .collect();
                    if missing.is_empty() {
                        reports.push(TableCheckPartReport {
                            part_name: "manifest.json".to_string(),
                            passed: true,
                            rows: 0,
                            bytes,
                            message: format!(
                                "OK ({} active segments)",
                                manifest.active_seg_ids.len()
                            ),
                        });
                    } else {
                        reports.push(TableCheckPartReport {
                            part_name: "manifest.json".to_string(),
                            passed: false,
                            rows: 0,
                            bytes,
                            message: format!("missing referenced segments: {missing:?}"),
                        });
                    }
                }
                Err(err) => {
                    reports.push(TableCheckPartReport {
                        part_name: "manifest.json".to_string(),
                        passed: false,
                        rows: 0,
                        bytes,
                        message: format!("corrupt manifest.json: {err}"),
                    });
                }
            }
        } else if !state.segments.is_empty() {
            reports.push(TableCheckPartReport {
                part_name: "manifest.json".to_string(),
                passed: false,
                rows: 0,
                bytes: 0,
                message: "manifest.json missing while table has active segments".to_string(),
            });
        }

        // 2. Verify EVERY `.ctseg` segment file thoroughly (header/dir CRC32C,
        //    full-file CRC32C footer, every column block CRC32C + LZ4 decode).
        for seg in &state.segments {
            reports.push(check_ctseg_file_integrity(&seg.path, seg.row_count));
        }

        // 3. Verify `.wal` file CRC32C frames if present on disk.
        let wal_path = self.wal_path(table);
        if wal_path.exists() {
            reports.push(check_wal_file_integrity(&wal_path, table));
        }

        Ok(reports)
    }

    /// List active storage parts (`.ctseg` segments + buffered memtable if non-empty)
    /// across all custom tables or a single `table`, powering `system.parts`.
    pub fn list_parts(&self, table: Option<&str>) -> Vec<CustomPartInfo> {
        let Ok(guard) = self.tables.read() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (name, state) in guard.iter() {
            if let Some(filter) = table
                && name != filter
            {
                continue;
            }
            let db = if state.schema.database.is_empty() {
                "default".to_string()
            } else {
                state.schema.database.clone()
            };
            for seg in &state.segments {
                let part_name = seg
                    .path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("seg_{:06}.ctseg", seg.seg_id));
                out.push(CustomPartInfo {
                    database: db.clone(),
                    table: name.clone(),
                    name: part_name,
                    active: true,
                    rows: seg.row_count,
                    bytes_on_disk: seg.file_len,
                    compression_codec: "LZ4".to_string(),
                    schema_version: seg.schema_version,
                });
            }
            if !state.memtable.is_empty() {
                out.push(CustomPartInfo {
                    database: db,
                    table: name.clone(),
                    name: "memtable".to_string(),
                    active: true,
                    rows: state.memtable.len() as u64,
                    bytes_on_disk: state.wal_bytes,
                    compression_codec: "NONE".to_string(),
                    schema_version: state.schema.schema_version,
                });
            }
        }
        out.sort_by(|a, b| {
            a.database
                .cmp(&b.database)
                .then_with(|| a.table.cmp(&b.table))
                .then_with(|| a.name.cmp(&b.name))
        });
        out
    }

    /// Reconstruct exact runnable ClickHouse `CREATE TABLE` DDL for `table`,
    /// including columns, defaults/materialized/alias, codecs, comments,
    /// indexes, projections, engine, `PARTITION BY`, `PRIMARY KEY`, `ORDER BY`,
    /// `TTL`, `SETTINGS`, and table `COMMENT`.
    pub fn show_create_table(&self, table: &str) -> Result<String> {
        let schema = self.describe_table(table)?;
        Ok(format_create_table_ddl(&schema))
    }

    /// Export the entire custom-table store (evolved schemas + all `.ctseg` &
    /// memtable rows) as deterministic JSON bytes for stateless S3 state-object
    /// persistence.
    pub fn export_state_bytes(&self) -> Result<Vec<u8>> {
        let guard = self
            .tables
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut names: Vec<&String> = guard.keys().collect();
        names.sort();
        let mut entries = Vec::with_capacity(names.len());
        for name in names {
            let st = &guard[name];
            let all_rows = read_all_rows_evolved_locked(st, true)?;
            let mut obj = BTreeMap::new();
            obj.insert("schema".into(), st.schema.to_json());
            obj.insert("next_seq".into(), JsonValue::Int(st.next_seq as i64));
            obj.insert(
                "flushed_through_seq".into(),
                JsonValue::Int(st.flushed_through_seq as i64),
            );
            obj.insert(
                "rows".into(),
                JsonValue::Array(all_rows.iter().map(|r| r.to_json()).collect()),
            );
            entries.push(JsonValue::Object(obj));
        }
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(2));
        root.insert("tables".into(), JsonValue::Array(entries));
        Ok(JsonValue::Object(root).to_canonical_string().into_bytes())
    }

    /// Hydrate custom tables from bytes produced by [`Self::export_state_bytes`],
    /// writing rows directly into compressed `.ctseg` segments on disk.
    pub fn import_state_bytes(&self, bytes: &[u8]) -> Result<()> {
        let text = std::str::from_utf8(bytes).map_err(|e| DbError::Corruption(e.to_string()))?;
        let parsed = json::parse(text)?;
        let mut imported: Vec<(CustomTableSchema, u64, Vec<StoredRow>)> = Vec::new();
        if let Some(arr) = parsed.get("tables").and_then(|x| x.as_array()) {
            for item in arr {
                let schema_val = item
                    .get("schema")
                    .ok_or_else(|| DbError::Corruption("exported table missing schema".into()))?;
                let mut schema = CustomTableSchema::from_json(schema_val)?;
                validate_identifier(&schema.name)?;
                schema.ensure_col_ids();
                let mut next_seq = item.get("next_seq").and_then(|x| x.as_u64()).unwrap_or(1);
                let mut rows = Vec::new();
                if let Some(rarr) = item.get("rows").and_then(|x| x.as_array()) {
                    for r in rarr {
                        let sr = StoredRow::from_json(r)?;
                        if sr.write_seq >= next_seq {
                            next_seq = sr.write_seq.saturating_add(1);
                        }
                        rows.push(sr);
                    }
                }
                imported.push((schema, next_seq.max(1), rows));
            }
        }

        let mut guard = self
            .tables
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        // Clean up files of previously existing tables.
        let old_names: Vec<String> = guard.keys().cloned().collect();
        for old_name in old_names {
            remove_file_if_exists(&self.snap_path(&old_name))?;
            remove_file_if_exists(&self.wal_path(&old_name))?;
            remove_dir_if_exists(&self.table_dir(&old_name))?;
        }

        let mut new_tables = HashMap::new();
        for (schema, next_seq, rows) in imported {
            let name = schema.name.clone();
            let table_dir = self.table_dir(&name);
            remove_dir_if_exists(&table_dir)?;
            fs::create_dir_all(&table_dir)?;

            let mut segments = Vec::new();
            let mut next_seg_id = 1u64;
            if !rows.is_empty() {
                let seg_path = ctseg_path_in(&table_dir, next_seg_id);
                let meta = write_ctseg_file(&seg_path, next_seg_id, &schema, &rows, next_seq)?;
                segments.push(meta);
                next_seg_id += 1;
            }
            let manifest = TableManifest {
                active_seg_ids: segments.iter().map(|s| s.seg_id).collect(),
                next_seg_id,
                flushed_through_seq: next_seq,
            };
            write_table_manifest(&table_dir, &manifest)?;
            init_wal_file(&self.wal_path(&name))?;

            new_tables.insert(
                name,
                TableState::new(
                    schema,
                    Vec::new(),
                    segments,
                    next_seg_id,
                    next_seq,
                    next_seq,
                    0,
                    WAL_HEADER_LEN as u64,
                ),
            );
        }

        *guard = new_tables;
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------------

    fn table_dir(&self, table: &str) -> PathBuf {
        self.root_dir.join(table)
    }

    fn snap_path(&self, table: &str) -> PathBuf {
        self.root_dir.join(format!("{table}.snap"))
    }

    fn wal_path(&self, table: &str) -> PathBuf {
        self.root_dir.join(format!("{table}.wal"))
    }

    /// Flush `state.memtable` into one or more immutable `.ctseg` segments,
    /// atomically update `manifest.json`, clear `state.memtable`, and reset `.wal`.
    fn flush_state_locked(
        &self,
        table: &str,
        state: &mut TableState,
        chunk_by_max: bool,
    ) -> Result<()> {
        if state.memtable.is_empty() {
            return Ok(());
        }
        let table_dir = self.table_dir(table);
        fs::create_dir_all(&table_dir)?;

        let chunk_size = if chunk_by_max {
            self.memtable_max_rows.load(AtomicOrdering::Relaxed).max(1)
        } else {
            state.memtable.len()
        };

        let mut new_metas = Vec::new();
        let mut written_paths: Vec<PathBuf> = Vec::new();
        let mut next_seg_id = state.next_seg_id;
        let total = state.memtable.len();
        let mut offset = 0usize;
        while offset < total {
            let end = (offset + chunk_size).min(total);
            let slice = &state.memtable[offset..end];
            let chunk_next_seq = if end == total {
                state.next_seq
            } else {
                slice
                    .iter()
                    .map(|r| r.write_seq)
                    .max()
                    .unwrap_or(0)
                    .saturating_add(1)
            };
            let seg_id = next_seg_id;
            next_seg_id = next_seg_id.saturating_add(1);
            let seg_path = ctseg_path_in(&table_dir, seg_id);
            let meta = match write_ctseg_file(&seg_path, seg_id, &state.schema, slice, chunk_next_seq) {
                Ok(m) => m,
                Err(err) => {
                    for p in &written_paths {
                        let _ = remove_file_if_exists(p);
                    }
                    return Err(err);
                }
            };
            written_paths.push(seg_path);
            new_metas.push(meta);
            offset = end;
        }

        // Persist manifest BEFORE mutating in-memory `segments` / `flushed_through_seq` / `memtable`.
        let new_manifest = TableManifest {
            active_seg_ids: state
                .segments
                .iter()
                .chain(new_metas.iter())
                .map(|s| s.seg_id)
                .collect(),
            next_seg_id,
            flushed_through_seq: state.next_seq,
        };
        if let Err(err) = write_table_manifest(&table_dir, &new_manifest) {
            for p in &written_paths {
                let _ = remove_file_if_exists(p);
            }
            return Err(err);
        }

        state.segments.extend(new_metas);
        state.next_seg_id = next_seg_id;
        state.flushed_through_seq = state.next_seq;
        state.memtable.clear();
        init_wal_file(&self.wal_path(table))?;
        state.wal_frames = 0;
        state.wal_bytes = WAL_HEADER_LEN as u64;
        Ok(())
    }

    /// Atomically replace all segments + memtable of `table` with `rows` in a
    /// single new `.ctseg` (or 0 segments if `rows` is empty), update manifest,
    /// remove old `.ctseg` files, and reset `.wal`.
    fn replace_all_data_locked(
        &self,
        table: &str,
        state: &mut TableState,
        rows: &[StoredRow],
    ) -> Result<()> {
        let table_dir = self.table_dir(table);
        fs::create_dir_all(&table_dir)?;

        let old_paths: Vec<PathBuf> = state.segments.iter().map(|s| s.path.clone()).collect();
        let mut new_segments = Vec::new();
        let mut next_seg_id = state.next_seg_id;
        let mut written_path: Option<PathBuf> = None;
        if !rows.is_empty() {
            let seg_id = next_seg_id;
            next_seg_id = next_seg_id.saturating_add(1);
            let seg_path = ctseg_path_in(&table_dir, seg_id);
            let meta = write_ctseg_file(&seg_path, seg_id, &state.schema, rows, state.next_seq)?;
            written_path = Some(seg_path);
            new_segments.push(meta);
        }

        let new_manifest = TableManifest {
            active_seg_ids: new_segments.iter().map(|s| s.seg_id).collect(),
            next_seg_id,
            flushed_through_seq: state.next_seq,
        };
        if let Err(err) = write_table_manifest(&table_dir, &new_manifest) {
            if let Some(ref p) = written_path {
                let _ = remove_file_if_exists(p);
            }
            return Err(err);
        }

        state.segments = new_segments;
        state.next_seg_id = next_seg_id;
        state.memtable.clear();
        state.flushed_through_seq = state.next_seq;

        for old_p in old_paths {
            let _ = remove_file_if_exists(&old_p);
        }
        remove_file_if_exists(&self.snap_path(table))?;
        init_wal_file(&self.wal_path(table))?;
        state.wal_frames = 0;
        state.wal_bytes = WAL_HEADER_LEN as u64;
        Ok(())
    }

    fn persist_catalog_locked(&self, tables: &HashMap<String, TableState>) -> Result<()> {
        let mut sorted: Vec<&TableState> = tables.values().collect();
        sorted.sort_by(|a, b| a.schema.name.cmp(&b.schema.name));
        let mut entries = Vec::with_capacity(sorted.len());
        for st in sorted {
            let mut obj = match st.schema.to_json() {
                JsonValue::Object(m) => m,
                _ => BTreeMap::new(),
            };
            obj.insert(
                "flushed_through_seq".into(),
                JsonValue::Int(st.flushed_through_seq as i64),
            );
            entries.push(JsonValue::Object(obj));
        }
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(2));
        root.insert("tables".into(), JsonValue::Array(entries));
        let payload = JsonValue::Object(root).to_canonical_string();
        atomic_write_bytes(&self.root_dir.join("catalog.json"), payload.as_bytes())
    }
}

fn normalize_mutated_row(
    row: &mut CustomRow,
    schema: &CustomTableSchema,
    declared_names: &HashSet<String>,
) {
    if !schema.allow_extra_columns {
        row.retain(|k, _| declared_names.contains(k));
    }
    for col in &schema.columns {
        if let Some(existing) = row.get(&col.name) {
            let coerced = col.col_type.coerce_value(existing);
            row.insert(col.name.clone(), coerced);
        }
    }
}

fn ctseg_path_in(table_dir: &Path, seg_id: u64) -> PathBuf {
    table_dir.join(format!("seg_{seg_id:06}.ctseg"))
}

fn manifest_path_in(table_dir: &Path) -> PathBuf {
    table_dir.join("manifest.json")
}

fn write_table_manifest(table_dir: &Path, manifest: &TableManifest) -> Result<()> {
    let payload = manifest.to_json().to_canonical_string();
    atomic_write_bytes(&manifest_path_in(table_dir), payload.as_bytes())
}

fn parse_seg_id_from_filename(name: &str) -> Option<u64> {
    let stem = name.strip_prefix("seg_")?.strip_suffix(".ctseg")?;
    stem.parse::<u64>().ok()
}

fn load_table_segments(
    table_dir: &Path,
    table_name: &str,
) -> Result<(Vec<CtsegMeta>, u64, u64)> {
    if !table_dir.exists() {
        return Ok((Vec::new(), 1, 1));
    }
    let mpath = manifest_path_in(table_dir);
    let manifest = if mpath.exists() {
        match fs::read_to_string(&mpath)
            .map_err(DbError::Io)
            .and_then(|s| json::parse(&s))
            .and_then(|v| TableManifest::from_json(&v))
        {
            Ok(m) => Some(m),
            Err(err) => {
                quarantine_corrupt_file(
                    &mpath,
                    &format!("custom table '{table_name}' manifest: {err}"),
                );
                None
            }
        }
    } else {
        None
    };

    let mut segments = Vec::new();
    let mut max_seg_id = 0u64;
    let mut flushed_seq = 1u64;

    if let Some(m) = manifest {
        flushed_seq = m.flushed_through_seq;
        max_seg_id = m.next_seg_id.saturating_sub(1);
        let active_set: HashSet<u64> = m.active_seg_ids.iter().copied().collect();
        for seg_id in &m.active_seg_ids {
            max_seg_id = max_seg_id.max(*seg_id);
            let p = ctseg_path_in(table_dir, *seg_id);
            if !p.exists() {
                continue;
            }
            match open_ctseg_meta(&p) {
                Ok(meta) => {
                    flushed_seq = flushed_seq.max(meta.next_write_seq);
                    segments.push(meta);
                }
                Err(err) => {
                    quarantine_corrupt_file(
                        &p,
                        &format!("custom table '{table_name}' segment {seg_id}: {err}"),
                    );
                }
            }
        }
        // Clean up any unreferenced orphan `.ctseg` left by a crash after manifest rename.
        if let Ok(rd) = fs::read_dir(table_dir) {
            for entry in rd.flatten() {
                let fname = entry.file_name();
                if let Some(s) = fname.to_str()
                    && let Some(id) = parse_seg_id_from_filename(s)
                    && !active_set.contains(&id)
                {
                    let _ = remove_file_if_exists(&entry.path());
                }
            }
        }
    } else if let Ok(rd) = fs::read_dir(table_dir) {
        let mut found: Vec<(u64, PathBuf)> = Vec::new();
        for entry in rd.flatten() {
            let fname = entry.file_name();
            if let Some(s) = fname.to_str()
                && let Some(id) = parse_seg_id_from_filename(s)
            {
                found.push((id, entry.path()));
            }
        }
        found.sort_by_key(|(id, _)| *id);
        for (id, p) in found {
            max_seg_id = max_seg_id.max(id);
            match open_ctseg_meta(&p) {
                Ok(meta) => {
                    flushed_seq = flushed_seq.max(meta.next_write_seq);
                    segments.push(meta);
                }
                Err(err) => {
                    quarantine_corrupt_file(
                        &p,
                        &format!("custom table '{table_name}' segment {id}: {err}"),
                    );
                }
            }
        }
    }

    Ok((segments, max_seg_id.saturating_add(1).max(1), flushed_seq))
}

fn load_catalog_entries(catalog_path: &Path) -> Result<Vec<(CustomTableSchema, u64)>> {
    let raw = fs::read_to_string(catalog_path)?;
    let parsed = json::parse(&raw)?;
    let mut list = Vec::new();
    if let Some(arr) = parsed.get("tables").and_then(|x| x.as_array()) {
        for (idx, item) in arr.iter().enumerate() {
            let schema = match CustomTableSchema::from_json(item) {
                Ok(s) => s,
                Err(err) => {
                    let tname = item
                        .get("name")
                        .and_then(|x| x.as_str())
                        .unwrap_or("<unknown>");
                    eprintln!(
                        "[trajectdb] WARN: skipping corrupt custom table catalog entry #{idx} ('{tname}') in '{}': {err}",
                        catalog_path.display()
                    );
                    continue;
                }
            };
            let flushed_seq = item
                .get("flushed_through_seq")
                .and_then(|x| x.as_u64())
                .unwrap_or(1)
                .max(1);
            list.push((schema, flushed_seq));
        }
    }
    Ok(list)
}

// =============================================================================
// `.ctseg` Columnar Segment Writer, Reader, Zone-Map Pruning & Schema-on-Read
// =============================================================================

fn compute_zone_map(values: &[&JsonValue], col_type: &CustomColType) -> (Option<ZoneMapRange>, u32) {
    let mut non_null = 0u32;
    for v in values {
        if !matches!(v, JsonValue::Null) {
            non_null += 1;
        }
    }
    let Some(kind) = col_type.zone_map_kind() else {
        return (None, non_null);
    };
    if non_null == 0 {
        return (None, 0);
    }
    let zm = match kind {
        ZoneMapKind::Int => {
            let mut min_v: Option<i64> = None;
            let mut max_v: Option<i64> = None;
            for v in values {
                if matches!(v, JsonValue::Null) {
                    continue;
                }
                let Some(n) = v.as_i64() else {
                    return (None, non_null);
                };
                min_v = Some(min_v.map_or(n, |cur| cur.min(n)));
                max_v = Some(max_v.map_or(n, |cur| cur.max(n)));
            }
            min_v.zip(max_v).map(|(min, max)| ZoneMapRange::Int { min, max })
        }
        ZoneMapKind::UInt => {
            let mut min_v: Option<u64> = None;
            let mut max_v: Option<u64> = None;
            for v in values {
                if matches!(v, JsonValue::Null) {
                    continue;
                }
                let Some(n) = v.as_u64() else {
                    return (None, non_null);
                };
                min_v = Some(min_v.map_or(n, |cur| cur.min(n)));
                max_v = Some(max_v.map_or(n, |cur| cur.max(n)));
            }
            min_v.zip(max_v).map(|(min, max)| ZoneMapRange::UInt { min, max })
        }
        ZoneMapKind::Float => {
            let mut min_v: Option<f64> = None;
            let mut max_v: Option<f64> = None;
            for v in values {
                if matches!(v, JsonValue::Null) {
                    continue;
                }
                let Some(n) = v.as_f64().filter(|f| f.is_finite()) else {
                    return (None, non_null);
                };
                min_v = Some(min_v.map_or(n, |cur| cur.min(n)));
                max_v = Some(max_v.map_or(n, |cur| cur.max(n)));
            }
            min_v.zip(max_v).map(|(min, max)| ZoneMapRange::Float { min, max })
        }
        ZoneMapKind::Str => {
            let mut min_v: Option<&str> = None;
            let mut max_v: Option<&str> = None;
            for v in values {
                if matches!(v, JsonValue::Null) {
                    continue;
                }
                let Some(s) = v.as_str() else {
                    return (None, non_null);
                };
                min_v = Some(min_v.map_or(s, |cur| if s < cur { s } else { cur }));
                max_v = Some(max_v.map_or(s, |cur| if s > cur { s } else { cur }));
            }
            min_v
                .zip(max_v)
                .map(|(min, max)| ZoneMapRange::Str {
                    min: min.to_string(),
                    max: max.to_string(),
                })
        }
    };
    (zm, non_null)
}

fn encode_json_column(values: &[&JsonValue]) -> Vec<u8> {
    let n = values.len();
    let bitmap_len = n.div_ceil(8);

    // Try dense typed encodings first for maximum compression & zero JSON parse on read.
    let all_int_or_null = values
        .iter()
        .all(|v| matches!(v, JsonValue::Null | JsonValue::Int(_)));
    if all_int_or_null && values.iter().any(|v| matches!(v, JsonValue::Int(_))) {
        let mut buf = Vec::with_capacity(1 + bitmap_len + n * 8);
        buf.push(COL_ENC_INT64);
        let mut bitmap = vec![0u8; bitmap_len];
        for (i, v) in values.iter().enumerate() {
            if matches!(v, JsonValue::Null) {
                bitmap[i / 8] |= 1u8 << (i % 8);
            }
        }
        buf.extend_from_slice(&bitmap);
        for v in values {
            let x = match v {
                JsonValue::Int(i) => *i,
                _ => 0,
            };
            buf.extend_from_slice(&x.to_le_bytes());
        }
        return buf;
    }

    let all_float_or_null = values
        .iter()
        .all(|v| matches!(v, JsonValue::Null | JsonValue::Float(_)));
    if all_float_or_null && values.iter().any(|v| matches!(v, JsonValue::Float(_))) {
        let mut buf = Vec::with_capacity(1 + bitmap_len + n * 8);
        buf.push(COL_ENC_FLOAT64);
        let mut bitmap = vec![0u8; bitmap_len];
        for (i, v) in values.iter().enumerate() {
            if matches!(v, JsonValue::Null) {
                bitmap[i / 8] |= 1u8 << (i % 8);
            }
        }
        buf.extend_from_slice(&bitmap);
        for v in values {
            let x = match v {
                JsonValue::Float(f) => *f,
                _ => 0.0,
            };
            buf.extend_from_slice(&x.to_bits().to_le_bytes());
        }
        return buf;
    }

    let all_bool_or_null = values
        .iter()
        .all(|v| matches!(v, JsonValue::Null | JsonValue::Bool(_)));
    if all_bool_or_null && values.iter().any(|v| matches!(v, JsonValue::Bool(_))) {
        let mut buf = Vec::with_capacity(1 + bitmap_len * 2);
        buf.push(COL_ENC_BOOL);
        let mut null_bm = vec![0u8; bitmap_len];
        let mut val_bm = vec![0u8; bitmap_len];
        for (i, v) in values.iter().enumerate() {
            match v {
                JsonValue::Null => null_bm[i / 8] |= 1u8 << (i % 8),
                JsonValue::Bool(true) => val_bm[i / 8] |= 1u8 << (i % 8),
                _ => {}
            }
        }
        buf.extend_from_slice(&null_bm);
        buf.extend_from_slice(&val_bm);
        return buf;
    }

    let all_str_or_null = values
        .iter()
        .all(|v| matches!(v, JsonValue::Null | JsonValue::String(_)));
    if all_str_or_null {
        let mut buf = Vec::with_capacity(1 + bitmap_len + n * 16);
        buf.push(COL_ENC_STRING);
        let mut null_bm = vec![0u8; bitmap_len];
        for (i, v) in values.iter().enumerate() {
            if matches!(v, JsonValue::Null) {
                null_bm[i / 8] |= 1u8 << (i % 8);
            }
        }
        buf.extend_from_slice(&null_bm);
        for v in values {
            if let JsonValue::String(s) = v {
                let bytes = s.as_bytes();
                buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                buf.extend_from_slice(bytes);
            }
        }
        return buf;
    }

    // General lossless fallback (JSON, Dynamic, Map, Array, mixed types, u64 > i64::MAX).
    let mut buf = Vec::with_capacity(1 + n * 16);
    buf.push(COL_ENC_JSON_LINES);
    for v in values {
        if matches!(v, JsonValue::Null) {
            buf.extend_from_slice(&0u32.to_le_bytes());
        } else {
            let s = v.to_canonical_string();
            let b = s.as_bytes();
            buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
            buf.extend_from_slice(b);
        }
    }
    buf
}

fn encode_u64_seq_column(seqs: &[u64]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + seqs.len() * 8);
    buf.push(COL_ENC_U64_SEQ);
    for &s in seqs {
        buf.extend_from_slice(&s.to_le_bytes());
    }
    buf
}

fn encode_extra_column(extras: &[BTreeMap<String, JsonValue>]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + extras.len() * 8);
    buf.push(COL_ENC_JSON_LINES);
    for m in extras {
        if m.is_empty() {
            buf.extend_from_slice(&0u32.to_le_bytes());
        } else {
            let s = JsonValue::Object(m.clone()).to_canonical_string();
            let b = s.as_bytes();
            buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
            buf.extend_from_slice(b);
        }
    }
    buf
}

enum DecodedColumn {
    U64(Vec<u64>),
    Json(Vec<JsonValue>),
    Extra(Vec<BTreeMap<String, JsonValue>>),
}

fn decode_column_block(raw: &[u8], row_count: usize, is_extra: bool) -> Result<DecodedColumn> {
    if raw.is_empty() {
        return Err(DbError::Corruption("empty .ctseg column block".into()));
    }
    let tag = raw[0];
    let body = &raw[1..];
    let bitmap_len = row_count.div_ceil(8);

    match tag {
        COL_ENC_U64_SEQ => {
            if body.len() != row_count * 8 {
                return Err(DbError::Corruption("corrupt u64 seq column length".into()));
            }
            let mut out = Vec::with_capacity(row_count);
            for i in 0..row_count {
                let off = i * 8;
                out.push(u64::from_le_bytes(body[off..off + 8].try_into().unwrap()));
            }
            Ok(DecodedColumn::U64(out))
        }
        COL_ENC_INT64 => {
            if body.len() != bitmap_len + row_count * 8 {
                return Err(DbError::Corruption("corrupt int64 column length".into()));
            }
            let null_bm = &body[..bitmap_len];
            let data = &body[bitmap_len..];
            let mut out = Vec::with_capacity(row_count);
            for i in 0..row_count {
                if (null_bm[i / 8] & (1u8 << (i % 8))) != 0 {
                    out.push(JsonValue::Null);
                } else {
                    let off = i * 8;
                    out.push(JsonValue::Int(i64::from_le_bytes(
                        data[off..off + 8].try_into().unwrap(),
                    )));
                }
            }
            Ok(DecodedColumn::Json(out))
        }
        COL_ENC_FLOAT64 => {
            if body.len() != bitmap_len + row_count * 8 {
                return Err(DbError::Corruption("corrupt float64 column length".into()));
            }
            let null_bm = &body[..bitmap_len];
            let data = &body[bitmap_len..];
            let mut out = Vec::with_capacity(row_count);
            for i in 0..row_count {
                if (null_bm[i / 8] & (1u8 << (i % 8))) != 0 {
                    out.push(JsonValue::Null);
                } else {
                    let off = i * 8;
                    let bits = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
                    out.push(JsonValue::Float(f64::from_bits(bits)));
                }
            }
            Ok(DecodedColumn::Json(out))
        }
        COL_ENC_BOOL => {
            if body.len() != bitmap_len * 2 {
                return Err(DbError::Corruption("corrupt bool column length".into()));
            }
            let null_bm = &body[..bitmap_len];
            let val_bm = &body[bitmap_len..];
            let mut out = Vec::with_capacity(row_count);
            for i in 0..row_count {
                if (null_bm[i / 8] & (1u8 << (i % 8))) != 0 {
                    out.push(JsonValue::Null);
                } else {
                    out.push(JsonValue::Bool((val_bm[i / 8] & (1u8 << (i % 8))) != 0));
                }
            }
            Ok(DecodedColumn::Json(out))
        }
        COL_ENC_STRING => {
            if body.len() < bitmap_len {
                return Err(DbError::Corruption("corrupt string column bitmap".into()));
            }
            let null_bm = &body[..bitmap_len];
            let mut pos = bitmap_len;
            let mut out = Vec::with_capacity(row_count);
            for i in 0..row_count {
                if (null_bm[i / 8] & (1u8 << (i % 8))) != 0 {
                    out.push(JsonValue::Null);
                } else {
                    if pos + 4 > body.len() {
                        return Err(DbError::Corruption("truncated string column len".into()));
                    }
                    let len =
                        u32::from_le_bytes(body[pos..pos + 4].try_into().unwrap()) as usize;
                    pos += 4;
                    if pos + len > body.len() {
                        return Err(DbError::Corruption("truncated string column bytes".into()));
                    }
                    let s = std::str::from_utf8(&body[pos..pos + len])
                        .map_err(|e| DbError::Corruption(e.to_string()))?;
                    out.push(JsonValue::String(s.to_string()));
                    pos += len;
                }
            }
            Ok(DecodedColumn::Json(out))
        }
        COL_ENC_JSON_LINES => {
            let mut pos = 0usize;
            if is_extra {
                let mut out = Vec::with_capacity(row_count);
                for _ in 0..row_count {
                    if pos + 4 > body.len() {
                        return Err(DbError::Corruption("truncated extra column len".into()));
                    }
                    let len =
                        u32::from_le_bytes(body[pos..pos + 4].try_into().unwrap()) as usize;
                    pos += 4;
                    if len == 0 {
                        out.push(BTreeMap::new());
                    } else {
                        if pos + len > body.len() {
                            return Err(DbError::Corruption("truncated extra column bytes".into()));
                        }
                        let s = std::str::from_utf8(&body[pos..pos + len])
                            .map_err(|e| DbError::Corruption(e.to_string()))?;
                        let val = json::parse(s)?;
                        match val {
                            JsonValue::Object(m) => out.push(m),
                            _ => out.push(BTreeMap::new()),
                        }
                        pos += len;
                    }
                }
                Ok(DecodedColumn::Extra(out))
            } else {
                let mut out = Vec::with_capacity(row_count);
                for _ in 0..row_count {
                    if pos + 4 > body.len() {
                        return Err(DbError::Corruption("truncated json column len".into()));
                    }
                    let len =
                        u32::from_le_bytes(body[pos..pos + 4].try_into().unwrap()) as usize;
                    pos += 4;
                    if len == 0 {
                        out.push(JsonValue::Null);
                    } else {
                        if pos + len > body.len() {
                            return Err(DbError::Corruption("truncated json column bytes".into()));
                        }
                        let s = std::str::from_utf8(&body[pos..pos + len])
                            .map_err(|e| DbError::Corruption(e.to_string()))?;
                        out.push(json::parse(s)?);
                        pos += len;
                    }
                }
                Ok(DecodedColumn::Json(out))
            }
        }
        other => Err(DbError::Corruption(format!(
            "unknown .ctseg column encoding tag {other}"
        ))),
    }
}

fn encode_ctseg_directory(entries: &[CtsegColEntry]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + entries.len() * 64);
    buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        buf.extend_from_slice(&e.col_id.to_le_bytes());
        let name_b = e.col_name.as_bytes();
        buf.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        buf.extend_from_slice(name_b);
        let type_s = e.col_type.to_ch_type_str();
        let type_b = type_s.as_bytes();
        buf.extend_from_slice(&(type_b.len() as u16).to_le_bytes());
        buf.extend_from_slice(type_b);
        buf.extend_from_slice(&e.non_null_count.to_le_bytes());
        buf.extend_from_slice(&e.offset.to_le_bytes());
        buf.extend_from_slice(&e.compressed_len.to_le_bytes());
        buf.extend_from_slice(&e.uncompressed_len.to_le_bytes());
        buf.extend_from_slice(&e.block_crc32c.to_le_bytes());
        match &e.zone_map {
            None => buf.push(0),
            Some(ZoneMapRange::Int { min, max }) => {
                buf.push(1);
                buf.extend_from_slice(&min.to_le_bytes());
                buf.extend_from_slice(&max.to_le_bytes());
            }
            Some(ZoneMapRange::UInt { min, max }) => {
                buf.push(2);
                buf.extend_from_slice(&min.to_le_bytes());
                buf.extend_from_slice(&max.to_le_bytes());
            }
            Some(ZoneMapRange::Float { min, max }) => {
                buf.push(3);
                buf.extend_from_slice(&min.to_bits().to_le_bytes());
                buf.extend_from_slice(&max.to_bits().to_le_bytes());
            }
            Some(ZoneMapRange::Str { min, max }) => {
                buf.push(4);
                let min_b = min.as_bytes();
                let max_b = max.as_bytes();
                buf.extend_from_slice(&(min_b.len() as u32).to_le_bytes());
                buf.extend_from_slice(min_b);
                buf.extend_from_slice(&(max_b.len() as u32).to_le_bytes());
                buf.extend_from_slice(max_b);
            }
        }
    }
    buf
}

fn decode_ctseg_directory(raw: &[u8]) -> Result<Vec<CtsegColEntry>> {
    if raw.len() < 4 {
        return Err(DbError::Corruption("truncated .ctseg directory".into()));
    }
    let count = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
    let mut pos = 4usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 6 > raw.len() {
            return Err(DbError::Corruption("truncated .ctseg dir entry".into()));
        }
        let col_id = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let name_len = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if pos + name_len + 2 > raw.len() {
            return Err(DbError::Corruption("truncated .ctseg col name".into()));
        }
        let col_name = std::str::from_utf8(&raw[pos..pos + name_len])
            .map_err(|e| DbError::Corruption(e.to_string()))?
            .to_string();
        pos += name_len;

        let type_len = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if pos + type_len + 25 > raw.len() {
            return Err(DbError::Corruption("truncated .ctseg col type/meta".into()));
        }
        let type_str = std::str::from_utf8(&raw[pos..pos + type_len])
            .map_err(|e| DbError::Corruption(e.to_string()))?;
        let col_type = CustomColType::parse_ch_type(type_str)?;
        pos += type_len;

        let non_null_count = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let offset = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let compressed_len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let uncompressed_len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let block_crc32c = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let zm_tag = raw[pos];
        pos += 1;
        let zone_map = match zm_tag {
            0 => None,
            1 => {
                if pos + 16 > raw.len() {
                    return Err(DbError::Corruption("truncated int zone map".into()));
                }
                let min = i64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
                let max = i64::from_le_bytes(raw[pos + 8..pos + 16].try_into().unwrap());
                pos += 16;
                Some(ZoneMapRange::Int { min, max })
            }
            2 => {
                if pos + 16 > raw.len() {
                    return Err(DbError::Corruption("truncated uint zone map".into()));
                }
                let min = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
                let max = u64::from_le_bytes(raw[pos + 8..pos + 16].try_into().unwrap());
                pos += 16;
                Some(ZoneMapRange::UInt { min, max })
            }
            3 => {
                if pos + 16 > raw.len() {
                    return Err(DbError::Corruption("truncated float zone map".into()));
                }
                let min = f64::from_bits(u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap()));
                let max =
                    f64::from_bits(u64::from_le_bytes(raw[pos + 8..pos + 16].try_into().unwrap()));
                pos += 16;
                Some(ZoneMapRange::Float { min, max })
            }
            4 => {
                if pos + 4 > raw.len() {
                    return Err(DbError::Corruption("truncated str zone map min len".into()));
                }
                let min_len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + min_len + 4 > raw.len() {
                    return Err(DbError::Corruption("truncated str zone map min".into()));
                }
                let min = std::str::from_utf8(&raw[pos..pos + min_len])
                    .map_err(|e| DbError::Corruption(e.to_string()))?
                    .to_string();
                pos += min_len;
                let max_len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + max_len > raw.len() {
                    return Err(DbError::Corruption("truncated str zone map max".into()));
                }
                let max = std::str::from_utf8(&raw[pos..pos + max_len])
                    .map_err(|e| DbError::Corruption(e.to_string()))?
                    .to_string();
                pos += max_len;
                Some(ZoneMapRange::Str { min, max })
            }
            other => {
                return Err(DbError::Corruption(format!(
                    "unknown zone map tag {other}"
                )));
            }
        };
        entries.push(CtsegColEntry {
            col_id,
            col_name,
            col_type,
            zone_map,
            non_null_count,
            offset,
            compressed_len,
            uncompressed_len,
            block_crc32c,
        });
    }
    Ok(entries)
}

fn write_ctseg_file(
    path: &Path,
    seg_id: u64,
    schema: &CustomTableSchema,
    rows: &[StoredRow],
    next_write_seq: u64,
) -> Result<CtsegMeta> {
    let row_count = rows.len() as u64;
    let min_write_seq = rows.iter().map(|r| r.write_seq).min().unwrap_or(0);
    let max_write_seq = rows.iter().map(|r| r.write_seq).max().unwrap_or(0);
    let next_write_seq = next_write_seq.max(max_write_seq.saturating_add(1)).max(1);

    let mut entries: Vec<CtsegColEntry> = Vec::with_capacity(schema.columns.len() + 2);
    let mut blocks: Vec<Vec<u8>> = Vec::with_capacity(schema.columns.len() + 2);

    // 1. WRITE_SEQ_COL_ID column block.
    let seqs: Vec<u64> = rows.iter().map(|r| r.write_seq).collect();
    let seq_raw = encode_u64_seq_column(&seqs);
    let seq_comp = lz4::compress(&seq_raw);
    entries.push(CtsegColEntry {
        col_id: WRITE_SEQ_COL_ID,
        col_name: "__write_seq".into(),
        col_type: CustomColType::UInt64,
        zone_map: if rows.is_empty() {
            None
        } else {
            Some(ZoneMapRange::UInt {
                min: min_write_seq,
                max: max_write_seq,
            })
        },
        non_null_count: rows.len() as u32,
        offset: 0,
        compressed_len: seq_comp.len() as u32,
        uncompressed_len: seq_raw.len() as u32,
        block_crc32c: crc32c(&seq_comp),
    });
    blocks.push(seq_comp);

    // 2. Declared column blocks keyed by stable `col_id`.
    let declared_names: HashSet<&str> = schema.columns.iter().map(|c| c.name.as_str()).collect();
    for col in &schema.columns {
        let mut vals: Vec<&JsonValue> = Vec::with_capacity(rows.len());
        for r in rows {
            vals.push(r.data.get(&col.name).unwrap_or(&JsonValue::Null));
        }
        let (zone_map, non_null_count) = compute_zone_map(&vals, &col.col_type);
        let raw = encode_json_column(&vals);
        let comp = lz4::compress(&raw);
        entries.push(CtsegColEntry {
            col_id: col.col_id,
            col_name: col.name.clone(),
            col_type: col.col_type.clone(),
            zone_map,
            non_null_count,
            offset: 0,
            compressed_len: comp.len() as u32,
            uncompressed_len: raw.len() as u32,
            block_crc32c: crc32c(&comp),
        });
        blocks.push(comp);
    }

    // 3. Optional EXTRA_COL_ID block for undeclared flexible JSON columns.
    if schema.allow_extra_columns {
        let mut extras: Vec<BTreeMap<String, JsonValue>> = Vec::with_capacity(rows.len());
        let mut non_empty = 0u32;
        for r in rows {
            let mut m = BTreeMap::new();
            for (k, v) in r.data.iter() {
                if !declared_names.contains(k.as_str()) {
                    m.insert(k.clone(), v.clone());
                }
            }
            if !m.is_empty() {
                non_empty += 1;
            }
            extras.push(m);
        }
        if non_empty > 0 {
            let raw = encode_extra_column(&extras);
            let comp = lz4::compress(&raw);
            entries.push(CtsegColEntry {
                col_id: EXTRA_COL_ID,
                col_name: "__extra".into(),
                col_type: CustomColType::Json,
                zone_map: None,
                non_null_count: non_empty,
                offset: 0,
                compressed_len: comp.len() as u32,
                uncompressed_len: raw.len() as u32,
                block_crc32c: crc32c(&comp),
            });
            blocks.push(comp);
        }
    }

    // Compute exact directory length & fill exact block offsets.
    let dir_placeholder = encode_ctseg_directory(&entries);
    let dir_len = dir_placeholder.len();
    let mut cur_offset = (CTSEG_HEADER_LEN + dir_len) as u64;
    for entry in &mut entries {
        entry.offset = cur_offset;
        cur_offset += entry.compressed_len as u64;
    }
    let dir_bytes = encode_ctseg_directory(&entries);
    debug_assert_eq!(dir_bytes.len(), dir_len);

    // Build 60-byte header prefix + dir_crc32c.
    let mut header_prefix = Vec::with_capacity(60 + dir_len);
    header_prefix.extend_from_slice(CTSEG_MAGIC);
    header_prefix.extend_from_slice(&CTSEG_VERSION_V1.to_le_bytes());
    header_prefix.extend_from_slice(&seg_id.to_le_bytes());
    header_prefix.extend_from_slice(&row_count.to_le_bytes());
    header_prefix.extend_from_slice(&schema.schema_version.to_le_bytes());
    header_prefix.extend_from_slice(&min_write_seq.to_le_bytes());
    header_prefix.extend_from_slice(&max_write_seq.to_le_bytes());
    header_prefix.extend_from_slice(&next_write_seq.to_le_bytes());
    header_prefix.extend_from_slice(&(dir_len as u32).to_le_bytes());
    debug_assert_eq!(header_prefix.len(), 60);

    let mut crc_input = Vec::with_capacity(60 + dir_len);
    crc_input.extend_from_slice(&header_prefix);
    crc_input.extend_from_slice(&dir_bytes);
    let dir_crc = crc32c(&crc_input);

    let total_block_bytes: usize = blocks.iter().map(|b| b.len()).sum();
    let mut file_buf = Vec::with_capacity(CTSEG_HEADER_LEN + dir_len + total_block_bytes + CTSEG_FOOTER_LEN);
    file_buf.extend_from_slice(&header_prefix);
    file_buf.extend_from_slice(&dir_crc.to_le_bytes());
    file_buf.extend_from_slice(&dir_bytes);
    for b in blocks {
        file_buf.extend_from_slice(&b);
    }
    let file_crc = crc32c(&file_buf);
    file_buf.extend_from_slice(&file_crc.to_le_bytes());
    file_buf.extend_from_slice(CTSEG_MAGIC);

    let file_len = file_buf.len() as u64;
    atomic_write_bytes(path, &file_buf)?;

    let cols_by_id = entries.into_iter().map(|e| (e.col_id, e)).collect();
    Ok(CtsegMeta {
        seg_id,
        path: path.to_path_buf(),
        file_len,
        row_count,
        schema_version: schema.schema_version,
        min_write_seq,
        max_write_seq,
        next_write_seq,
        cols_by_id,
    })
}

fn open_ctseg_meta(path: &Path) -> Result<CtsegMeta> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    if file_len < (CTSEG_HEADER_LEN + CTSEG_FOOTER_LEN) as u64 {
        return Err(DbError::Corruption(format!(
            ".ctseg '{}' truncated ({file_len} bytes)",
            path.display()
        )));
    }

    let mut hdr = [0u8; CTSEG_HEADER_LEN];
    f.read_exact(&mut hdr)?;
    if &hdr[0..4] != CTSEG_MAGIC {
        return Err(DbError::Corruption(format!(
            ".ctseg '{}' invalid magic",
            path.display()
        )));
    }
    let version = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
    if version != CTSEG_VERSION_V1 {
        return Err(DbError::Corruption(format!(
            ".ctseg '{}' unsupported version {version}",
            path.display()
        )));
    }
    let seg_id = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    let row_count = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
    let schema_version = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
    let min_write_seq = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
    let max_write_seq = u64::from_le_bytes(hdr[40..48].try_into().unwrap());
    let next_write_seq = u64::from_le_bytes(hdr[48..56].try_into().unwrap());
    let dir_len = u32::from_le_bytes(hdr[56..60].try_into().unwrap()) as usize;
    let expected_dir_crc = u32::from_le_bytes(hdr[60..64].try_into().unwrap());

    if (CTSEG_HEADER_LEN + dir_len + CTSEG_FOOTER_LEN) as u64 > file_len {
        return Err(DbError::Corruption(format!(
            ".ctseg '{}' directory exceeds file length",
            path.display()
        )));
    }
    let mut dir_bytes = vec![0u8; dir_len];
    f.read_exact(&mut dir_bytes)?;

    let mut crc_input = Vec::with_capacity(60 + dir_len);
    crc_input.extend_from_slice(&hdr[0..60]);
    crc_input.extend_from_slice(&dir_bytes);
    if crc32c(&crc_input) != expected_dir_crc {
        return Err(DbError::Corruption(format!(
            ".ctseg '{}' header/directory CRC32C mismatch",
            path.display()
        )));
    }

    // Verify footer magic.
    f.seek(SeekFrom::Start(file_len - CTSEG_FOOTER_LEN as u64))?;
    let mut footer = [0u8; CTSEG_FOOTER_LEN];
    f.read_exact(&mut footer)?;
    if &footer[4..8] != CTSEG_MAGIC {
        return Err(DbError::Corruption(format!(
            ".ctseg '{}' footer magic mismatch",
            path.display()
        )));
    }

    let entries = decode_ctseg_directory(&dir_bytes)?;
    let data_start = (CTSEG_HEADER_LEN + dir_len) as u64;
    let data_end = file_len - CTSEG_FOOTER_LEN as u64;
    let mut cols_by_id = HashMap::with_capacity(entries.len());
    for e in entries {
        if e.offset < data_start || e.offset + e.compressed_len as u64 > data_end {
            return Err(DbError::Corruption(format!(
                ".ctseg '{}' column {} offset out of bounds",
                path.display(),
                e.col_id
            )));
        }
        cols_by_id.insert(e.col_id, e);
    }

    Ok(CtsegMeta {
        seg_id,
        path: path.to_path_buf(),
        file_len,
        row_count,
        schema_version,
        min_write_seq,
        max_write_seq,
        next_write_seq,
        cols_by_id,
    })
}

fn segment_may_match_predicates(
    seg: &CtsegMeta,
    schema: &CustomTableSchema,
    predicates: &[CustomScanPredicate],
    is_replacing_final: bool,
    order_by_set: &HashSet<&str>,
) -> bool {
    if predicates.is_empty() {
        return true;
    }
    for pred in predicates {
        // For ReplacingMergeTree FINAL scans, only `order_by` predicates can safely
        // prune segments before LWW dedup (otherwise newer versions or tombstones
        // in other segments could be skipped, resurrecting stale rows!).
        if is_replacing_final && !order_by_set.contains(pred.col.as_str()) {
            continue;
        }
        let Some(col_def) = schema.columns.iter().find(|c| c.name == pred.col) else {
            // Undeclared extra column: cannot zone-map prune.
            continue;
        };
        // If column was CLEAR'd after seg.min_write_seq, some/all rows in this
        // segment read as default/null instead of stored values -> cannot prune.
        if let Some(&cleared_seq) = schema.col_cleared_before_seq.get(&col_def.col_id)
            && cleared_seq > seg.min_write_seq
        {
            continue;
        }
        let Some(entry) = seg.cols_by_id.get(&col_def.col_id) else {
            // Column was added after this segment was written -> might match via
            // default_value/default_expr or extra-column promotion.
            continue;
        };
        // If MODIFY COLUMN changed the column's exact type (including narrowing
        // coercions like Int64 -> Int8, FixedString(16) -> FixedString(4),
        // Float64 -> Decimal, or Enum variant changes), disable zone-map pruning
        // for this column on this older segment so coerced values are never missed!
        if entry.col_type != col_def.col_type {
            continue;
        }
        if entry.non_null_count == 0 && pred.requires_non_null() {
            return false;
        }
        if let Some(ref zm) = entry.zone_map
            && zm.kind() == col_def.col_type.zone_map_kind().unwrap_or(zm.kind())
            && !zm.may_match(pred, &col_def.col_type)
        {
            return false;
        }
    }
    true
}

fn read_ctseg_columns(
    meta: &CtsegMeta,
    requested_col_ids: &[u32],
) -> Result<HashMap<u32, DecodedColumn>> {
    let mut to_read: Vec<&CtsegColEntry> = requested_col_ids
        .iter()
        .filter_map(|id| meta.cols_by_id.get(id))
        .collect();
    if to_read.is_empty() {
        return Ok(HashMap::new());
    }
    // Sort by file offset for sequential disk reads!
    to_read.sort_by_key(|e| e.offset);
    to_read.dedup_by_key(|e| e.col_id);

    let mut f = File::open(&meta.path)?;
    let mut out = HashMap::with_capacity(to_read.len());
    for entry in to_read {
        f.seek(SeekFrom::Start(entry.offset))?;
        let mut comp = vec![0u8; entry.compressed_len as usize];
        f.read_exact(&mut comp)?;
        let actual_crc = crc32c(&comp);
        if actual_crc != entry.block_crc32c {
            return Err(DbError::Corruption(format!(
                ".ctseg '{}' col {} CRC32C mismatch (expected {:#x}, got {:#x})",
                meta.path.display(),
                entry.col_id,
                entry.block_crc32c,
                actual_crc
            )));
        }
        let raw = lz4::decompress_bounded(&comp, entry.uncompressed_len as usize)?;
        let decoded = decode_column_block(&raw, meta.row_count as usize, entry.col_id == EXTRA_COL_ID)?;
        out.insert(entry.col_id, decoded);
    }
    Ok(out)
}

fn read_segment_rows_evolved(
    seg: &CtsegMeta,
    schema: &CustomTableSchema,
    required_names: Option<&HashSet<String>>,
    need_write_seq: bool,
) -> Result<Vec<StoredRow>> {
    let row_count = seg.row_count as usize;
    if row_count == 0 {
        return Ok(Vec::new());
    }

    let declared_names: HashSet<&str> = schema.columns.iter().map(|c| c.name.as_str()).collect();
    let mut req_col_ids: Vec<u32> = Vec::new();
    let mut need_extra = false;
    let mut need_seq = need_write_seq;

    for col in &schema.columns {
        if let Some(req) = required_names
            && !req.contains(&col.name)
        {
            continue;
        }
        if schema.col_cleared_before_seq.contains_key(&col.col_id) {
            need_seq = true;
        }
        if seg.cols_by_id.contains_key(&col.col_id) {
            req_col_ids.push(col.col_id);
        } else if seg.cols_by_id.contains_key(&EXTRA_COL_ID) {
            // Newly added column might promote a matching key from `__extra`!
            need_extra = true;
        }
    }

    if seg.cols_by_id.contains_key(&EXTRA_COL_ID) {
        match required_names {
            None => {
                if schema.allow_extra_columns {
                    need_extra = true;
                }
            }
            Some(req) => {
                if req.iter().any(|name| !declared_names.contains(name.as_str())) {
                    need_extra = true;
                }
            }
        }
    }

    if need_seq && seg.cols_by_id.contains_key(&WRITE_SEQ_COL_ID) {
        req_col_ids.push(WRITE_SEQ_COL_ID);
    }
    if need_extra {
        req_col_ids.push(EXTRA_COL_ID);
    }

    let mut cols = read_ctseg_columns(seg, &req_col_ids)?;

    let write_seqs: Option<Vec<u64>> = match cols.remove(&WRITE_SEQ_COL_ID) {
        Some(DecodedColumn::U64(v)) => Some(v),
        _ => None,
    };
    let mut extras_vec: Option<Vec<BTreeMap<String, JsonValue>>> = match cols.remove(&EXTRA_COL_ID) {
        Some(DecodedColumn::Extra(v)) => Some(v),
        _ => None,
    };

    let mut json_cols: HashMap<u32, Vec<JsonValue>> = HashMap::with_capacity(cols.len());
    for (cid, dec) in cols {
        if let DecodedColumn::Json(v) = dec {
            json_cols.insert(cid, v);
        }
    }

    let mut rows = Vec::with_capacity(row_count);
    for i in 0..row_count {
        let wseq = write_seqs
            .as_ref()
            .and_then(|v| v.get(i).copied())
            .unwrap_or(seg.min_write_seq.saturating_add(i as u64));
        let mut extra_map = extras_vec
            .as_mut()
            .map(|v| std::mem::take(&mut v[i]))
            .unwrap_or_default();

        let mut row = CustomRow::new();
        for col in &schema.columns {
            if let Some(req) = required_names
                && !req.contains(&col.name)
            {
                continue;
            }
            let cleared = schema
                .col_cleared_before_seq
                .get(&col.col_id)
                .is_some_and(|&cutoff| wseq < cutoff);
            if cleared {
                extra_map.remove(&col.name);
                row.insert(col.name.clone(), col.materialize_default());
                continue;
            }
            if let Some(vals) = json_cols.get(&col.col_id) {
                let raw_val = vals.get(i).unwrap_or(&JsonValue::Null);
                let coerced = col.col_type.coerce_value(raw_val);
                row.insert(col.name.clone(), coerced);
                extra_map.remove(&col.name);
            } else if let Some(promoted) = extra_map.remove(&col.name) {
                let coerced = col.col_type.coerce_value(&promoted);
                row.insert(col.name.clone(), coerced);
            } else {
                row.insert(col.name.clone(), col.materialize_default());
            }
        }

        if schema.allow_extra_columns {
            for (k, v) in extra_map {
                if declared_names.contains(k.as_str()) {
                    continue;
                }
                if let Some(req) = required_names
                    && !req.contains(&k)
                {
                    continue;
                }
                row.insert(k, v);
            }
        }

        rows.push(StoredRow {
            write_seq: wseq,
            data: Arc::new(row),
        });
    }

    Ok(rows)
}

fn materialize_memtable_row(
    mr: &StoredRow,
    schema: &CustomTableSchema,
    required_names: Option<&HashSet<String>>,
) -> StoredRow {
    if required_names.is_none() && schema.col_cleared_before_seq.is_empty() {
        return mr.clone();
    }
    let mut row = CustomRow::new();
    let declared_names: HashSet<&str> = schema.columns.iter().map(|c| c.name.as_str()).collect();
    for col in &schema.columns {
        if let Some(req) = required_names
            && !req.contains(&col.name)
        {
            continue;
        }
        let cleared = schema
            .col_cleared_before_seq
            .get(&col.col_id)
            .is_some_and(|&cutoff| mr.write_seq < cutoff);
        if cleared {
            row.insert(col.name.clone(), col.materialize_default());
        } else if let Some(val) = mr.data.get(&col.name) {
            row.insert(col.name.clone(), col.col_type.coerce_value(val));
        } else {
            row.insert(col.name.clone(), col.materialize_default());
        }
    }
    if schema.allow_extra_columns {
        for (k, v) in mr.data.iter() {
            if declared_names.contains(k.as_str()) {
                continue;
            }
            if let Some(req) = required_names
                && !req.contains(k)
            {
                continue;
            }
            row.insert(k.clone(), v.clone());
        }
    }
    StoredRow {
        write_seq: mr.write_seq,
        data: Arc::new(row),
    }
}

fn read_all_rows_evolved_locked(
    state: &TableState,
    need_write_seq: bool,
) -> Result<Vec<StoredRow>> {
    let mut combined = Vec::with_capacity(state.total_row_count());
    for seg in &state.segments {
        combined.extend(read_segment_rows_evolved(
            seg,
            &state.schema,
            None,
            need_write_seq,
        )?);
    }
    for mr in &state.memtable {
        combined.push(materialize_memtable_row(mr, &state.schema, None));
    }
    Ok(combined)
}

fn compare_json_values(a: &JsonValue, b: &JsonValue) -> Option<Ordering> {
    match (a, b) {
        (JsonValue::Int(x), JsonValue::Int(y)) => Some(x.cmp(y)),
        (JsonValue::Float(x), JsonValue::Float(y)) => x.partial_cmp(y),
        (JsonValue::Int(x), JsonValue::Float(y)) => (*x as f64).partial_cmp(y),
        (JsonValue::Float(x), JsonValue::Int(y)) => x.partial_cmp(&(*y as f64)),
        (JsonValue::String(x), JsonValue::String(y)) => Some(x.cmp(y)),
        (JsonValue::Bool(x), JsonValue::Bool(y)) => Some(x.cmp(y)),
        _ => {
            if let (Some(xu), Some(yu)) = (a.as_u64(), b.as_u64()) {
                Some(xu.cmp(&yu))
            } else {
                None
            }
        }
    }
}

fn json_values_equal(a: &JsonValue, b: &JsonValue) -> bool {
    if a == b {
        return true;
    }
    match (a, b) {
        (JsonValue::Int(x), JsonValue::Float(y)) => (*x as f64) == *y,
        (JsonValue::Float(x), JsonValue::Int(y)) => *x == (*y as f64),
        _ => false,
    }
}

fn row_matches_predicate(
    row: &CustomRow,
    pred: &CustomScanPredicate,
    col_type: Option<&CustomColType>,
) -> bool {
    let raw_val = row.get(&pred.col).unwrap_or(&JsonValue::Null);
    let val = match col_type {
        Some(ct) => ct.coerce_value(raw_val),
        None => raw_val.clone(),
    };
    if let Some(ref raw_eq) = pred.eq {
        let eq = match col_type {
            Some(ct) => ct.coerce_value(raw_eq),
            None => raw_eq.clone(),
        };
        if !json_values_equal(&val, &eq) {
            return false;
        }
    }
    if let Some(ref raw_min) = pred.min_incl {
        let lo = match col_type {
            Some(ct) => ct.coerce_value(raw_min),
            None => raw_min.clone(),
        };
        if matches!(val, JsonValue::Null) {
            return false;
        }
        match compare_json_values(&val, &lo) {
            Some(Ordering::Equal | Ordering::Greater) => {}
            _ => return false,
        }
    }
    if let Some(ref raw_max) = pred.max_incl {
        let hi = match col_type {
            Some(ct) => ct.coerce_value(raw_max),
            None => raw_max.clone(),
        };
        if matches!(val, JsonValue::Null) {
            return false;
        }
        match compare_json_values(&val, &hi) {
            Some(Ordering::Equal | Ordering::Less) => {}
            _ => return false,
        }
    }
    true
}

// =============================================================================
// ReplacingMergeTree LWW Resolution
// =============================================================================

/// Ordered representation of a ReplacingMergeTree version column value.
#[derive(Debug, Clone, PartialEq, Eq)]
enum VersionKey {
    Missing,
    Int(i128),
    FloatBits(u64),
    Str(String),
}

impl VersionKey {
    fn from_value(v: Option<&JsonValue>) -> Self {
        match v {
            None | Some(JsonValue::Null) => VersionKey::Missing,
            Some(JsonValue::Int(i)) => VersionKey::Int(*i as i128),
            Some(JsonValue::Bool(b)) => VersionKey::Int(if *b { 1 } else { 0 }),
            Some(JsonValue::Float(f)) if f.is_finite() => {
                if f.fract() == 0.0 && *f >= i64::MIN as f64 && *f <= i64::MAX as f64 {
                    VersionKey::Int(*f as i128)
                } else {
                    let bits = f.to_bits();
                    let ordered = if (bits & (1u64 << 63)) != 0 {
                        !bits
                    } else {
                        bits ^ (1u64 << 63)
                    };
                    VersionKey::FloatBits(ordered)
                }
            }
            Some(JsonValue::String(s)) => {
                let trimmed = s.trim();
                if let Ok(i) = trimmed.parse::<i128>() {
                    VersionKey::Int(i)
                } else {
                    VersionKey::Str(trimmed.to_string())
                }
            }
            Some(other) => VersionKey::Str(other.to_canonical_string()),
        }
    }
}

impl Ord for VersionKey {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (VersionKey::Missing, VersionKey::Missing) => Ordering::Equal,
            (VersionKey::Missing, _) => Ordering::Less,
            (_, VersionKey::Missing) => Ordering::Greater,
            (VersionKey::Int(a), VersionKey::Int(b)) => a.cmp(b),
            (VersionKey::FloatBits(a), VersionKey::FloatBits(b)) => a.cmp(b),
            (VersionKey::Str(a), VersionKey::Str(b)) => a.cmp(b),
            (VersionKey::Int(a), VersionKey::FloatBits(b)) => {
                let af = *a as f64;
                let abits = af.to_bits();
                let aord = if (abits & (1u64 << 63)) != 0 {
                    !abits
                } else {
                    abits ^ (1u64 << 63)
                };
                aord.cmp(b)
            }
            (VersionKey::FloatBits(a), VersionKey::Int(b)) => {
                VersionKey::Int(*b).cmp(&VersionKey::FloatBits(*a)).reverse()
            }
            (a, b) => format!("{a:?}").cmp(&format!("{b:?}")),
        }
    }
}

impl PartialOrd for VersionKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn is_row_deleted(row: &CustomRow, is_deleted_col: Option<&str>) -> bool {
    let val = if let Some(col) = is_deleted_col {
        row.get(col)
    } else {
        row.get("is_deleted").or_else(|| row.get("_peerdb_is_deleted"))
    };
    match val {
        Some(JsonValue::Bool(b)) => *b,
        Some(JsonValue::Int(i)) => *i != 0,
        Some(JsonValue::Float(f)) => *f != 0.0 && f.is_finite(),
        Some(JsonValue::String(s)) => {
            let t = s.trim();
            t == "1" || t.eq_ignore_ascii_case("true")
        }
        _ => false,
    }
}

fn row_version(row: &CustomRow, version_col: Option<&str>) -> VersionKey {
    let val = if let Some(col) = version_col {
        row.get(col)
    } else {
        row.get("_version")
            .or_else(|| row.get("_peerdb_version"))
            .or_else(|| row.get("version"))
    };
    VersionKey::from_value(val)
}

fn order_by_key_canonical(
    row: &CustomRow,
    order_by: &[String],
    col_types: &HashMap<String, CustomColType>,
) -> String {
    let mut parts = Vec::with_capacity(order_by.len());
    for col in order_by {
        let raw = row.get(col).unwrap_or(&JsonValue::Null);
        let normalized = match col_types.get(col) {
            Some(ct) => ct.coerce_value(raw),
            None => raw.clone(),
        };
        parts.push(normalized.to_canonical_string());
    }
    parts.join("\x1f")
}

/// Resolve `ReplacingMergeTree` LWW semantics:
/// - Group by coerced `order_by` key (or individual `write_seq` if `order_by` is empty)
/// - Select strictly highest version, tie-breaking `delete > live`, then latest `write_seq`
/// - Drop groups whose winning row has `is_deleted` truthy.
///
/// Returns `(surviving_rows_sorted_by_key, tombstone_groups_filtered)`.
fn resolve_replacing_lww(
    rows: &[StoredRow],
    order_by: &[String],
    col_types: &HashMap<String, CustomColType>,
    version_col: Option<&str>,
    is_deleted_col: Option<&str>,
) -> (Vec<StoredRow>, usize) {
    let mut winners: BTreeMap<String, (VersionKey, bool, u64, &StoredRow)> = BTreeMap::new();
    for r in rows {
        let key = if order_by.is_empty() {
            format!("{:020}", r.write_seq)
        } else {
            order_by_key_canonical(&r.data, order_by, col_types)
        };
        let ver = row_version(&r.data, version_col);
        let del = is_row_deleted(&r.data, is_deleted_col);
        let seq = r.write_seq;
        match winners.get(&key) {
            Some((cur_ver, cur_del, cur_seq, _)) => {
                let cmp = ver
                    .cmp(cur_ver)
                    .then_with(|| del.cmp(cur_del))
                    .then_with(|| seq.cmp(cur_seq));
                if cmp == Ordering::Greater {
                    winners.insert(key, (ver, del, seq, r));
                }
            }
            None => {
                winners.insert(key, (ver, del, seq, r));
            }
        }
    }

    let mut live = Vec::with_capacity(winners.len());
    let mut tombstones = 0usize;
    for (_, (_, del, _, r)) in winners {
        if del {
            tombstones += 1;
        } else {
            live.push(r.clone());
        }
    }
    (live, tombstones)
}

/// Dispatch `FINAL` / `OPTIMIZE` merge semantics for all MergeTree engine variants.
fn resolve_engine_final(
    rows: &[StoredRow],
    schema: &CustomTableSchema,
    col_types: &HashMap<String, CustomColType>,
) -> (Vec<StoredRow>, usize) {
    match &schema.engine {
        CustomTableEngine::ReplacingMergeTree {
            version_col,
            is_deleted_col,
        } => resolve_replacing_lww(
            rows,
            &schema.order_by,
            col_types,
            version_col.as_deref(),
            is_deleted_col.as_deref(),
        ),
        CustomTableEngine::SummingMergeTree { cols } => {
            resolve_summing(rows, schema, col_types, cols)
        }
        CustomTableEngine::CollapsingMergeTree { sign_col } => {
            resolve_collapsing(rows, &schema.order_by, col_types, sign_col)
        }
        CustomTableEngine::VersionedCollapsingMergeTree {
            sign_col,
            version_col,
        } => resolve_versioned_collapsing(rows, &schema.order_by, col_types, sign_col, version_col),
        CustomTableEngine::MergeTree | CustomTableEngine::AggregatingMergeTree => {
            (rows.to_vec(), 0)
        }
    }
}

fn is_numeric_col_type(ty: &CustomColType) -> bool {
    match ty {
        CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) => {
            is_numeric_col_type(inner)
        }
        CustomColType::Int8
        | CustomColType::Int16
        | CustomColType::Int32
        | CustomColType::Int64
        | CustomColType::UInt8
        | CustomColType::UInt16
        | CustomColType::UInt32
        | CustomColType::UInt64
        | CustomColType::Float32
        | CustomColType::Float64
        | CustomColType::Decimal { .. } => true,
        _ => false,
    }
}

fn is_float_col_type(ty: &CustomColType) -> bool {
    match ty {
        CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) => {
            is_float_col_type(inner)
        }
        CustomColType::Float32 | CustomColType::Float64 | CustomColType::Decimal { .. } => true,
        _ => false,
    }
}

fn add_json_numeric(a: Option<&JsonValue>, b: Option<&JsonValue>, force_float: bool) -> JsonValue {
    match (a, b) {
        (Some(JsonValue::Int(x)), Some(JsonValue::Int(y))) if !force_float => {
            JsonValue::Int(x.saturating_add(*y))
        }
        (Some(JsonValue::Int(x)), None | Some(JsonValue::Null)) if !force_float => {
            JsonValue::Int(*x)
        }
        (None | Some(JsonValue::Null), Some(JsonValue::Int(y))) if !force_float => {
            JsonValue::Int(*y)
        }
        _ => {
            let xf = a.and_then(|v| v.as_f64()).unwrap_or(0.0);
            let yf = b.and_then(|v| v.as_f64()).unwrap_or(0.0);
            JsonValue::Float(xf + yf)
        }
    }
}

fn is_json_zero(v: Option<&JsonValue>) -> bool {
    match v {
        None | Some(JsonValue::Null) => true,
        Some(JsonValue::Int(i)) => *i == 0,
        Some(JsonValue::Float(f)) => *f == 0.0,
        _ => false,
    }
}

/// Resolve `SummingMergeTree` semantics: group rows by `order_by` key, sum the
/// target numeric columns (all numeric non-`order_by` columns when `sum_cols` is
/// empty), and drop groups whose summed columns are all zero.
fn resolve_summing(
    rows: &[StoredRow],
    schema: &CustomTableSchema,
    col_types: &HashMap<String, CustomColType>,
    sum_cols: &[String],
) -> (Vec<StoredRow>, usize) {
    let order_set: HashSet<&str> = schema.order_by.iter().map(|s| s.as_str()).collect();
    let declared_set: HashSet<&str> = schema.columns.iter().map(|c| c.name.as_str()).collect();
    let target_cols: Vec<String> = if !sum_cols.is_empty() {
        sum_cols
            .iter()
            .filter(|c| declared_set.contains(c.as_str()))
            .cloned()
            .collect()
    } else {
        schema
            .columns
            .iter()
            .filter(|c| !order_set.contains(c.name.as_str()) && is_numeric_col_type(&c.col_type))
            .map(|c| c.name.clone())
            .collect()
    };

    let mut groups: BTreeMap<String, (u64, CustomRow)> = BTreeMap::new();
    for r in rows {
        let key = if schema.order_by.is_empty() {
            format!("{:020}", r.write_seq)
        } else {
            order_by_key_canonical(&r.data, &schema.order_by, col_types)
        };
        match groups.get_mut(&key) {
            Some((seq, acc)) => {
                *seq = (*seq).max(r.write_seq);
                for col in &target_cols {
                    let force_float = col_types.get(col).is_some_and(is_float_col_type);
                    let summed = add_json_numeric(acc.get(col), r.data.get(col), force_float);
                    let coerced = match col_types.get(col) {
                        Some(ct) => ct.coerce_value(&summed),
                        None => summed,
                    };
                    acc.insert(col.clone(), coerced);
                }
            }
            None => {
                groups.insert(key, (r.write_seq, (*r.data).clone()));
            }
        }
    }

    let mut out = Vec::with_capacity(groups.len());
    let mut dropped = 0usize;
    for (_, (seq, row)) in groups {
        if !target_cols.is_empty() && target_cols.iter().all(|c| is_json_zero(row.get(c))) {
            dropped += 1;
            continue;
        }
        out.push(StoredRow {
            write_seq: seq,
            data: Arc::new(row),
        });
    }
    (out, dropped)
}

fn row_sign(row: &CustomRow, sign_col: &str) -> i64 {
    match row.get(sign_col) {
        Some(JsonValue::Int(i)) => {
            if *i < 0 {
                -1
            } else if *i > 0 {
                1
            } else {
                0
            }
        }
        Some(JsonValue::Float(f)) => {
            if *f < 0.0 {
                -1
            } else if *f > 0.0 {
                1
            } else {
                0
            }
        }
        Some(JsonValue::String(s)) => s
            .trim()
            .parse::<i64>()
            .map(|i| i.signum())
            .unwrap_or(1),
        _ => 1,
    }
}

/// Resolve `CollapsingMergeTree(sign_col)` semantics: group by `order_by`, sum
/// signs; if total sign == 0, all rows cancel; if > 0, keep the latest positive row;
/// if < 0, keep the latest negative row.
fn resolve_collapsing(
    rows: &[StoredRow],
    order_by: &[String],
    col_types: &HashMap<String, CustomColType>,
    sign_col: &str,
) -> (Vec<StoredRow>, usize) {
    let mut groups: BTreeMap<String, Vec<&StoredRow>> = BTreeMap::new();
    for r in rows {
        let key = if order_by.is_empty() {
            format!("{:020}", r.write_seq)
        } else {
            order_by_key_canonical(&r.data, order_by, col_types)
        };
        groups.entry(key).or_default().push(r);
    }

    let mut out = Vec::new();
    let mut collapsed = 0usize;
    for (_, mut grp) in groups {
        grp.sort_by_key(|r| r.write_seq);
        let mut net_sign: i64 = 0;
        let mut last_pos: Option<&StoredRow> = None;
        let mut last_neg: Option<&StoredRow> = None;
        for r in &grp {
            let s = row_sign(&r.data, sign_col);
            net_sign += s;
            if s > 0 {
                last_pos = Some(r);
            } else if s < 0 {
                last_neg = Some(r);
            }
        }
        if net_sign == 0 {
            collapsed += grp.len();
        } else if net_sign > 0 {
            if let Some(winner) = last_pos {
                out.push(winner.clone());
                collapsed += grp.len().saturating_sub(1);
            }
        } else if let Some(winner) = last_neg {
            out.push(winner.clone());
            collapsed += grp.len().saturating_sub(1);
        }
    }
    (out, collapsed)
}

/// Resolve `VersionedCollapsingMergeTree(sign_col, version_col)` semantics:
/// group by `(order_by, version_col)` so out-of-order `+1`/`-1` pairs with the
/// same version cancel cleanly regardless of insertion order.
fn resolve_versioned_collapsing(
    rows: &[StoredRow],
    order_by: &[String],
    col_types: &HashMap<String, CustomColType>,
    sign_col: &str,
    version_col: &str,
) -> (Vec<StoredRow>, usize) {
    let mut key_cols = order_by.to_vec();
    if !key_cols.iter().any(|c| c == version_col) {
        key_cols.push(version_col.to_string());
    }
    resolve_collapsing(rows, &key_cols, col_types, sign_col)
}

// =============================================================================
// On-Disk CRC32C Integrity Verification (`CHECK TABLE`) & `SHOW CREATE TABLE`
// =============================================================================

fn check_ctseg_file_integrity(path: &Path, expected_rows: u64) -> TableCheckPartReport {
    let part_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("segment.ctseg")
        .to_string();
    let data = match fs::read(path) {
        Ok(b) => b,
        Err(err) => {
            return TableCheckPartReport {
                part_name,
                passed: false,
                rows: expected_rows,
                bytes: 0,
                message: format!("failed to read segment file: {err}"),
            };
        }
    };
    let file_len = data.len() as u64;
    if data.len() < CTSEG_HEADER_LEN + CTSEG_FOOTER_LEN {
        return TableCheckPartReport {
            part_name,
            passed: false,
            rows: expected_rows,
            bytes: file_len,
            message: format!("segment truncated ({file_len} bytes)"),
        };
    }
    if &data[0..4] != CTSEG_MAGIC {
        return TableCheckPartReport {
            part_name,
            passed: false,
            rows: expected_rows,
            bytes: file_len,
            message: "invalid header magic".to_string(),
        };
    }
    let version = u32::from_le_bytes(data[4..8].try_into().unwrap());
    if version != CTSEG_VERSION_V1 {
        return TableCheckPartReport {
            part_name,
            passed: false,
            rows: expected_rows,
            bytes: file_len,
            message: format!("unsupported segment version {version}"),
        };
    }
    let row_count = u64::from_le_bytes(data[16..24].try_into().unwrap());
    let dir_len = u32::from_le_bytes(data[56..60].try_into().unwrap()) as usize;
    let expected_dir_crc = u32::from_le_bytes(data[60..64].try_into().unwrap());
    if CTSEG_HEADER_LEN + dir_len + CTSEG_FOOTER_LEN > data.len() {
        return TableCheckPartReport {
            part_name,
            passed: false,
            rows: row_count,
            bytes: file_len,
            message: "directory length exceeds file size".to_string(),
        };
    }
    let dir_slice = &data[CTSEG_HEADER_LEN..CTSEG_HEADER_LEN + dir_len];
    let mut crc_input = Vec::with_capacity(60 + dir_len);
    crc_input.extend_from_slice(&data[0..60]);
    crc_input.extend_from_slice(dir_slice);
    let actual_dir_crc = crc32c(&crc_input);
    if actual_dir_crc != expected_dir_crc {
        return TableCheckPartReport {
            part_name,
            passed: false,
            rows: row_count,
            bytes: file_len,
            message: format!(
                "header/directory CRC32C mismatch (expected {expected_dir_crc:#x}, got {actual_dir_crc:#x})"
            ),
        };
    }

    let footer_start = data.len() - CTSEG_FOOTER_LEN;
    let expected_file_crc =
        u32::from_le_bytes(data[footer_start..footer_start + 4].try_into().unwrap());
    if &data[footer_start + 4..data.len()] != CTSEG_MAGIC {
        return TableCheckPartReport {
            part_name,
            passed: false,
            rows: row_count,
            bytes: file_len,
            message: "footer magic mismatch".to_string(),
        };
    }
    let actual_file_crc = crc32c(&data[..footer_start]);
    if actual_file_crc != expected_file_crc {
        return TableCheckPartReport {
            part_name,
            passed: false,
            rows: row_count,
            bytes: file_len,
            message: format!(
                "full-file CRC32C mismatch (expected {expected_file_crc:#x}, got {actual_file_crc:#x})"
            ),
        };
    }

    let entries = match decode_ctseg_directory(dir_slice) {
        Ok(e) => e,
        Err(err) => {
            return TableCheckPartReport {
                part_name,
                passed: false,
                rows: row_count,
                bytes: file_len,
                message: format!("corrupt column directory: {err}"),
            };
        }
    };

    let data_start = (CTSEG_HEADER_LEN + dir_len) as u64;
    let data_end = footer_start as u64;
    for entry in &entries {
        if entry.offset < data_start || entry.offset + entry.compressed_len as u64 > data_end {
            return TableCheckPartReport {
                part_name,
                passed: false,
                rows: row_count,
                bytes: file_len,
                message: format!("column {} offset out of bounds", entry.col_id),
            };
        }
        let s = entry.offset as usize;
        let e = s + entry.compressed_len as usize;
        let comp = &data[s..e];
        let actual_block_crc = crc32c(comp);
        if actual_block_crc != entry.block_crc32c {
            return TableCheckPartReport {
                part_name,
                passed: false,
                rows: row_count,
                bytes: file_len,
                message: format!(
                    "column '{}' (id {}) CRC32C mismatch (expected {:#x}, got {:#x})",
                    entry.col_name, entry.col_id, entry.block_crc32c, actual_block_crc
                ),
            };
        }
        if let Err(err) = lz4::decompress_bounded(comp, entry.uncompressed_len as usize) {
            return TableCheckPartReport {
                part_name,
                passed: false,
                rows: row_count,
                bytes: file_len,
                message: format!(
                    "column '{}' (id {}) LZ4 decompression failed: {err}",
                    entry.col_name, entry.col_id
                ),
            };
        }
    }

    TableCheckPartReport {
        part_name,
        passed: true,
        rows: row_count,
        bytes: file_len,
        message: format!("OK ({} columns verified, CRC32C valid)", entries.len()),
    }
}

fn check_wal_file_integrity(path: &Path, table: &str) -> TableCheckPartReport {
    let part_name = format!("{table}.wal");
    let data = match fs::read(path) {
        Ok(b) => b,
        Err(err) => {
            return TableCheckPartReport {
                part_name,
                passed: false,
                rows: 0,
                bytes: 0,
                message: format!("failed to read WAL: {err}"),
            };
        }
    };
    let file_len = data.len() as u64;
    if data.len() < WAL_HEADER_LEN {
        return TableCheckPartReport {
            part_name,
            passed: false,
            rows: 0,
            bytes: file_len,
            message: format!("WAL truncated ({file_len} bytes)"),
        };
    }
    if &data[0..4] != WAL_MAGIC {
        return TableCheckPartReport {
            part_name,
            passed: false,
            rows: 0,
            bytes: file_len,
            message: "WAL invalid magic".to_string(),
        };
    }
    let version = u32::from_le_bytes(data[4..8].try_into().unwrap());
    if version != WAL_VERSION {
        return TableCheckPartReport {
            part_name,
            passed: false,
            rows: 0,
            bytes: file_len,
            message: format!("unsupported WAL version {version}"),
        };
    }

    let mut pos = WAL_HEADER_LEN;
    let mut frames = 0u64;
    let mut rows = 0u64;
    while pos < data.len() {
        if pos + 9 > data.len() {
            return TableCheckPartReport {
                part_name,
                passed: false,
                rows,
                bytes: file_len,
                message: format!("truncated WAL frame header at offset {pos}"),
            };
        }
        let op = data[pos];
        let payload_len = u32::from_le_bytes(data[pos + 1..pos + 5].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(data[pos + 5..pos + 9].try_into().unwrap());
        pos += 9;
        if pos + payload_len > data.len() {
            return TableCheckPartReport {
                part_name,
                passed: false,
                rows,
                bytes: file_len,
                message: format!("truncated WAL frame payload at offset {pos}"),
            };
        }
        let payload = &data[pos..pos + payload_len];
        let actual_crc = crc32c(payload);
        if actual_crc != expected_crc {
            return TableCheckPartReport {
                part_name,
                passed: false,
                rows,
                bytes: file_len,
                message: format!(
                    "WAL frame {frames} CRC32C mismatch (expected {expected_crc:#x}, got {actual_crc:#x})"
                ),
            };
        }
        if op == WAL_OP_INSERT_BATCH {
            match std::str::from_utf8(payload)
                .map_err(|e| DbError::Corruption(e.to_string()))
                .and_then(json::parse)
            {
                Ok(JsonValue::Array(arr)) => rows += arr.len() as u64,
                Ok(_) => {
                    return TableCheckPartReport {
                        part_name,
                        passed: false,
                        rows,
                        bytes: file_len,
                        message: format!("WAL frame {frames} payload is not a JSON array"),
                    };
                }
                Err(err) => {
                    return TableCheckPartReport {
                        part_name,
                        passed: false,
                        rows,
                        bytes: file_len,
                        message: format!("WAL frame {frames} corrupt JSON: {err}"),
                    };
                }
            }
        }
        pos += payload_len;
        frames += 1;
    }

    TableCheckPartReport {
        part_name,
        passed: true,
        rows,
        bytes: file_len,
        message: format!("OK ({frames} WAL frames verified, CRC32C valid)"),
    }
}

fn format_default_literal(v: &JsonValue) -> String {
    match v {
        JsonValue::Null => "NULL".to_string(),
        JsonValue::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => format!("{f}"),
        JsonValue::String(s) => format!("'{}'", escape_sql_single_quote(s)),
        JsonValue::Array(items) if items.is_empty() => "[]".to_string(),
        JsonValue::Object(map) if map.is_empty() => "'{}'".to_string(),
        other => format!("'{}'", escape_sql_single_quote(&other.to_canonical_string())),
    }
}

fn format_create_table_ddl(schema: &CustomTableSchema) -> String {
    let db = if schema.database.is_empty() {
        "default"
    } else {
        schema.database.as_str()
    };
    let mut out = format!("CREATE TABLE {db}.{}\n(\n", schema.name);
    let mut body_lines: Vec<String> = Vec::new();

    for col in &schema.columns {
        let mut line = format!("    `{}` {}", col.name, col.col_type.to_ch_type_str());
        if let Some(ref mat) = col.materialized_expr {
            line.push_str(&format!(" MATERIALIZED {mat}"));
        } else if let Some(ref alias) = col.alias_expr {
            line.push_str(&format!(" ALIAS {alias}"));
        } else if let Some(ref expr) = col.default_expr {
            line.push_str(&format!(" DEFAULT {expr}"));
        } else if let Some(ref def) = col.default_value {
            line.push_str(&format!(" DEFAULT {}", format_default_literal(def)));
        }
        if let Some(ref codec) = col.codec {
            line.push_str(&format!(" CODEC({codec})"));
        }
        if let Some(ref comment) = col.comment {
            line.push_str(&format!(" COMMENT '{}'", escape_sql_single_quote(comment)));
        }
        body_lines.push(line);
    }

    for idx in &schema.indexes {
        body_lines.push(format!(
            "    INDEX {} {} TYPE {} GRANULARITY {}",
            idx.name, idx.expr, idx.index_type, idx.granularity
        ));
    }

    for proj in &schema.projections {
        body_lines.push(format!("    PROJECTION {} ({})", proj.name, proj.query));
    }

    out.push_str(&body_lines.join(",\n"));
    out.push_str("\n)\n");
    out.push_str(&format!("ENGINE = {}", schema.engine.to_ddl_str()));

    if let Some(ref pb) = schema.partition_by {
        out.push_str(&format!("\nPARTITION BY {pb}"));
    }
    if !schema.primary_key.is_empty() {
        if schema.primary_key.len() == 1 {
            out.push_str(&format!("\nPRIMARY KEY {}", schema.primary_key[0]));
        } else {
            out.push_str(&format!("\nPRIMARY KEY ({})", schema.primary_key.join(", ")));
        }
    }
    if schema.order_by.is_empty() {
        out.push_str("\nORDER BY tuple()");
    } else if schema.order_by.len() == 1 {
        out.push_str(&format!("\nORDER BY {}", schema.order_by[0]));
    } else {
        out.push_str(&format!("\nORDER BY ({})", schema.order_by.join(", ")));
    }
    if let Some(ref ttl) = schema.ttl {
        out.push_str(&format!("\nTTL {ttl}"));
    }
    if !schema.settings.is_empty() {
        let pairs: Vec<String> = schema
            .settings
            .iter()
            .map(|(k, v)| format!("{k} = {v}"))
            .collect();
        out.push_str(&format!("\nSETTINGS {}", pairs.join(", ")));
    }
    if let Some(ref comment) = schema.comment {
        out.push_str(&format!("\nCOMMENT '{}'", escape_sql_single_quote(comment)));
    }
    out
}

// =============================================================================
// Legacy v0.9 `.snap` Reader (Backward Compatibility) + Per-Table WAL
// =============================================================================

fn read_snapshot_file(path: &Path) -> Result<(Vec<StoredRow>, u64)> {
    let data = fs::read(path)?;
    if data.len() < 20 {
        return Err(DbError::Corruption(format!(
            "custom table snapshot '{}' truncated ({} bytes)",
            path.display(),
            data.len()
        )));
    }
    if &data[0..4] != SNAP_MAGIC {
        return Err(DbError::Corruption(format!(
            "custom table snapshot '{}' invalid magic",
            path.display()
        )));
    }
    let version = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let (hdr_next_seq, payload_len, expected_crc, header_len) = match version {
        SNAP_VERSION_V1 => {
            let plen = u64::from_le_bytes([
                data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
            ]) as usize;
            let crc = u32::from_le_bytes([data[16], data[17], data[18], data[19]]);
            (None, plen, crc, 20usize)
        }
        SNAP_VERSION_V2 => {
            if data.len() < 28 {
                return Err(DbError::Corruption(format!(
                    "custom table v2 snapshot '{}' truncated ({} bytes)",
                    path.display(),
                    data.len()
                )));
            }
            let nseq = u64::from_le_bytes([
                data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
            ]);
            let plen = u64::from_le_bytes([
                data[16], data[17], data[18], data[19], data[20], data[21], data[22], data[23],
            ]) as usize;
            let crc = u32::from_le_bytes([data[24], data[25], data[26], data[27]]);
            (Some(nseq), plen, crc, 28usize)
        }
        other => {
            return Err(DbError::Corruption(format!(
                "unsupported custom table snapshot version {other}"
            )));
        }
    };

    if data.len() != header_len + payload_len {
        return Err(DbError::Corruption(format!(
            "custom table snapshot '{}' length mismatch",
            path.display()
        )));
    }
    let payload = &data[header_len..];
    let actual_crc = crc32c(payload);
    if actual_crc != expected_crc {
        return Err(DbError::Corruption(format!(
            "custom table snapshot '{}' CRC32C mismatch (expected {expected_crc:#x}, got {actual_crc:#x})",
            path.display()
        )));
    }
    let text = std::str::from_utf8(payload).map_err(|e| DbError::Corruption(e.to_string()))?;
    let parsed = json::parse(text)?;
    let next_seq = hdr_next_seq
        .or_else(|| parsed.get("next_seq").and_then(|x| x.as_u64()))
        .unwrap_or(1);
    let mut rows = Vec::new();
    if let Some(arr) = parsed.get("rows").and_then(|x| x.as_array()) {
        for item in arr {
            rows.push(StoredRow::from_json(item)?);
        }
    }
    Ok((rows, next_seq))
}

fn init_wal_file(path: &Path) -> Result<()> {
    let mut buf = [0u8; WAL_HEADER_LEN];
    buf[0..4].copy_from_slice(WAL_MAGIC);
    buf[4..8].copy_from_slice(&WAL_VERSION.to_le_bytes());
    atomic_write_bytes(path, &buf)
}

fn append_wal_batch(path: &Path, batch: &[StoredRow]) -> Result<u64> {
    if !path.exists() {
        init_wal_file(path)?;
    }
    let payload = JsonValue::Array(batch.iter().map(|r| r.to_json()).collect())
        .to_canonical_string()
        .into_bytes();
    let payload_len: u32 = payload
        .len()
        .try_into()
        .map_err(|_| DbError::PayloadTooLarge("WAL batch exceeds u32 length".into()))?;
    let checksum = crc32c(&payload);

    let mut frame = Vec::with_capacity(1 + 4 + 4 + payload.len());
    frame.push(WAL_OP_INSERT_BATCH);
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(&checksum.to_le_bytes());
    frame.extend_from_slice(&payload);

    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    let start_offset = f.seek(SeekFrom::End(0))?;
    if let Err(err) = f.write_all(&frame).and_then(|()| f.sync_data()) {
        // Roll back any partially written torn frame so later successful appends
        // are NEVER wiped on crash replay!
        let _ = f.set_len(start_offset);
        let _ = f.sync_data();
        return Err(DbError::Io(err));
    }
    Ok(frame.len() as u64)
}

fn replay_wal_file(path: &Path) -> Result<(Vec<StoredRow>, usize, u64)> {
    let mut f = OpenOptions::new().read(true).write(true).open(path)?;
    let file_len = f.metadata()?.len();
    if file_len < WAL_HEADER_LEN as u64 {
        init_wal_file(path)?;
        return Ok((Vec::new(), 0, WAL_HEADER_LEN as u64));
    }
    let mut header = [0u8; WAL_HEADER_LEN];
    f.read_exact(&mut header)?;
    if &header[0..4] != WAL_MAGIC {
        return Err(DbError::Corruption(format!(
            "custom table WAL '{}' invalid magic",
            path.display()
        )));
    }
    let version = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if version != WAL_VERSION {
        return Err(DbError::Corruption(format!(
            "unsupported custom table WAL version {version}"
        )));
    }

    let mut rows = Vec::new();
    let mut frames = 0usize;
    let mut valid_offset = WAL_HEADER_LEN as u64;

    loop {
        let mut frame_hdr = [0u8; 9];
        match f.read_exact(&mut frame_hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                if valid_offset < file_len {
                    f.set_len(valid_offset)?;
                    f.sync_data()?;
                }
                break;
            }
            Err(e) => return Err(DbError::Io(e)),
        }
        let op = frame_hdr[0];
        let payload_len =
            u32::from_le_bytes([frame_hdr[1], frame_hdr[2], frame_hdr[3], frame_hdr[4]]) as usize;
        let expected_crc =
            u32::from_le_bytes([frame_hdr[5], frame_hdr[6], frame_hdr[7], frame_hdr[8]]);

        if valid_offset + 9 + payload_len as u64 > file_len {
            f.set_len(valid_offset)?;
            f.sync_data()?;
            break;
        }
        let mut payload = vec![0u8; payload_len];
        f.read_exact(&mut payload)?;
        if crc32c(&payload) != expected_crc {
            f.set_len(valid_offset)?;
            f.sync_data()?;
            break;
        }
        if op == WAL_OP_INSERT_BATCH {
            let text =
                std::str::from_utf8(&payload).map_err(|e| DbError::Corruption(e.to_string()))?;
            let parsed = json::parse(text)?;
            if let Some(arr) = parsed.as_array() {
                for item in arr {
                    rows.push(StoredRow::from_json(item)?);
                }
            }
        }
        valid_offset += 9 + payload_len as u64;
        frames += 1;
        f.seek(SeekFrom::Start(valid_offset))?;
    }

    Ok((rows, frames, valid_offset))
}

fn remove_dir_if_exists(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(DbError::Io(e)),
    }
}

pub(crate) fn remove_file_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(DbError::Io(e)),
    }
}

pub(crate) fn quarantine_corrupt_file(path: &Path, reason: &str) {
    let ts = now_unix_nanos();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("corrupt");
    let dst = path.with_file_name(format!("{file_name}.corrupt.{ts}"));
    let _ = fs::rename(path, &dst);
    eprintln!(
        "[trajectdb] WARN: quarantined corrupt file '{}' -> '{}' ({reason})",
        path.display(),
        dst.display()
    );
}

pub(crate) fn validate_identifier(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 {
        return Err(DbError::InvalidArgument(format!(
            "invalid identifier length: '{name}'"
        )));
    }
    if name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid identifier '{name}': only [A-Za-z0-9_-] allowed"
        )));
    }
    Ok(())
}

pub(crate) fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_FILE_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{pid}.{seq}"));
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}
